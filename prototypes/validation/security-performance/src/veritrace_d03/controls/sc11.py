"""SC-11 Security Audit Logging — chain continuity, tamper, conflict, checkpoint and scope checks.

Distinguishes internally continuous history (INTERNALLY_CONSISTENT_UNANCHORED) from
checkpoint-anchored integrity. Application-level append-only behaviour is NOT
immutable or tamper-proof storage: a fully rehashed rewrite is only detectable
against an independently held checkpoint.
"""
from __future__ import annotations

import copy
import hashlib
import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..framework import Case, ControlHarness, check
from .sc02 import raw_pub

GENESIS = "0" * 64


def jcs_like(obj) -> bytes:
    """Independent canonicalisation for the oracle: sorted keys, no whitespace,
    ASCII-safe for the fixture alphabet (entries use only ASCII strings and small ints)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def h(e):
    return hashlib.sha256(jcs_like({k: v for k, v in e.items() if k != "hash"})).hexdigest()


def build_chain(scope, n, start_prev=GENESIS):
    out, prev = [], start_prev
    for i in range(1, n + 1):
        e = {"seq": i, "prev": prev, "actor": f"user-{i % 3}", "action": "custody.view", "scope": scope, "ts": 1000 + i}
        e["hash"] = h(e)
        out.append(e)
        prev = e["hash"]
    return out


def rehash(entries):
    prev = GENESIS
    for e in entries:
        e["prev"] = prev
        e["hash"] = h(e)
        prev = e["hash"]
    return entries


class Harness(ControlHarness):
    control_id = "SC-11"
    target_module = "veritrace_d03.targets.auditlog"
    faulty_variants = {
        "seq_only": "Checks sequence continuity only, not hashes",
        "ignore_checkpoint_sig": "Accepts unsigned or forged checkpoints",
        "unanchored_reported_verified": "Reports internally continuous history as externally verified",
        "drops_bad_entries": "Conceals failures by dropping invalid entries",
        "no_scope_check": "Verifies entries outside the requested audit scope",
    }
    product_prerequisites = [
        "Implemented M11/M23 audit store with approved checkpoint/witness design (C01-07 checkpoint encoding open)",
        "Exported genuine audit entries and independently held checkpoints",
    ]
    future_adapter = {"interface": "IF-30 reports, audit and release evidence (unapproved)", "status": "NOT_DEFINED"}
    notes = ["Application-level hash chains are not immutable or tamper-proof storage."]

    def setup(self, ctx):
        r = ctx.rng("sc11")
        self.key = Ed25519PrivateKey.from_private_bytes(r.randbytes(32))
        self.rogue = Ed25519PrivateKey.from_private_bytes(r.randbytes(32))

    def fixture(self, ctx):
        return {"checkpoint_keys": {"cp-1": raw_pub(self.key)}}

    def cp(self, scope, seq, head, key=None, kid="cp-1"):
        m = f"D03-TEST/audit-checkpoint/v1\x00{scope}\x00{seq}\x00{head}".encode()
        return {"kid": kid, "scope": scope, "seq": seq, "head": head, "sig": (key or self.key).sign(m).hex()}

    def cases(self, ctx):
        S = "org-alpha"
        base = build_chain(S, 8)
        good_cp = self.cp(S, 8, base[-1]["hash"])
        mk = lambda: copy.deepcopy(base)
        modified = mk(); modified[3]["action"] = "custody.release"
        rewritten = rehash(mk()); rewritten[3]["action"] = "custody.release"; rehash(rewritten)
        missing = mk(); del missing[4]
        dup = mk(); dup.insert(5, copy.deepcopy(dup[4]))
        conflict = mk(); c2 = copy.deepcopy(conflict[4]); c2["actor"] = "user-x"; conflict.insert(5, c2)
        reordered = mk(); reordered[2], reordered[3] = reordered[3], reordered[2]
        foreign = mk(); foreign[6]["scope"] = "org-bravo"
        forged = self.cp(S, 8, base[-1]["hash"], key=self.rogue)
        unsigned = dict(good_cp, sig="00" * 64)
        cases = [
            ("intact-anchored", base, good_cp, "positive"),
            ("intact-unanchored", base, None, "boundary"),
            ("modified-entry", modified, good_cp, "negative"),
            ("rewritten-rehashed-anchored", rewritten, good_cp, "negative"),
            ("rewritten-rehashed-unanchored", rewritten, None, "boundary"),
            ("missing-entry", missing, good_cp, "negative"),
            ("duplicate-entry", dup, good_cp, "negative"),
            ("conflicting-entry", conflict, good_cp, "negative"),
            ("reordered", reordered, good_cp, "negative"),
            ("foreign-scope-entry", foreign, good_cp, "negative"),
            ("forged-checkpoint", base, forged, "negative"),
            ("unsigned-checkpoint", base, unsigned, "negative"),
            ("untrusted-checkpoint-kid", base, dict(good_cp, kid="cp-9"), "negative"),
            ("checkpoint-head-mismatch", base, self.cp(S, 8, "f" * 64), "negative"),
        ]
        return [Case(f"audit-{n}", "verify", {"entries": e, "checkpoint": c, "scope": S}, cat) for n, e, c, cat in cases]

    def expected(self, case, ctx):
        """Independent oracle restating D03-AUDIT-1 precedence."""
        E, cp, scope = case.args["entries"], case.args["checkpoint"], case.args["scope"]
        if any(e["scope"] != scope for e in E):
            return {"status": "SCOPE_VIOLATION"}
        by = {}
        for e in E:
            if e["seq"] in by:
                return {"status": "DUPLICATE" if by[e["seq"]] == e else "CONFLICT"}
            by[e["seq"]] = e
        if sorted(by) != list(range(1, len(E) + 1)) or [e["seq"] for e in E] != sorted(by):
            return {"status": "GAP"}
        prev = GENESIS
        for e in E:
            if e["hash"] != h(e) or e["prev"] != prev:
                return {"status": "MISMATCH"}
            prev = e["hash"]
        if cp is None:
            return {"status": "INTERNALLY_CONSISTENT_UNANCHORED"}
        if cp["kid"] != "cp-1":
            return {"status": "CHECKPOINT_INVALID"}
        m = f"D03-TEST/audit-checkpoint/v1\x00{cp['scope']}\x00{cp['seq']}\x00{cp['head']}".encode()
        try:
            self.key.public_key().verify(bytes.fromhex(cp["sig"]), m)
        except Exception:
            return {"status": "CHECKPOINT_INVALID"}
        if cp["scope"] != scope or cp["seq"] > len(E) or E[cp["seq"] - 1]["hash"] != cp["head"]:
            return {"status": "MISMATCH"}
        return {"status": "CHECKPOINT_VERIFIED"}

    def oracle_selfcheck(self, ctx):
        import rfc8785
        e = build_chain("s", 1)[0]
        body = {k: v for k, v in e.items() if k != "hash"}
        return [check("oracle-canonicalisation-matches-rfc8785-for-fixture-alphabet",
                      jcs_like(body) == rfc8785.dumps(body)),
                check("chain-links", build_chain("s", 3)[2]["prev"] == build_chain("s", 3)[1]["hash"])]
