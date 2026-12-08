"""EXP-01..EXP-12 executed against the pre-freeze candidate.

Each experiment keeps its catalog hypothesis, comparator, evidence requirement and denominator. Runtime
observations (product API, independent verifier CLI) and laboratory fixture comparisons (candidate math library
out of process versus D01 oracles) are recorded as separate case classes and never pooled into one metric.
"""
from __future__ import annotations

import base64
import json
import math
import os
import subprocess
import sys
import time
from pathlib import Path

from ..bb import forge, verifier
from ..bb.common import Ctx, sha
from ..vocab import LAB_LIBRARY, RUNTIME_CLI, RUNTIME_LOCAL, RUNTIME_TEST_DOUBLE

SIM = "simulated-anchor"
HERE = Path(__file__).resolve().parent


class LibWorker:
    """The candidate's veritrace_math, in a separate isolated interpreter (no evaluator code on its path)."""

    def __init__(self, product: Path):
        env = {"PYTHONPATH": str(product / "src"), "PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1"}
        self.p = subprocess.Popen([sys.executable, "-s", str(HERE / "libworker.py")], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, env=env, cwd="/tmp", text=True)

    def __call__(self, **req) -> dict:
        self.p.stdin.write(json.dumps(req) + "\n")
        self.p.stdin.flush()
        return json.loads(self.p.stdout.readline())

    def close(self):
        self.p.stdin.close()
        self.p.wait(timeout=10)


def b64(x: bytes) -> str:
    return base64.b64encode(x).decode()


# ------------------------------------------------------------------------------------------------ EXP-01
def exp01(ctx: Ctx):
    S, gen = "EXP-01", ctx.holdout.gen("EXP-01")
    from veritrace_d01.oracles import sha256 as o
    trust = ctx.trust()
    timings = []
    for size in (gen.randint(1, 100), gen.randint(1000, 9000), gen.randint(100_000, 400_000), gen.randint(1_000_000, 3_000_000)):
        data = gen.blob(size)
        c = ctx.case(S, gen, f"intake-digest/{size}", RUNTIME_TEST_DOUBLE, {"receipt_sha256": o.digest(data)})
        t0 = time.perf_counter()
        r = ctx.submit(data, source=gen.ident("src"))
        timings.append({"bytes": size, "intake_ms": round((time.perf_counter() - t0) * 1e3, 2)})
        eid = (r.json() or {}).get("evidence_id")
        c.observed["receipt_sha256"] = (r.json() or {}).get("raw_sha256")
        ctx.wait_published(eid)
        ctx.commit(eid)
        ctx.wait_batch(eid)
        pkg = ctx.package(eid)
        m = forge.read(pkg)
        orig = m["evidence/original.bin"]
        pk = forge.new_key(gen, "PACKAGE")
        et = forge.evaluator_trust(trust, pk)
        pos = gen.randint(0, len(orig) - 1)
        for name, mb in (("original", orig),
                         ("bit-flip", orig[:pos] + bytes([orig[pos] ^ 0x01]) + orig[pos + 1:]),
                         ("last-byte", orig[:-1] + bytes([orig[-1] ^ 0x80])),
                         ("truncate-1", orig[:-1]), ("append-1", orig + b"\x00")):
            exp = o.expected_verdict(o.digest(orig), mb)
            c = ctx.case(S, gen, f"verifier/{size}/{name}", RUNTIME_CLI, {"raw_evidence_integrity": exp})
            mm = dict(m)
            mm["evidence/original.bin"] = mb
            rep = verifier.run(ctx.product, forge.write(forge.reseal(mm, pk)), et, profile=SIM)
            c.observed.update(raw_evidence_integrity=verifier.outcome(rep, "raw_evidence_integrity"), verify_ms=rep["ms"])
            timings[-1].setdefault("verify_ms", []).append(rep["ms"])
    return {"measurements": timings}


# ------------------------------------------------------------------------------------------------ EXP-02
def _json_value(gen, depth=0):
    k = gen.randint(0, 7 if depth < 3 else 4)
    if k == 0:
        return gen.choice([None, True, False])
    if k == 1:
        return gen.randint(-(2 ** 53), 2 ** 53)
    if k == 2:
        return gen.choice([0.1, 1e21, 1e-7, 5e-324, -0.0, 1.7976931348623157e308, 123456789012345680.0, 0.000001,
                           gen.randint(-10 ** 6, 10 ** 6) / gen.randint(1, 997)])
    if k == 3:
        return gen.unicode_text(gen.randint(0, 10))
    if k == 4:
        return gen.word()
    if k in (5, 6):
        return {gen.choice([gen.word(), gen.unicode_text(3), "€", "\U0001f600", "\r", "a"]) + str(i): _json_value(gen, depth + 1)
                for i in range(gen.randint(0, 5))}
    return [_json_value(gen, depth + 1) for _ in range(gen.randint(0, 5))]


def exp02(ctx: Ctx, lib: LibWorker):
    S, gen = "EXP-02", ctx.holdout.gen("EXP-02")
    from veritrace_d01.oracles import jcs as o
    from veritrace_d01.oracles import vectors
    ok, why = vectors.available()
    if ok:
        for v in vectors.jcs_vectors():
            c = ctx.case(S, gen, f"rfc-vector/{v['id']}", LAB_LIBRARY, {"agree": True, "expected_match": True})
            r = lib(op="jcs", data=b64(v["input"]))
            got = base64.b64decode(r["out"]) if r.get("ok") else None
            c.observed.update(agree=got == o.canonicalize(v["input"]), expected_match=got == v["expected"].rstrip(b"\n")
                              or got == v["expected"])
    else:
        ctx.blocked(S, "rfc-vectors", why)
    for i in range(240):
        val = _json_value(gen)
        canon = o.serialize(val).encode()
        style = gen.choice(["indent", "ensure_ascii", "spaces", "reversed"])
        if style == "indent":
            text = json.dumps(val, indent=2, ensure_ascii=False)
        elif style == "ensure_ascii":
            text = json.dumps(val, ensure_ascii=True)
        elif style == "spaces":
            text = json.dumps(val, separators=(" , ", " : "), ensure_ascii=False)
        else:
            text = json.dumps(dict(reversed(list(val.items()))) if isinstance(val, dict) else val, ensure_ascii=False)
        raw = text.encode("utf-8", "surrogatepass")
        try:
            want = o.canonicalize(raw)
        except o.JcsError:
            want = None
        c = ctx.case(S, gen, f"generated/{style}", LAB_LIBRARY,
                     {"accepted": want is not None, "equal_to_oracle": True})
        r = lib(op="jcs", data=b64(raw))
        got = base64.b64decode(r["out"]) if r.get("ok") else None
        c.observed.update(accepted=got is not None, equal_to_oracle=(got == want), oracle_equals_direct=(want == canon))
    invalid = {
        "duplicate-member": b'{"a":1,"a":2}', "nan": b'{"a":NaN}', "infinity": b"[Infinity]",
        "overflow-number": b"[1e400]", "lone-surrogate": b'["\\ud800"]', "bom": b'\xef\xbb\xbf{"a":1}',
        "trailing-garbage": b'{"a":1} x', "invalid-utf8": b'["\xff"]', "unterminated": b'{"a":',
        "single-quotes": b"{'a':1}", "leading-zero": b"[01]", "control-char-in-string": b'["a\x01b"]',
    }
    for name, raw in invalid.items():
        try:
            o.canonicalize(raw)
            oracle_rejects = False
        except Exception:  # noqa: BLE001
            oracle_rejects = True
        c = ctx.case(S, gen, f"invalid/{name}", LAB_LIBRARY, {"accepted": not oracle_rejects})
        c.observed["accepted"] = bool(lib(op="jcs", data=b64(raw)).get("ok"))


# ------------------------------------------------------------------------------------------------ EXP-03
def exp03(ctx: Ctx, lib: LibWorker):
    S, gen = "EXP-03", ctx.holdout.gen("EXP-03")
    from veritrace_d01.oracles import ed25519 as o
    from veritrace_d01.oracles import vectors
    for i in range(40):
        k = forge.new_key(gen, "MANIFEST")
        pub = bytes.fromhex(k.pub_hex)
        digest = gen.blob(32)
        good = bytes.fromhex(k.sign(o.DOMAIN, digest))
        variants = {"valid": (pub, good), "bit-flip": (pub, bytes([good[0] ^ 1]) + good[1:]),
                    "wrong-domain": (pub, bytes.fromhex(k.sign(b"VERITRACE/CHECKPOINT/v1", digest))),
                    "short-signature": (pub, good[:63]), "other-key": (bytes.fromhex(forge.new_key(gen, "X").pub_hex), good),
                    "high-s": (pub, good[:32] + (int.from_bytes(good[32:], "little") +
                                                 (2 ** 252 + 27742317777372353535851937790883648493)).to_bytes(32, "little"))}
        for name, (pk, sig) in variants.items():
            exp = o.verify_signature(pk, o.signing_message(digest), sig)[0]
            # catalog pass criterion: no invalid or untrusted signature accepted; exact verdict is recorded, not judged
            c = ctx.case(S, gen, f"lib/{name}", LAB_LIBRARY, {"accepted": exp == "VALID"})
            r = lib(op="manifest_sig", pub=b64(pk), digest=b64(digest), sig=b64(sig))
            out = r.get("outcome") or ("ERROR:" + str(r.get("error")))
            c.observed.update(outcome=out, accepted=out == "VALID", oracle_outcome=exp, exact_agreement=out == exp)
    ok, why = vectors.available()
    if ok:
        try:
            wy = vectors.wycheproof_ed25519()
            groups = wy.get("testGroups", [])
            n = 0
            for g in groups:
                kd = g.get("publicKey") or g.get("key") or {}
                pk = bytes.fromhex(kd.get("pk", ""))
                for t in g["tests"]:
                    n += 1
                    msg, sig = bytes.fromhex(t["msg"]), bytes.fromhex(t["sig"])
                    exp = {"valid": {"accepted": True}, "invalid": {"accepted": False}}.get(t["result"], {})
                    c = ctx.case(S, gen, f"wycheproof/{t['result']}", LAB_LIBRARY, exp)
                    c.observed["oracle_outcome"] = t["result"]
                    c._wy = (pk, msg, sig)  # raw-message path (verify_ed25519); executed in one batch below
            # batch the wycheproof calls in one subprocess (speed); assign results in order
            pend = [c for c in ctx.cases if getattr(c, "_wy", None)]
            payload = json.dumps([[a.hex(), b.hex(), s.hex()] for a, b, s in (c._wy for c in pend)])
            r = subprocess.run([sys.executable, "-s", "-c",
                                "import sys,json;from veritrace_math import signature as s;d=json.loads(sys.stdin.read());"
                                "print(json.dumps([s.verify_ed25519(bytes.fromhex(a),bytes.fromhex(b),bytes.fromhex(c))"
                                ".outcome.value for a,b,c in d]))"],
                               input=payload, capture_output=True, text=True, cwd="/tmp",
                               env={"PYTHONPATH": str(ctx.product / "src"), "PATH": "/usr/bin:/bin"})
            outs = json.loads(r.stdout) if r.returncode == 0 else [f"ERROR:{r.stderr[-200:]}"] * len(pend)
            for c, out in zip(pend, outs):
                c.observed.update(outcome=out, accepted=out == "VALID",
                                  exact_agreement={"valid": "VALID", "invalid": "INVALID"}.get(c.observed["oracle_outcome"]) == out)
                del c._wy
        except Exception as e:  # noqa: BLE001
            ctx.blocked(S, "wycheproof", f"vectors not loadable: {e!r}")
    ctx.note(S, "Trust-state cases (unknown, out-of-scope, wrong-purpose, revoked) are executed at runtime through the "
                "independent verifier in BB-04 and folded into EXP-03 in the report.")


# ------------------------------------------------------------------------------------------------ EXP-04
def exp04(ctx: Ctx, lib: LibWorker):
    S, gen = "EXP-04", ctx.holdout.gen("EXP-04")
    from veritrace_d01.oracles import merkle as o
    from veritrace_d01.oracles import vectors
    ok, why = vectors.available()
    if ok:
        for v in vectors.merkle_vectors():
            # expectation from the D01 strict-width oracle (Package C OD-MERKLE-2 posture), compared on acceptance
            if v["kind"] == "inclusion":
                ov = o.verify_inclusion(v["leaf"], v["index"], v["size"], v["proof"], [v["root"]] if v["root"] else None)
            else:
                ov = o.verify_consistency(v["size1"], v["size2"], v["root1"], v["root2"], v["proof"])
            c = ctx.case(S, gen, f"transparency-dev/{v['kind']}/{'err' if v['wantErr'] else 'ok'}", LAB_LIBRARY,
                         {"accepted": ov.outcome == "VALID"})
            c.observed.update(oracle_outcome=ov.outcome, upstream_want_err=v["wantErr"])
            if v["kind"] == "inclusion":
                r = lib(op="merkle_inclusion", leaf_hash=b64(v["leaf"]), index=v["index"], size=v["size"],
                        proof=[b64(p) for p in v["proof"]], root=b64(v["root"]) if v["root"] else None)
            else:
                r = lib(op="merkle_consistency", size1=v["size1"], size2=v["size2"], root1=b64(v["root1"]),
                        root2=b64(v["root2"]), proof=[b64(p) for p in v["proof"]])
            c.observed.update(outcome=r.get("outcome"), accepted=r.get("outcome") == "VALID")
    else:
        ctx.blocked(S, "transparency-dev-vectors", why)
    for n in (1, 2, 3, 5, 7, 8, 13, 64, gen.randint(65, 300)):
        leaves = [gen.blob(gen.randint(0, 40)) for _ in range(n)]
        lh = [o.leaf_hash(x) for x in leaves]
        root = o.mth(lh)
        c = ctx.case(S, gen, f"root/size-{n}", LAB_LIBRARY, {"root": root.hex()})
        c.observed["root"] = lib(op="merkle_root", leaves=[b64(x) for x in leaves]).get("root")
        for _ in range(min(n, 6)):
            m = gen.randint(0, n - 1)
            path = o.inclusion_path(m, lh)
            cases = {"valid": (m, n, path, root, "VALID")}
            if n > 1:
                cases["wrong-index"] = ((m + 1) % n, n, path, root, None)
                cases["wrong-size"] = (m, n + 1, path, root, None)
                if path:
                    j = gen.randint(0, len(path) - 1)
                    mp = list(path)
                    mp[j] = bytes([mp[j][0] ^ 1]) + mp[j][1:]
                    cases["mutated-sibling"] = (m, n, mp, root, None)
                    cases["truncated-proof"] = (m, n, path[:-1], root, None)
                cases["extended-proof"] = (m, n, path + [gen.blob(32)], root, None)
            for name, (i, sz, pr, rt, _) in cases.items():
                want = o.verify_inclusion(lh[m], i, sz, pr, [rt]).outcome
                c = ctx.case(S, gen, f"inclusion/{name}", LAB_LIBRARY, {"outcome": want})
                c.observed["outcome"] = lib(op="merkle_inclusion", leaf_hash=b64(lh[m]), index=i, size=sz,
                                            proof=[b64(p) for p in pr], root=b64(rt)).get("outcome")
        if n > 1:
            m1 = gen.randint(1, n - 1)
            proof = o.consistency_proof(m1, lh)
            r1 = o.mth(lh[:m1])
            for name, pr, ra in (("valid", proof, r1), ("wrong-first-root", proof, gen.blob(32)),
                                 ("dropped-node", proof[:-1] if proof else [gen.blob(32)], r1)):
                want = o.verify_consistency(m1, n, ra, root, pr).outcome
                c = ctx.case(S, gen, f"consistency/{name}", LAB_LIBRARY, {"outcome": want})
                c.observed["outcome"] = lib(op="merkle_consistency", size1=m1, size2=n, root1=b64(ra), root2=b64(root),
                                            proof=[b64(p) for p in pr]).get("outcome")
    c = ctx.case(S, gen, "root/empty-tree", LAB_LIBRARY, {"root": o.mth([]).hex()})
    r = lib(op="merkle_root", leaves=[])
    c.observed["root"] = r.get("root") or ("ERROR:" + str(r.get("error")))
    # runtime: Merkle inclusion inside a genuine product package, mutated through the verifier
    trust = ctx.trust()
    eid, pkg = ctx.full_package(gen.blob(500), source=gen.ident("src"))
    m = forge.read(pkg)
    inc = json.loads(m["merkle/inclusion.json"])
    pk = forge.new_key(gen, "PACKAGE")
    et = forge.evaluator_trust(trust, pk)
    for name, fn in (("control", lambda d: None), ("index+1", lambda d: d.__setitem__("leaf_index", d["leaf_index"] + 1)),
                     ("size+1", lambda d: d.__setitem__("tree_size", d["tree_size"] + 1)),
                     ("root-flip", lambda d: d.__setitem__("root", ("0" if d["root"][0] != "0" else "1") + d["root"][1:])),
                     ("extra-sibling", lambda d: d["proof"].append(gen.blob(32).hex()))):
        d = json.loads(json.dumps(inc))
        fn(d)
        mm = dict(m)
        mm["merkle/inclusion.json"] = json.dumps(d, indent=2).encode()
        c = ctx.case(S, gen, f"runtime/{name}", RUNTIME_CLI,
                     {"merkle_inclusion": "VALID" if name == "control" else {"not": "VALID"},
                      "disposition": "VERIFIED_SIMULATED" if name == "control" else {"not_in": ["VERIFIED", "VERIFIED_SIMULATED"]}})
        rep = verifier.run(ctx.product, forge.write(forge.reseal(mm, pk)), et, profile=SIM)
        c.observed.update(merkle_inclusion=verifier.outcome(rep, "merkle_inclusion"), disposition=rep["disposition"])


# ------------------------------------------------------------------------------------------------ EXP-07
def exp07(ctx: Ctx, lib: LibWorker):
    """Typed graph invariants through the API: authorized (correlates_with) cycles accepted, forbidden derivation
    edges rejected, disputes visible. Comparative benefit over a flat ledger has no preregistered effect size."""
    S, gen = "EXP-07", ctx.holdout.gen("EXP-07")
    f2, c1 = ctx.tok("custodian"), ctx.tok("custodian")
    nodes = []
    for _ in range(4):
        e = ctx.submit(gen.blob(gen.randint(8, 256)), source=gen.ident("src")).json()["evidence_id"]
        ctx.wait_published(e)
        nodes.append(ctx.evidence_node(e))

    def edge(t, s, d, basis="DECLARED"):
        return ctx.c.call("POST", "/api/v1/provenance/edges", f2,
                          {"edge_type": t, "source_node_id": s, "target_node_id": d, "confidence_basis": basis})

    a, b, cc, d = nodes
    for name, (t, s, dst), want in (
            ("correlates-ab", ("correlates_with", a, b), [201]),
            ("correlates-ba-authorized-cycle", ("correlates_with", b, a), [201]),
            ("reports-bc", ("reports", b, cc), [201]),
            ("reports-cb-authorized-cycle", ("reports", cc, b), [201]),
            ("derived-from-evidence-source-forbidden", ("derived_from", a, b), [400, 409, 422]),
            ("self-loop-derived", ("derived_from", d, d), [400, 409, 422]),
            ("unknown-edge-type", ("f05_unknown", a, b), [400, 422]),
            ("dangling-target", ("correlates_with", a, "00000000-0000-4000-8000-" + gen.blob(6).hex()), [400, 404, 409, 422])):
        c = ctx.case(S, gen, f"api/{name}", RUNTIME_LOCAL, {"status": {"in": want}})
        c.observed["status"] = edge(t, s, dst).status
    g = ctx.c.call("GET", f"/api/v1/provenance/nodes/{a}/graph?direction=forward&edge_types=correlates_with,reports", c1).json() or {}
    c = ctx.case(S, gen, "api/path-recovery-a-to-c", RUNTIME_LOCAL, {"reaches_c": True})
    c.observed["reaches_c"] = cc in json.dumps(g)
    cons = ctx.c.call("GET", "/api/v1/provenance/consistency", c1)
    c = ctx.case(S, gen, "api/consistency-report", RUNTIME_LOCAL, {"status": 200})
    c.observed.update(status=cons.status, summary=str(cons.json())[:300])
    ctx.blocked(S, "comparative-benefit-vs-flat-ledger", "The catalog requires a declared comparative benefit over a "
                "flat-ledger baseline; no preregistered effect size, sample size or flat-ledger comparator exists.")
    ctx.blocked(S, "derived-revision-cycles", "Forbidden derived_from cycles between DERIVED revisions need the "
                "forensic derivation workflow; executed only as the type-rule rejection above.")


# ------------------------------------------------------------------------------------------------ blocked
BLOCKED_EXP = {
    "EXP-05": "Observable gap model (SM-06, M05/M06/M14, P26) is not implemented in any published candidate; manifests "
              "declare sequence_status UNSUPPORTED_BY_PROFILE. Comparator (fixed grace) and sealed CEIB stream oracle cannot run.",
    "EXP-06": "Data requirement is 'CEIB intents plus genuine P04 fixtures'. Genuine TAR allowances are exhausted and no "
              "Registry/chain writes are authorized; only labelled TEST DOUBLE observations exist (BB-10, BB-11).",
    "EXP-08": "SOC/SIEM detection (M13-M15, P25) is not in any published candidate; SOC-CTI.01 is unpublished; no "
              "authorized LANL/CIC intake.",
    "EXP-09": "CTI quality/correlation (M16/M17/M21) is not in the candidate API; genuine BCBCTI and STIX submission are "
              "not authorized; human relevance adjudication is required and unavailable.",
    "EXP-10": "Gated Loghub/LANL/CEIB intake does not exist; F02 ML is service-level only (not integrated) and qualified on "
              "SYNTHETIC data; no preregistered effect or resource bound.",
    "EXP-11": "Requires CEIB annotated reports with human labels and, per D01_INDEPENDENT_EVALUATOR_GUIDE §4.1, two "
              "independent human adjudicators (disagreements resolved with both labels kept). No human adjudicator "
              "participated; no approved genuine LLM (PD-06/PD-07); F02 RAG/NLP not integrated. AI evaluation cannot "
              "replace the human adjudicators.",
}
