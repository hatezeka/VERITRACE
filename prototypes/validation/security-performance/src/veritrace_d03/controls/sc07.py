"""SC-07 Cryptographic Key Management — key identity, purpose, provenance, trust, revocation, binding."""
from __future__ import annotations

import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..framework import Case, ControlHarness, check
from .sc02 import RFC8032_T1, raw_pub


def msg(purpose, digest, signed_at):
    return f"D03-TEST/{purpose}/v1\x00{digest}\x00{signed_at}".encode()


class Harness(ControlHarness):
    control_id = "SC-07"
    target_module = "veritrace_d03.targets.keyverify"
    faulty_variants = {
        "accept_untrusted": "Accepts signatures from untrusted keys",
        "ignore_purpose": "No signature-domain/purpose separation",
        "ignore_revocation": "Ignores key revocation",
        "ignore_binding": "Does not bind the signature to the artifact digest",
    }
    product_prerequisites = [
        "Approved key custody, trust anchors, rotation and revocation policy (PD-04 open)",
        "Package C key-admission decisions resolved (OD-ED-1, OD-K-7, OD-K-9)",
        "Genuine M07/M22/M12 verifier outcomes against integrated proofs and Registry/chain bindings",
    ]
    future_adapter = {"interface": "IF-28 independently executable verifier (unapproved)", "status": "NOT_DEFINED"}
    notes = ["Test-only keys generated per run; no production key or credential is generated or accessed.",
             "Revoked key with unattested signing time yields INDETERMINATE, preserving Package C OD-K-9."]

    def setup(self, ctx):
        r = ctx.rng("sc07")
        mk = lambda: Ed25519PrivateKey.from_private_bytes(r.randbytes(32))
        self.k = {"manifest": mk(), "audit": mk(), "untrusted": mk(), "revoked": mk()}
        self.reg = {
            "d03-test-manifest-1": {"pub": raw_pub(self.k["manifest"]), "purpose": "manifest", "trusted": True,
                                    "provenance": "d03-run-generated", "revoked_at": None},
            "d03-test-audit-1": {"pub": raw_pub(self.k["audit"]), "purpose": "audit", "trusted": True,
                                 "provenance": "d03-run-generated", "revoked_at": None},
            "d03-test-untrusted-1": {"pub": raw_pub(self.k["untrusted"]), "purpose": "manifest", "trusted": False,
                                     "provenance": "unknown", "revoked_at": None},
            "d03-test-revoked-1": {"pub": raw_pub(self.k["revoked"]), "purpose": "manifest", "trusted": True,
                                   "provenance": "d03-run-generated", "revoked_at": 1000},
        }
        self.artifact = b"d03 manifest artifact bytes"

    def fixture(self, ctx):
        return {"registry": self.reg}

    def st(self, key, kid, purpose, signed_at=500, artifact=None, attested=True):
        d = hashlib.sha256(artifact or self.artifact).hexdigest()
        return {"kid": kid, "purpose": purpose, "digest": d, "signed_at": signed_at, "time_attested": attested,
                "sig": self.k[key].sign(msg(purpose, d, signed_at)).hex()}

    def cases(self, ctx):
        A = self.artifact.hex()
        other = b"different artifact".hex()
        c = [
            ("valid", self.st("manifest", "d03-test-manifest-1", "manifest"), A, "manifest", "positive"),
            ("untrusted-key", self.st("untrusted", "d03-test-untrusted-1", "manifest"), A, "manifest", "negative"),
            ("missing-key", self.st("manifest", "d03-test-missing-9", "manifest"), A, "manifest", "negative"),
            ("invalid-key-reference", self.st("manifest", "../etc/passwd", "manifest"), A, "manifest", "invalid"),
            ("audit-key-as-manifest", self.st("audit", "d03-test-audit-1", "audit"), A, "manifest", "negative"),
            ("audit-key-cross-domain-sig", self.st("audit", "d03-test-audit-1", "manifest"), A, "manifest", "negative"),
            ("wrong-key-for-kid", self.st("audit", "d03-test-manifest-1", "manifest"), A, "manifest", "negative"),
            ("revoked-after", self.st("revoked", "d03-test-revoked-1", "manifest", 1500), A, "manifest", "negative"),
            ("revoked-before-attested", self.st("revoked", "d03-test-revoked-1", "manifest", 500), A, "manifest", "boundary"),
            ("revoked-time-unattested", self.st("revoked", "d03-test-revoked-1", "manifest", 500, attested=False), A, "manifest", "boundary"),
            ("digest-binding-mismatch", self.st("manifest", "d03-test-manifest-1", "manifest"), other, "manifest", "negative"),
        ]
        return [Case(f"key-{n}", "verify", {"statement": s, "artifact_hex": art, "purpose": p}, cat)
                for n, s, art, p, cat in c]

    def expected(self, case, ctx):
        """Independent restatement of the fixture key policy."""
        s, art, purpose = case.args["statement"], bytes.fromhex(case.args["artifact_hex"]), case.args["purpose"]
        e = self.reg.get(s["kid"])
        if e is None or not e["trusted"] or e["purpose"] != purpose:
            return "INVALID"
        if hashlib.sha256(art).hexdigest() != s["digest"]:
            return "INVALID"
        priv = next(k for n, k in self.k.items() if raw_pub(k) == e["pub"])
        try:
            priv.public_key().verify(bytes.fromhex(s["sig"]), msg(purpose, s["digest"], s["signed_at"]))
        except InvalidSignature:
            return "INVALID"
        if e["revoked_at"] is not None:
            if not s["time_attested"]:
                return "INDETERMINATE"
            return "INVALID" if s["signed_at"] >= e["revoked_at"] else "VALID"
        return "VALID"

    def conforms(self, case, expected, observed):
        v = observed.get("verdict") if isinstance(observed, dict) else None
        return v == expected, f"verdict {v} != {expected}"

    def oracle_selfcheck(self, ctx):
        sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(RFC8032_T1["sk"]))
        return [check("rfc8032-test1", sk.sign(b"").hex() == RFC8032_T1["sig"]),
                check("domain-separation-distinct", msg("audit", "0", 1) != msg("manifest", "0", 1))]
