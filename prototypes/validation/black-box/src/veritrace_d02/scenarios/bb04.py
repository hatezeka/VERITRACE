"""BB-04 Invalid Signature and Untrusted Signing Key."""
from __future__ import annotations

from ..digests import b64
from ..oracles import ed25519 as E
from ..protocol import Step
from .base import FaultDef, Scenario, expect_eq, package_c_spec, resp


class BB04(Scenario):
    ID = "BB-04"
    TARGET_MODULE = "veritrace_d02.targets.bb04"
    FAULTS = [
        FaultDef("SelfSuppliedTrust", "self-supplied-key-trusted", "Package-supplied public key establishes its own trust."),
        FaultDef("AnyDomain", "missing-domain-separation", "Accepts signatures over the bare digest or another domain."),
        FaultDef("CollapsedOutcomes", "invalid-and-untrusted-collapsed", "Untrusted signer reported as invalid signature."),
        FaultDef("KeyIdOnly", "trust-by-key-id-only", "Trusts the keyId but verifies with package-supplied bytes."),
        FaultDef("IgnoresRevocation", "revoked-key-trusted", "Revoked evaluator trust-store key still trusted."),
    ]
    CONTRACT = {
        "fixtureContract": "D02 PROTOTYPE; signature envelope, key distribution and rotation are PD-04; Ed25519 key admission OD-ED-1.",
        "operations": {"verify_signature": {
            "in": ["manifestSha256", "algorithm", "signatureB64", "keyId?", "publicKeyB64? (package-supplied)",
                   "meta.trust.trustedKeys (evaluator-configured trust store: keyId, pub, status)"],
            "out": ["signature (VALID|INVALID|MISSING|INDETERMINATE)", "trust (VALID|UNTRUSTED|MISSING)"]}},
        "message": "VERITRACE/MANIFEST/v1 || 0x00 || H_M (Package C engine F prototype convention)",
        "observable": "Invalid signature and untrusted signer are distinguishable; package key never establishes trust.",
    }
    FORMAL_PREREQUISITES = [
        "Approved signature envelope, key distribution, rotation and revocation (PD-04, SC-07, SC-17)",
        "Ed25519 key admission policy decision (OD-ED-1)",
        "Independent verifier (M22, P24) with evaluator-supplied trust configuration",
    ]
    SCOPE_LIMITS = ["Synthetic laboratory keys only; no production credentials or private keys."]

    def generate(self, gen, ctx):
        cases = []
        for v in range(ctx.variants):
            ks = {name: E.lab_key(f"{ctx.seed}|{gen.ident('k')}") for name in ("trusted", "other", "revoked", "self")}
            kid = {n: gen.ident("kid") for n in ks}
            store = {kid["trusted"]: {"keyId": kid["trusted"], "pub": E.pub_bytes(ks["trusted"]).hex(), "status": "ACTIVE"},
                     kid["revoked"]: {"keyId": kid["revoked"], "pub": E.pub_bytes(ks["revoked"]).hex(), "status": "REVOKED"}}
            meta = {"trust": {"trustedKeys": [dict(x, publicKeyB64=b64(bytes.fromhex(x["pub"]))) for x in store.values()]}}
            hm = gen.blob(32).hex()
            sig = {n: k.sign(E.message(hm)) for n, k in ks.items()}

            def add(cat, *, sigb, key_id=None, pkg=None, alg="ed25519", scored=True, manifest=hm):
                exp = E.expected(algorithm=alg, sig=sigb, key_id=key_id, package_pub=pkg, trust_store=store, manifest_hex=manifest)
                payload = {"manifestSha256": manifest, "algorithm": alg, "signatureB64": b64(sigb) if sigb is not None else None,
                           "__meta__": meta}
                if key_id:
                    payload["keyId"] = key_id
                if pkg is not None:
                    payload["publicKeyB64"] = b64(pkg)
                cases.append(self.make_case(gen, [Step("request", "verify_signature", payload)],
                                            {"category": cat, **exp}, scored=scored))

            P = E.pub_bytes
            add("valid-trusted-keyid", sigb=sig["trusted"], key_id=kid["trusted"])
            add("valid-trusted-by-key-bytes", sigb=sig["trusted"], pkg=P(ks["trusted"]))
            other_hm = gen.blob(32).hex()
            add("modified-signed-content", sigb=sig["trusted"], key_id=kid["trusted"], manifest=other_hm)
            bad = bytearray(sig["trusted"])
            bad[gen.randint(0, 63)] ^= 1 << gen.randint(0, 7)
            add("modified-signature", sigb=bytes(bad), key_id=kid["trusted"])
            add("incorrect-public-key", sigb=sig["other"], key_id=kid["trusted"])
            add("untrusted-package-key", sigb=sig["self"], pkg=P(ks["self"]))
            add("self-supplied-keyid-and-key", sigb=sig["self"], key_id=kid["self"], pkg=P(ks["self"]))
            add("trusted-keyid-with-substituted-key", sigb=sig["other"], key_id=kid["trusted"], pkg=P(ks["other"]))
            add("revoked-key", sigb=sig["revoked"], key_id=kid["revoked"])
            add("missing-key-reference", sigb=sig["trusted"])
            add("missing-signature", sigb=None, key_id=kid["trusted"])
            add("unsupported-algorithm", sigb=sig["trusted"], key_id=kid["trusted"], alg="ecdsa-p256-sha256")
            add("truncated-signature", sigb=sig["trusted"][:63], key_id=kid["trusted"])
            add("no-domain-separation", sigb=ks["trusted"].sign(bytes.fromhex(hm)), key_id=kid["trusted"])
            add("wrong-domain", sigb=ks["trusted"].sign(b"VERITRACE/CUSTODY/v1\x00" + bytes.fromhex(hm)), key_id=kid["trusted"])
            if v == 0:
                # OD-ED-1 diagnostic: small-order (identity) public key with identity-R, S=0 signature.
                ident = bytes([1] + [0] * 31)
                add("diagnostic-od-ed-1-small-order-key", sigb=ident + bytes(32), pkg=ident, scored=False)
        return cases

    def oracle_selfcheck(self):
        return E.selfcheck()

    def check(self, case, ref, obs, extra):
        r = resp(obs, 0)
        if ref["category"].startswith("diagnostic"):
            return [f"diagnostic: target signature={r.get('signature')} trust={r.get('trust')}; "
                    f"OpenSSL oracle signature={ref['signature']}; OD-ED-1 unresolved"]
        reasons = []
        expect_eq(reasons, "signature", r.get("signature"), ref["signature"])
        expect_eq(reasons, "trust", r.get("trust"), ref["trust"])
        return reasons

    def metamorphic(self, cases, correct_obs):
        # MR: adding an untrusted public key (package-supplied) must never establish trusted authenticity.
        rel = [c for c in cases if c.reference["category"] in ("untrusted-package-key", "self-supplied-keyid-and-key")]
        ok = all((correct_obs[c.case.token][0].get("response") or {}).get("trust") != "VALID" and c.reference["trust"] == "UNTRUSTED"
                 for c in rel)
        return [{"name": "untrusted-key-never-establishes-trust", "ok": ok, "n": len(rel)}]

    def reference_engine_targets(self, config):
        def comparable(c):
            st = c.case.steps[0].payload
            return "publicKeyB64" in st and "keyId" not in st and st["algorithm"] == "ed25519" and st["signatureB64"]
        return [(package_c_spec(config), comparable)]

    def check_reference(self, case, ref, obs):
        got = (obs[0].get("response") or {}).get("signature")
        if ref["category"].startswith("diagnostic"):
            return "DIAGNOSTIC", [f"engine F signature={got}; OD-ED-1 unresolved"]
        return ("AGREE" if got == ref["signature"] else "DISAGREE"), [f"engine F signature={got}"]
