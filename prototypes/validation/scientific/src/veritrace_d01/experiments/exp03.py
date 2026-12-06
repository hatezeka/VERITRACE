"""EXP-03 Digital Signature Verification (harness).

Signature verification and key trust are measured separately. The trust store in the
fixtures is a synthetic, independent trust configuration with ephemeral test keys.
Unresolved: PD-04 key lifecycle, OD-ED-1 small/mixed-order keys, revocation policy time.
"""
from __future__ import annotations

import hashlib
import random

from ..adapters import package_c_adapter
from ..hashing import b64d, b64e
from ..metrics import Confusion
from ..oracles import ed25519 as oracle
from ..oracles import vectors
from .base import Case, EngineCheck, Experiment, ParamSpec

KEY_LABELS = ("collector-a", "collector-b", "collector-c-revoked", "outsider")


def _store() -> oracle.TrustStore:
    s = oracle.TrustStore()
    s.add("kid-a", oracle.public_raw(oracle.test_key("collector-a")), ["tenant-a/manifest"])
    s.add("kid-b", oracle.public_raw(oracle.test_key("collector-b")), ["tenant-b/manifest"])
    s.add("kid-c", oracle.public_raw(oracle.test_key("collector-c-revoked")), ["tenant-a/manifest"],
          revoked_at="2026-11-01T00:00:00Z")
    return s


def _decode(inp: dict) -> dict:
    def opt(name):
        v = inp.get(name)
        return None if v is None else b64d(v)
    return {"keyId": inp.get("keyId"), "presentedPublicKey": opt("publicKey"), "manifestDigest": b64d(inp["manifestDigest"]),
            "signature": opt("signature"), "domain": inp["domain"].encode(), "scope": inp["scope"], "at": inp.get("at")}


def reference_sut(inp: dict) -> dict:
    return oracle.evaluate(_decode(inp), _store())


def fault_signature_implies_trust(inp: dict) -> dict:
    """Wrong: treats a mathematically valid signature as trusted origin."""
    out = oracle.evaluate(_decode(inp), _store())
    if out["signature"] == "VALID":
        out.update(trust="VALID", trustReason="TRUSTED", accepted=True)
    return out


def fault_envelope_declared_domain(inp: dict) -> dict:
    """Wrong: verifies under whatever domain the envelope declares (no verifier-fixed domain separation)."""
    d = _decode(inp)
    return oracle.evaluate(d, _store(), expected_domain=d["domain"])


def fault_ignore_revocation(inp: dict) -> dict:
    s = _store()
    for rec in s.keys.values():
        rec["revokedAt"] = None
    return oracle.evaluate(_decode(inp), s)


def fault_any_trusted_key(inp: dict) -> dict:
    """Wrong: accepts if the signature verifies under ANY trusted key, ignoring the key reference and scope."""
    d = _decode(inp)
    s = _store()
    msg = None
    try:
        msg = oracle.signing_message(d["manifestDigest"], d["domain"])
    except ValueError:
        pass
    for rec in s.keys.values():
        if msg is not None and d["signature"] is not None and oracle.verify_signature(rec["publicKey"], msg, d["signature"])[0] == "VALID":
            return {"signature": "VALID", "signatureReason": "MATCH", "trust": "VALID", "trustReason": "TRUSTED",
                    "accepted": True}
    return oracle.evaluate(d, s)


class Exp03(Experiment):
    id = "EXP-03"
    harness_scope = "Ed25519 manifest-signature verdicts and separate key-trust verdicts over synthetic envelopes"
    params = {"messages": ParamSpec(int, 4, 1, 64, "distinct signed manifests")}
    reference_sut = "veritrace_d01.experiments.exp03:reference_sut"
    faults = {
        "signature-implies-trust": "veritrace_d01.experiments.exp03:fault_signature_implies_trust",
        "envelope-declared-domain": "veritrace_d01.experiments.exp03:fault_envelope_declared_domain",
        "ignore-revocation": "veritrace_d01.experiments.exp03:fault_ignore_revocation",
        "any-trusted-key": "veritrace_d01.experiments.exp03:fault_any_trusted_key",
    }
    oracle_modules = [oracle, vectors]

    def definition(self) -> dict:
        return {
            "independentVariables": ["key", "domain", "signature bytes", "trust state", "policy time"],
            "dependentVariables": ["signature outcome", "trust outcome", "acceptance", "latency"],
            "controlled": ["trust fixture (synthetic, independent of envelopes)", "policy clock"],
            "baseline": "hash-only comparator (integrity without origin) — reported as not establishing origin",
            "metrics": ["false acceptance (invalid or untrusted accepted)", "false rejection (valid trusted rejected)",
                        "signature-outcome agreement", "trust-outcome agreement"],
            "failureConditions": ["any invalid or untrusted signature accepted (canonical)"],
            "formalPrerequisites": ["PD-04 key distribution, rotation and revocation decision",
                                    "approved signature envelope (P16)", "trusted time source",
                                    "integrated verifier (M01/M07/M22)", "independent evaluator"],
            "acceptanceThreshold": "canonical: 'No invalid or untrusted signature accepted' (exact invariant); latency has no approved bound",
            "scopeLimit": "Signature validity and key trust are reported separately; ephemeral synthetic keys only, never production keys.",
            "openDecisions": ["PD-04", "OD-ED-1 small-order/mixed-order public keys",
                              "revocation policy time: historical vs current validity"],
        }

    def oracle_self_check(self) -> list[dict]:
        ok, why = vectors.available()
        if not ok:
            return [{"vector": "wycheproof", "pass": False, "detail": why}]
        res = oracle.self_check(vectors.wycheproof_ed25519())
        checks = [{"vector": "wycheproof-ed25519 (non-policy vectors)", "pass": res["counts"]["disagree"] == 0
                   and res["counts"]["agree"] > 0, "counts": res["counts"]}]
        # RFC 8032 §7.1 TEST 1 (empty message)
        sk = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: PLC0415

        key = Ed25519PrivateKey.from_private_bytes(sk)
        pk = oracle.public_raw(key)
        sig = key.sign(b"")
        checks.append({"vector": "RFC8032/TEST1", "pass":
                       pk.hex() == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
                       and sig.hex() == ("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590"
                                         "a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")})
        return checks

    def generate(self, seed: int, params: dict) -> list[Case]:
        rng = random.Random(seed)
        store = _store()
        cases: list[Case] = []

        def add(stratum: str, *, key_label: str | None, key_id: str | None, digest: bytes, sig: bytes | None,
                domain: str = "VERITRACE/MANIFEST/v1", scope: str = "tenant-a/manifest", at: str | None =
                "2026-12-06T00:00:00Z", present_key: bytes | None | str = "omit") -> None:
            inp = {"keyId": key_id, "manifestDigest": b64e(digest), "signature": None if sig is None else b64e(sig),
                   "domain": domain, "scope": scope, "at": at}
            if present_key != "omit":
                inp["publicKey"] = None if present_key is None else b64e(present_key)
            exp = oracle.evaluate(_decode(inp), store)
            cases.append(Case(f"EXP03-{len(cases):04d}", inp, exp, stratum, {"key": key_label}))

        for i in range(params["messages"]):
            h = hashlib.sha256(f"synthetic manifest {seed}/{i}".encode()).digest()
            ka = oracle.test_key("collector-a")
            good = ka.sign(oracle.signing_message(h))
            add("valid", key_label="collector-a", key_id="kid-a", digest=h, sig=good)
            add("modified-message", key_label="collector-a", key_id="kid-a",
                digest=bytes([h[0] ^ 1]) + h[1:], sig=good)
            bad = bytearray(good)
            bad[rng.randrange(64)] ^= 1 << rng.randrange(8)
            add("modified-signature", key_label="collector-a", key_id="kid-a", digest=h, sig=bytes(bad))
            add("wrong-public-key", key_label="collector-a", key_id="kid-b", digest=h, sig=good, scope="tenant-b/manifest")
            out_key = oracle.test_key("outsider")
            add("untrusted-key", key_label="outsider", key_id="kid-unknown", digest=h,
                sig=out_key.sign(oracle.signing_message(h)), present_key=oracle.public_raw(out_key))
            add("untrusted-key", key_label="outsider", key_id="kid-a", digest=h,
                sig=out_key.sign(oracle.signing_message(h)), present_key=oracle.public_raw(out_key))
            add("wrong-scope", key_label="collector-a", key_id="kid-a", digest=h, sig=good, scope="tenant-b/manifest")
            kc = oracle.test_key("collector-c-revoked")
            sc = kc.sign(oracle.signing_message(h))
            add("revoked-key", key_label="collector-c", key_id="kid-c", digest=h, sig=sc, at="2026-12-06T00:00:00Z")
            add("revoked-key-before", key_label="collector-c", key_id="kid-c", digest=h, sig=sc, at="2026-10-01T00:00:00Z")
            add("revoked-policy-time-unknown", key_label="collector-c", key_id="kid-c", digest=h, sig=sc, at=None)
            add("invalid-encoding", key_label="collector-a", key_id="kid-a", digest=h, sig=good[:63])
            add("invalid-encoding", key_label="collector-a", key_id="kid-a", digest=h, sig=good + b"\x00")
            add("invalid-encoding", key_label="collector-a", key_id="kid-a", digest=h, sig=good,
                present_key=oracle.public_raw(ka)[:31])
            add("missing-key-reference", key_label="collector-a", key_id=None, digest=h, sig=good)
            add("missing-signature", key_label="collector-a", key_id="kid-a", digest=h, sig=None)
            add("domain-mismatch", key_label="collector-a", key_id="kid-a", digest=h,
                sig=ka.sign(oracle.signing_message(h, b"VERITRACE/CHECKPOINT/v1")))
            add("domain-mismatch", key_label="collector-a", key_id="kid-a", digest=h,
                sig=ka.sign(oracle.signing_message(h, b"VERITRACE/CHECKPOINT/v1")), domain="VERITRACE/CHECKPOINT/v1")
            add("domain-mismatch", key_label="collector-a", key_id="kid-a", digest=h, sig=ka.sign(h))
        return cases

    def metrics(self, cases, results) -> dict:
        truth = [c.expected["accepted"] for c in cases]
        pred = [bool((r := results.get(c.case_id)) and r.ok and r.output.get("accepted")) for c in cases]
        cm = Confusion.from_labels(truth, pred)
        sig_agree = sum(1 for c in cases if (r := results.get(c.case_id)) and r.ok
                        and r.output.get("signature") == c.expected["signature"])
        trust_agree = sum(1 for c in cases if (r := results.get(c.case_id)) and r.ok
                          and r.output.get("trust") == c.expected["trust"])
        return {"acceptance": cm.to_json(), "falseAcceptances": cm.fp, "falseRejections": cm.fn,
                "signatureOutcomeAgreement": f"{sig_agree}/{len(cases)}",
                "trustOutcomeAgreement": f"{trust_agree}/{len(cases)}",
                "note": "positive class = accepted (valid signature AND trusted key in scope at policy time)"}

    def engine_checks(self, cases):
        adapter = package_c_adapter("package-c:engine-F-ed25519", "veritrace_d01.engines.package_c:ed25519_manifest")

        def engine_input_filter(c: Case) -> bool:
            # Package C engine F verifies the VERITRACE manifest message only; trust is external to it.
            return c.input.get("domain") == "VERITRACE/MANIFEST/v1"

        def compare(case, out):
            # Compare the signature dimension only, by success vs non-success (engine reports malformed
            # encodings as INDETERMINATE where the D01 oracle reports INVALID: classification difference).
            want_valid = case.expected["signature"] == "VALID"
            return ((out.get("outcome") == "VALID") == want_valid, f"engine {out} vs oracle {case.expected['signature']}")

        return [EngineCheck(_with_resolved_key(adapter), engine_input_filter,
                            "Package C engine F, signature dimension only (success vs non-success)", compare)]

    def historical(self) -> list[dict]:
        return [{"package": "C", "commit": "abc5b7a4b4e5594502e04742524b4d075ae79ffb",
                 "claim": "Engine F Ed25519 with Wycheproof and RFC 8032 vectors; signer_trust always non-VALID",
                 "rerunHere": False, "evidenceLevel": "HISTORICAL_PUBLISHED_PROTOTYPE_EVIDENCE"},
                {"package": "A", "commit": "25e2f4cb1f4e4f5a7f584fdad79c97e4aef4a8e4",
                 "claim": "Actual browser Ed25519 verification on synthetic packages (not re-executed)",
                 "rerunHere": False, "evidenceLevel": "HISTORICAL_PUBLISHED_PROTOTYPE_EVIDENCE"}]


def _with_resolved_key(adapter):
    """Package C needs an explicit public key; resolve the referenced key from the synthetic store
    *outside* the engine (the engine does not evaluate trust). ``adapter.map_input`` is the single
    mapping used both by isolated execution and by in-process tests."""
    original = adapter.execute
    store = _store()

    def map_input(inp: dict) -> dict:
        inp = dict(inp)
        if inp.get("publicKey") is None and inp.get("keyId") in store.keys:
            inp["publicKey"] = b64e(store.keys[inp["keyId"]]["publicKey"])
        return inp

    def execute(cases, limits):
        return original([{"caseId": c["caseId"], "input": map_input(c["input"])} for c in cases], limits)

    adapter.map_input = map_input
    adapter.execute = execute
    return adapter
