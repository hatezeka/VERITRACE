"""MEC04 obligations O1-O6 and F01-K-01 against the actual Engine C and Engine K implementations."""

from __future__ import annotations

import hashlib
import json
import random

import pytest
from conftest import EVIDENCE_P0401, SEED, load_json

from veritrace_c03 import verifier as V
from veritrace_c03.common import Outcome, R, check
from veritrace_c03.trustconfig import (KeyTrustStore, TrustConfiguration, TrustedExternalReference,
                                       TrustedKeyBinding)
from veritrace_f01 import k_obligations as KO
from veritrace_math import jcs, registry, signature
from veritrace_math.registry import Representation

TEN = "tenant-f01"
EVIDENCE = b"synthetic evidence bytes for F01\n"
H_E = hashlib.sha256(EVIDENCE).hexdigest()


def manifest(raw_hex=H_E, extra=None) -> bytes:
    doc = {"schema": KO.EVIDENCE_MANIFEST_V1, "original": {"sha256": raw_hex, "size": len(EVIDENCE)},
           "tenant": TEN, **(extra or {})}
    return jcs.canonicalize_value(doc)


def pkg(mbytes: bytes, **kw) -> V.VerificationPackage:
    return V.VerificationPackage(V.PACKAGE_FORMAT, TEN, "ev-1", "1", evidence_bytes=kw.pop("evidence", EVIDENCE),
                                 manifest_bytes=mbytes, claimed_manifest_digest=jcs.jcs_sha256(mbytes).hex(), **kw)


def by(report):
    return report.by_name()


CFG = TrustConfiguration("cfg-f01")
REQ = frozenset({"raw_sha256", "manifest_digest"})


# ----------------------------------------------------------------- O1
def test_o1_nested_binding_verifies_tamper_and_absence():
    pol = KO.product_comparator_policy(REQ)
    assert by(V.verify_package(pkg(manifest()), pol, CFG))["raw_sha256"].outcome is Outcome.VALID
    flipped = bytearray(EVIDENCE)
    flipped[3] ^= 1
    assert by(V.verify_package(pkg(manifest(), evidence=bytes(flipped)), pol, CFG))["raw_sha256"].outcome \
        is Outcome.INVALID
    m = jcs.canonicalize_value({"schema": KO.EVIDENCE_MANIFEST_V1, "original": {"size": 1}})
    c = by(V.verify_package(pkg(m), pol, CFG))["raw_sha256"]
    assert c.outcome is Outcome.INDETERMINATE and c.reason == R.MALFORMED_REFERENCE.value


def test_o1_historical_default_is_unchanged():
    pol = V.VerificationPolicy("p", "1", REQ, "manifest-signing")
    c = by(V.verify_package(pkg(manifest()), pol, CFG))["raw_sha256"]
    assert c.outcome is Outcome.INDETERMINATE and c.reason == R.CONTRACT_UNRESOLVED.value  # MEC04 L1 behaviour


@pytest.mark.parametrize("pointer,doc,ok", [
    ("/a~1b/c~0d", {"a/b": {"c~d": H_E}}, True), ("/list/1", {"list": ["x", H_E]}, True),
    ("/list/01", {"list": ["x", H_E]}, False), ("/list/-", {"list": [H_E]}, False), ("/missing", {}, False),
])
def test_o1_rfc6901_pointer_semantics(pointer, doc, ok):
    pol = V.VerificationPolicy("p", "1", REQ, "manifest-signing", manifest_raw_digest_pointer=pointer)
    c = by(V.verify_package(pkg(jcs.canonicalize_value(doc)), pol, CFG))["raw_sha256"]
    assert (c.outcome is Outcome.VALID) is ok


def test_o1_field_and_pointer_are_exclusive():
    with pytest.raises(Exception):
        V.VerificationPolicy("p", "1", REQ, "s", manifest_raw_digest_field="x", manifest_raw_digest_pointer="/x")


# ----------------------------------------------------------------- O2
def test_o2_non_canonical_manifest_representation():
    canonical = manifest()
    spaced = json.dumps(json.loads(canonical), indent=2).encode()  # same JSON value (MEC04 case L3)
    assert jcs.jcs_sha256(spaced) == jcs.jcs_sha256(canonical)
    strict = by(V.verify_package(pkg(spaced), KO.product_comparator_policy(REQ), CFG))["manifest_digest"]
    assert strict.outcome is Outcome.INVALID  # aligned with the product's stricter rule
    hist = by(V.verify_package(pkg(spaced), V.VerificationPolicy("p", "1", REQ, "s"), CFG))["manifest_digest"]
    assert hist.outcome is Outcome.VALID  # historical value-only behaviour preserved under the default policy
    assert by(V.verify_package(pkg(canonical), KO.product_comparator_policy(REQ), CFG))["manifest_digest"].outcome \
        is Outcome.VALID


# ----------------------------------------------------------------- F01-K-01 and O5
REF = TrustedExternalReference(31337, b"\x11" * 32, "0x" + "ab" * 20, "lab reference (synthetic)")


def ext(index: int) -> V.ExternalClaim:
    return V.ExternalClaim(V.ObservationSource.TRUSTED_REFERENCE_RECORD, "synthetic", chain_id=31337,
                           genesis_hash="11" * 32, contract_address="0x" + "ab" * 20, version_index=index)


def test_k01_package_declared_expected_index_cannot_vouch_for_itself():
    """A forged package declares expected index == the observed index 5. Historical rule: VALID.
    F01 policy (trusted index 0, as the product observes in the creation event): INVALID."""
    cfg = TrustConfiguration("cfg", external=REF)
    req = frozenset({"external_contract_binding"})
    p = pkg(manifest(), external=ext(5), expected_version_index=5)
    hist = by(V.verify_package(p, V.VerificationPolicy("p", "1", req, "s"), cfg))["external_contract_binding"]
    assert hist.outcome is Outcome.VALID  # the defect, reproduced
    fixed = V.VerificationPolicy("p", "1", req, "s", trusted_expected_version_index=0)
    c = by(V.verify_package(p, fixed, cfg))["external_contract_binding"]
    assert c.outcome is Outcome.INVALID and c.reason == R.WRONG_VERSION.value
    ok = by(V.verify_package(pkg(manifest(), external=ext(0), expected_version_index=7), fixed, cfg))
    assert ok["external_contract_binding"].outcome is Outcome.VALID  # package value ignored when policy set


# ----------------------------------------------------------------- O3
def test_o3_engine_k_is_declared_an_offline_comparator():
    fields = set(V.ExternalClaim.__dataclass_fields__)
    assert not fields & {"receipt", "transaction", "event", "confirmations", "block_hash"}
    pol = V.VerificationPolicy("p", "1", frozenset({"external_live_read"}), "s")
    c = by(V.verify_package(pkg(manifest()), pol, CFG))["external_live_read"]
    assert c.outcome is Outcome.UNAVAILABLE and c.reason == R.LIVE_READ_NOT_PERFORMED.value
    assert V.verify_package(pkg(manifest()), pol, CFG).disposition != "VERIFIED_IN_DECLARED_SCOPE"


# ----------------------------------------------------------------- O4
def test_o4_l5_aligns_when_a_trust_store_is_configured():
    seed = bytes(range(32))
    m = manifest()
    sig = signature.sign_manifest_digest_for_testing(seed, jcs.jcs_sha256(m))
    other = TrustedKeyBinding("other-key", signature.public_key_from_seed(bytes(32)), TEN,
                              frozenset({"manifest-signing"}), "anchor-1")
    cfg = TrustConfiguration("cfg", keys=KeyTrustStore((other,), "synthetic store"))
    p = pkg(m, signature=sig, key_ref="k-absent", package_public_key=signature.public_key_from_seed(seed))
    req = frozenset({"ed25519_signature", "signer_trust"})
    st = by(V.verify_package(p, V.VerificationPolicy("p", "1", req, "manifest-signing"), cfg))["signer_trust"]
    assert st.outcome is Outcome.UNTRUSTED  # = product FAILED (manifest_signer_trust UNTRUSTED)
    st0 = by(V.verify_package(p, V.VerificationPolicy("p", "1", req, "manifest-signing"), CFG))["signer_trust"]
    assert st0.reason == R.TRUST_NOT_CONFIGURED.value  # MEC04 L5 reproduction: no store configured


def test_o4_e4_untrusted_network_maps_to_untrusted():
    c = check("external_chain_identity", Outcome.INVALID, R.WRONG_CHAIN)
    a = KO.align_outcome(c, observed_network_in_trusted_set=False, package_declared_chain_matches_observation=True)
    assert (a.outcome, a.reason, a.rule) == (Outcome.UNTRUSTED, "UNTRUSTED_NETWORK", "O4-2")
    a = KO.align_outcome(c, observed_network_in_trusted_set=False, package_declared_chain_matches_observation=False)
    assert a.outcome is Outcome.INVALID  # contradiction of the package's own declaration stays INVALID


def test_o4_alignment_never_crosses_the_failure_boundary():
    rnd = random.Random(SEED + 40)
    names = ["external_chain_identity", "signer_trust", "raw_sha256", "registry_contract"]
    for _ in range(3000):
        o = rnd.choice(list(Outcome))
        reason = R.MATCH if o is Outcome.VALID else rnd.choice([r for r in R if r is not R.MATCH])
        c = check(rnd.choice(names), o, reason)
        a = KO.align_outcome(c, observed_network_in_trusted_set=rnd.choice([True, False, None]),
                             package_declared_chain_matches_observation=rnd.choice([True, False, None]))
        assert KO.disposition_class(a.outcome) == KO.disposition_class(o)
        assert a.outcome is not Outcome.VALID or o is Outcome.VALID


# ----------------------------------------------------------------- O6 (genuine preserved evidence)
@pytest.fixture(scope="module")
def p0401():
    fx = load_json(EVIDENCE_P0401 / "SYNTHETIC_FIXTURES.json")
    rpc = {}
    for line in (EVIDENCE_P0401 / "RPC_EVIDENCE.jsonl").read_text().splitlines():
        rec = json.loads(line)
        if rec["label"].endswith("-commitment") and rec["request"]["method"] == "eth_call":
            rpc[rec["label"][: -len("-commitment")]] = rec["response"]["result"]
    return fx, rpc


def _fixtures(fx):
    return fx["valid"]


def test_o6_registry_stored_text_ratification_over_17_genuine_commitments(p0401):
    fx, rpc = p0401
    items = _fixtures(fx)
    assert len(items) == 17 and len(rpc) == 17
    stored_ok = admitted = lemma = orig_ok = 0
    not_admitted = []
    for f in items:
        name = f["fixture"]
        submitted = f["inputUtf8"].encode("utf-8")
        stored = f["pinnedRootUtf8"].encode("utf-8")
        word = rpc[name]
        r = registry.verify_registry_contract(onchain_checksum=word,
                                              approved_representation=Representation.REGISTRY_STORED_TEXT,
                                              candidate=stored)
        stored_ok += r.is_valid
        orig_ok += registry.verify_representation(Representation.ORIGINAL_BYTES, submitted, word).is_valid
        if KO.admitted_under_p0403l(submitted):
            admitted += 1
            lemma += KO.representation_lemma_holds(submitted)
            assert registry.verify_representation(Representation.ORIGINAL_BYTES, submitted, word).is_valid
        else:
            not_admitted.append(name)
    assert (stored_ok, orig_ok, admitted, lemma) == (17, 16, 16, 16)
    assert not_admitted == ["configuration-change"]


def test_o6_lemma_property_on_random_admitted_payloads():
    rnd = random.Random(SEED + 41)
    for _ in range(2000):
        body = json.dumps({"k": rnd.random(), "s": "x" * rnd.randint(0, 9), "n": [1, 2]},
                          separators=(rnd.choice([",", ", "]), rnd.choice([":", ": "]))).encode()
        assert KO.representation_lemma_holds(body)
        padded = rnd.choice([b" ", b"\n", b"\t", b"\r\n"]) + body
        assert not KO.admitted_under_p0403l(padded)
        assert registry.observed_root_text_model(padded) != padded
