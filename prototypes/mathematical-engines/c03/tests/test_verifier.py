"""Engine K: the twenty CLAUDE.C03 adversarial cases, SM-02, external comparison and composition.

Every expected outcome of a cryptographic check is recomputed by `oracles.verifier_oracle`
(hashlib / rfc8785 / cryptography directly), never by the engines under test. The world is SYNTHETIC.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json

import pytest
from hypothesis import given
from hypothesis import strategies as st
from oracles import verifier_oracle as VO

from veritrace_math import hashchain, merkle, signature
from veritrace_math.registry import Representation
from veritrace_c02.graph import NodeType
from veritrace_c03 import trust
from veritrace_c03 import verifier as v
from veritrace_c03 import workflow as wf
from veritrace_c03.common import Outcome, ValidationError, check, ok
from veritrace_c03.trustconfig import (KeyTrustStore, TrustConfiguration, TrustedChainCheckpoint,
                                       TrustedKeyBinding, TrustedMerkleCheckpoint)

W = wf.build_world(8, batch_cap=4)
CFG = wf.reference_config(W)
POL = wf.reference_policy(W)
I = 3
REQ = set(POL.required_checks)


def verify(pkg=None, pol=POL, cfg=CFG, **over):
    return v.verify_package(pkg if pkg is not None else wf.package(W, I, **over), pol, cfg)


def oc(rep, name):
    c = rep.by_name()[name]
    return c.outcome.value, c.reason


def assert_composed(rep):
    outcomes = {c.check: c.outcome.value for c in rep.checks if not c.check.startswith(v.INFORMATIONAL_PREFIX)}
    assert rep.disposition == VO.disposition(outcomes, set(rep.required))


# ---------------------------------------------------------------- clean runs


@pytest.mark.parametrize("i", range(W.n))
def test_every_clean_package_verifies_in_declared_scope(i):
    rep = v.verify_package(wf.package(W, i), POL, CFG)
    assert rep.disposition == "VERIFIED_IN_DECLARED_SCOPE"
    assert all(rep.by_name()[n].is_valid for n in REQ)
    assert {c.check for c in rep.checks} == set(v.ALL_CHECKS)
    assert [h[1] for h in rep.run_history] == ["LOCAL_CHECKED", "EXTERNAL_PENDING", "COMPLETED"]
    assert rep.computed_manifest_digest == VO.jcs_digest(W.manifests[i]).hex()
    assert_composed(rep)


def test_clean_world_matches_oracle_facts():
    for i in range(W.n):
        assert VO.raw_ok(W.evidence[i], W.manifests[i], "rawSha256")
        assert VO.manifest_ok(W.manifests[i], W.h_m[i].hex())
        assert VO.signature_ok(W.public_key, W.manifests[i], W.sigs[i])
        b, idx = W.member_of[f"ev-{i}"]
        assert VO.inclusion_ok(W.h_m[i], idx, b.tree_size, list(b.proofs[idx]), b.root)
    assert [e.head for e in W.chain] == VO.chain_heads(W.h_m)


def test_report_is_deterministic_and_serializable():
    a, b = verify(), verify()
    assert a.to_dict() == b.to_dict()
    d = json.loads(json.dumps(a.to_dict()))
    assert "PROTOTYPE" in d["inputModel"] and "No live" in d["scope"]
    assert any("SYNTHETIC" in x for x in d["trustAssumptions"])


# ------------------------------------------------------- 20 adversarial cases


@given(st.integers(0, 10_000), st.integers(1, 255))
def test_01_single_byte_mutation(pos, mask):
    data = bytearray(W.evidence[I])
    data[pos % len(data)] ^= mask
    rep = verify(evidence_bytes=bytes(data))
    assert VO.raw_ok(bytes(data), W.manifests[I], "rawSha256") is False
    assert oc(rep, "raw_sha256") == ("INVALID", "CONTENT_MISMATCH")
    assert rep.disposition == "FAILED_INVALID"
    assert rep.by_name()["manifest_digest"].is_valid  # other checks are still reported independently


def test_02_modified_manifest():
    m = json.loads(W.manifests[I])
    m["size"] += 1
    mod = json.dumps(m).encode()
    rep = verify(manifest_bytes=mod)
    assert not VO.manifest_ok(mod, W.h_m[I].hex()) and not VO.signature_ok(W.public_key, mod, W.sigs[I])
    for name in ("manifest_digest", "ed25519_signature", "merkle_inclusion", "chain_membership"):
        assert oc(rep, name)[0] == "INVALID", name
    assert rep.by_name()["raw_sha256"].is_valid and rep.disposition == "FAILED_INVALID"
    assert_composed(rep)


def test_03_incorrect_manifest_hash():
    wrong = hashlib.sha256(b"other").hexdigest()
    rep = verify(claimed_manifest_digest=wrong)
    assert not VO.manifest_ok(W.manifests[I], wrong)
    assert oc(rep, "manifest_digest") == ("INVALID", "CONTENT_MISMATCH")
    assert rep.by_name()["ed25519_signature"].is_valid  # computed H_M is used, not the claimed one
    assert rep.disposition == "FAILED_INVALID"


@given(st.integers(0, 63), st.integers(1, 255))
def test_04_altered_signature(pos, mask):
    sig = bytearray(W.sigs[I])
    sig[pos] ^= mask
    rep = verify(signature=bytes(sig))
    expected = "VALID" if VO.signature_ok(W.public_key, W.manifests[I], bytes(sig)) else "INVALID"
    assert oc(rep, "ed25519_signature")[0] == expected == "INVALID"
    assert rep.disposition == "FAILED_INVALID"


def test_05_incorrect_signing_key():
    seed = hashlib.sha256(b"attacker").digest()
    pub = signature.public_key_from_seed(seed)
    sig = signature.sign_manifest_digest_for_testing(seed, W.h_m[I])
    assert VO.signature_ok(pub, W.manifests[I], sig) and not VO.signature_ok(W.public_key, W.manifests[I], sig)
    rep = verify(signature=sig, package_public_key=pub)
    c = rep.by_name()["ed25519_signature"]
    assert (c.outcome, c.reason) == (Outcome.INVALID, "INVALID_SIGNATURE")
    assert c.observed["packageKeyDiffersFromBinding"] is True
    assert rep.by_name()["signer_trust"].is_valid and rep.disposition == "FAILED_INVALID"


def test_06_missing_key_trust_information():
    rep = verify(cfg=wf.reference_config(W, keys=False))
    assert oc(rep, "signer_trust") == ("INDETERMINATE", "TRUST_NOT_CONFIGURED")
    c = rep.by_name()["ed25519_signature"]
    assert c.is_valid and "not trusted" in c.observed["keySource"]
    assert rep.disposition == "UNRESOLVED"
    rep = verify(key_ref=None)
    assert oc(rep, "signer_trust") == ("INDETERMINATE", "MISSING_REFERENCE") and rep.disposition == "UNRESOLVED"
    rep = verify(key_ref="unknown-key")
    assert oc(rep, "signer_trust") == ("UNTRUSTED", "UNTRUSTED_KEY") and rep.disposition == "FAILED_UNTRUSTED"


@given(st.data())
def test_07_tampered_merkle_proof(data):
    b, idx = W.member_of[f"ev-{I}"]
    proof = list(b.proofs[idx])
    k = data.draw(st.integers(0, len(proof) - 1))
    bit = data.draw(st.integers(0, 255))
    p = bytearray(proof[k])
    p[bit % 32] ^= 1 << (bit % 8)
    proof[k] = bytes(p)
    assert not VO.inclusion_ok(W.h_m[I], idx, b.tree_size, proof, b.root)
    rep = verify(merkle=v.MerkleClaim(b.batch_ref, idx, b.tree_size, tuple(proof), b.root))
    assert oc(rep, "merkle_inclusion")[0] == "INVALID" and rep.disposition == "FAILED_INVALID"


def test_08_incorrect_root():
    b, idx = W.member_of[f"ev-{I}"]
    bad = hashlib.sha256(b"root").digest()
    claim = v.MerkleClaim(b.batch_ref, idx, b.tree_size, b.proofs[idx], bad)
    assert oc(verify(merkle=claim), "merkle_inclusion") == ("INVALID", "ROOT_MISMATCH")
    no_cp = wf.reference_config(W, merkle_cp=False)
    assert oc(verify(merkle=claim, cfg=no_cp), "merkle_inclusion")[0] == "INVALID"
    # A correct proof against a package-supplied root is only UNTRUSTED without a trusted checkpoint.
    rep = verify(cfg=no_cp)
    assert oc(rep, "merkle_inclusion") == ("UNTRUSTED", "UNTRUSTED_ROOT") and rep.disposition == "FAILED_UNTRUSTED"


def test_09_incorrect_tree_size():
    b, idx = W.member_of[f"ev-{I}"]
    claim = v.MerkleClaim(b.batch_ref, idx, b.tree_size + 1, b.proofs[idx], b.root)
    assert oc(verify(merkle=claim), "merkle_inclusion") == ("INVALID", "TREE_SIZE_MISMATCH")


def test_10_mismatched_trusted_checkpoint():
    wrong = TrustedChainCheckpoint(wf.TENANT, wf.STREAM, wf.EPOCH, len(W.chain), hashlib.sha256(b"h").digest(),
                                   "SYNTHETIC mismatching head")
    cfg = dataclasses.replace(CFG, chain_checkpoints=(wrong,))
    ents = [(e.position, e.manifest_digest, e.previous_head, e.head) for e in W.chain]
    assert VO.chain_outcome(ents, wrong.head, wrong.length) == "INVALID"
    assert oc(verify(cfg=cfg), "hash_chain") == ("INVALID", "CONTENT_MISMATCH")
    both = dataclasses.replace(CFG, chain_checkpoints=CFG.chain_checkpoints + (wrong,))
    assert oc(verify(cfg=both), "hash_chain") == ("INDETERMINATE", "CONFLICTING_EVIDENCE")
    b, _ = W.member_of[f"ev-{I}"]
    mcp = TrustedMerkleCheckpoint(wf.TENANT, b.batch_ref, b.tree_size, hashlib.sha256(b"x").digest(), "SYNTHETIC")
    cfg = dataclasses.replace(CFG, merkle_checkpoints=CFG.merkle_checkpoints + (mcp,))
    assert oc(verify(cfg=cfg), "merkle_inclusion") == ("INDETERMINATE", "CONFLICTING_EVIDENCE")


@pytest.mark.parametrize("k", range(8))
def test_11_broken_chain(k):
    ents = list(W.chain)
    ents[k] = dataclasses.replace(ents[k], head=hashlib.sha256(b"forged").digest())
    tup = [(e.position, e.manifest_digest, e.previous_head, e.head) for e in ents]
    assert VO.chain_outcome(tup, W.chain[-1].head, len(W.chain)) == "INVALID"
    rep = verify(chain=v.ChainClaim(wf.TENANT, wf.STREAM, wf.EPOCH, tuple(ents), I + 1))
    c = rep.by_name()["hash_chain"]
    assert c.outcome is Outcome.INVALID and rep.disposition == "FAILED_INVALID"
    assert c.observed["firstFailure"] == k + 1  # the break is localized to the forged link


def test_12_truncated_chain_without_trusted_head():
    seg = tuple(W.chain[:5])
    tup = [(e.position, e.manifest_digest, e.previous_head, e.head) for e in seg]
    assert VO.chain_outcome(tup, None, None) == "MISSING"
    rep = verify(chain=v.ChainClaim(wf.TENANT, wf.STREAM, wf.EPOCH, seg, I + 1),
                 cfg=wf.reference_config(W, chain_cp=False))
    assert oc(rep, "hash_chain") == ("MISSING", "MISSING_REFERENCE")
    assert rep.disposition == "UNRESOLVED"  # never VERIFIED: tail truncation cannot be excluded
    rep = verify(chain=v.ChainClaim(wf.TENANT, wf.STREAM, wf.EPOCH, seg, I + 1))
    assert VO.chain_outcome(tup, W.chain[-1].head, len(W.chain)) == "INVALID"
    assert oc(rep, "hash_chain")[0] == "INVALID"


def test_13_reordered_entries():
    ents = list(W.chain)
    ents[2], ents[3] = ents[3], ents[2]
    tup = [(e.position, e.manifest_digest, e.previous_head, e.head) for e in ents]
    assert VO.chain_outcome(tup, W.chain[-1].head, len(W.chain)) == "INVALID"
    rep = verify(chain=v.ChainClaim(wf.TENANT, wf.STREAM, wf.EPOCH, tuple(ents), I + 1))
    assert oc(rep, "hash_chain") == ("INVALID", "INVALID_REFERENCE")
    rebuilt = hashchain.build_chain([W.h_m[1], W.h_m[0]] + W.h_m[2:])  # internally valid, but reordered
    rep = verify(chain=v.ChainClaim(wf.TENANT, wf.STREAM, wf.EPOCH, tuple(rebuilt), I + 1))
    assert oc(rep, "hash_chain") == ("INVALID", "CONTENT_MISMATCH")  # trusted head exposes the reordering


def _prov(**kw):
    return dataclasses.replace(wf.package(W, I).provenance, **kw)


def test_14_missing_provenance_references():
    for drop in (NodeType.AGENT, NodeType.EVIDENCE):
        nodes = tuple(n for n in W.graph_nodes if not (n.id.node_type is drop and
                                                        (drop is NodeType.AGENT or n.id == W.evidence_node(I))))
        rep = verify(provenance=_prov(nodes=nodes))
        assert oc(rep, "provenance_lineage") == ("MISSING", "MISSING_REFERENCE")
        assert rep.disposition == "UNRESOLVED"
    rep = verify(provenance=_prov(custody_head=None))
    assert oc(rep, "custody_continuity") == ("MISSING", "MISSING_EVIDENCE")


def test_15_conflicting_graph_identities():
    ev = next(n for n in W.graph_nodes if n.id == W.evidence_node(I))
    forged = dataclasses.replace(ev, digest=hashlib.sha256(b"forged").digest())
    rep = verify(provenance=_prov(nodes=tuple(W.graph_nodes) + (forged,)))
    c = rep.by_name()["provenance_lineage"]
    assert (c.outcome, c.reason) == (Outcome.INDETERMINATE, "CONFLICTING_EVIDENCE")
    assert str(ev.id) in c.observed["conflicts"] and rep.disposition == "UNRESOLVED"


def test_16_missing_sequence_ranges():
    obs = tuple(o for o in W.observations if o.sequence not in (2, 3))
    rep = verify(sequence=v.SequenceClaim(W.scope, obs))
    c = rep.by_name()["sequence_completeness"]
    assert (c.outcome, c.reason) == (Outcome.MISSING, "MISSING_EVIDENCE") and [2, 3] in [list(r) for r in
                                                                                        c.observed["ranges"]]
    tail = tuple(o for o in W.observations if o.sequence < 6)
    c = verify(sequence=v.SequenceClaim(W.scope, tail)).by_name()["sequence_completeness"]
    assert c.outcome is Outcome.MISSING  # trusted boundary exposes the truncated tail


@pytest.fixture(scope="module")
def p04():
    return wf.load_p0401()


def _ext(p04, name="ORIGINAL", **claim_over):
    names = sorted(k for k in p04 if not k.startswith("_"))
    pkg, cfg = wf.p0401_external(names[0] if name == "ORIGINAL" else name, p04)
    pkg = dataclasses.replace(pkg, external=dataclasses.replace(pkg.external, **claim_over))
    return pkg, cfg


def ext_policy(approved=None, extra=()):
    return v.VerificationPolicy("ext", "0", wf.EXTERNAL_CHECKS | set(extra), wf.PURPOSE,
                                approved_registry_representation=approved)


def test_17_incorrect_external_checksum(p04):
    pkg, cfg = _ext(p04, onchain_checksum="0x" + "ab" * 32)
    rep = v.verify_package(pkg, ext_policy(), cfg)
    info = [c for c in rep.checks if c.check.startswith(v.INFORMATIONAL_PREFIX)]
    assert len(info) == 3 and all(c.outcome is Outcome.INVALID for c in info)
    assert oc(rep, "registry_contract") == ("INDETERMINATE", "CONTRACT_UNRESOLVED")  # no representation chosen
    for rep_kind in Representation:
        r = v.verify_package(pkg, ext_policy(rep_kind), cfg)
        assert oc(r, "registry_contract")[0] == "INVALID" and r.disposition == "FAILED_INVALID"


def test_18_incorrect_chain_fingerprint(p04):
    for over in (dict(chain_id=1), dict(genesis_hash="0x" + "00" * 32), dict(genesis_hash="not-hex")):
        pkg, cfg = _ext(p04, **over)
        rep = v.verify_package(pkg, ext_policy(), cfg)
        assert oc(rep, "external_chain_identity") == ("INVALID", "WRONG_CHAIN") and rep.disposition == "FAILED_INVALID"


def test_19_missing_external_proof(p04):
    pkg, cfg = _ext(p04)
    rep = v.verify_package(dataclasses.replace(pkg, external=None), ext_policy(), cfg)
    for n in ("external_chain_identity", "external_contract_binding", "registry_contract"):
        assert oc(rep, n) == ("MISSING", "MISSING_EVIDENCE")
    assert rep.disposition == "UNRESOLVED"
    pkg2, _ = _ext(p04, onchain_checksum=None, chain_id=None, contract_address=None)
    rep = v.verify_package(pkg2, ext_policy(), cfg)
    assert {oc(rep, n)[0] for n in ("external_chain_identity", "external_contract_binding",
                                    "registry_contract")} == {"MISSING"}


def test_20_high_trust_score_alongside_invalid_proof():
    b, idx = W.member_of[f"ev-{I}"]
    proof = list(b.proofs[idx])
    proof[0] = hashlib.sha256(b"x").digest()
    pkg = wf.package(W, I, merkle=v.MerkleClaim(b.batch_ref, idx, b.tree_size, tuple(proof), b.root),
                     producer_assertions={"disposition": "VERIFIED_IN_DECLARED_SCOPE", "trustScore": 0.999})
    rep = v.verify_package(pkg, POL, CFG)
    assert rep.disposition == "FAILED_INVALID" and rep.ignored_producer_assertions["trustScore"] == 0.999
    model = trust.ModelAssessment(trust.ModelKind.ML, "synthetic-trust-model", "calibrated_probability", 0.999,
                                  True, True, ("INTEGRITY_VERIFIED", "PROOF_VALID"))
    a = wf.assess(W, I, rep, models=(model,))
    assert a.proof_gate == "PROOF_FAILED" and a.interpretation == "BLOCKED_BY_DETERMINISTIC_FAILURE"
    assert a.dimensions[trust.Dim.I].failed == ("merkle_inclusion",) and len(a.ignored_assertions) == 2


# ------------------------------------------------------- Registry boundary (P04.01)


def test_p0401_boundary_preserves_discrepancy_and_indeterminacy():
    out = wf.registry_boundary()
    assert out["fixtures"] == 17 and out["approvedRepresentation"] is None
    assert out["representationMatches"] == {"ORIGINAL_BYTES": 16, "RFC8785_CANONICAL": 2,
                                            "REGISTRY_STORED_TEXT": 17}
    assert out["registryContract"] == {"INDETERMINATE/CONTRACT_UNRESOLVED": 17}
    assert {p["disposition"] for p in out["perFixture"].values()} == {"UNRESOLVED"}
    for p in out["perFixture"].values():
        assert p["checks"]["external_chain_identity"] == "VALID/MATCH"
        assert p["checks"]["external_contract_binding"] == "VALID/MATCH"


def test_p0401_checksum_facts_match_independent_hashing(p04):
    """Oracle: the stored text hashes to the on-chain checksum; RFC 8785 matches exactly twice."""
    import rfc8785
    stored = rfc = 0
    for name, rec in p04.items():
        if name.startswith("_"):
            continue
        want = rec["onchain"].lower().removeprefix("0x")
        stored += hashlib.sha256(rec["stored"]).hexdigest() == want
        try:
            rfc += hashlib.sha256(rfc8785.dumps(json.loads(rec["input"]))).hexdigest() == want
        except (ValueError, rfc8785.CanonicalizationError):
            pass
    assert (stored, rfc) == (17, 2)


@pytest.mark.parametrize("approved,valid", [(Representation.REGISTRY_STORED_TEXT, 17),
                                            (Representation.ORIGINAL_BYTES, 16),
                                            (Representation.RFC8785_CANONICAL, 2)])
def test_policy_supplied_representation_is_scoped_to_that_policy(approved, valid):
    out = wf.registry_boundary(approved)
    assert out["approvedRepresentation"] == approved.value
    assert out["registryContract"].get("VALID/MATCH", 0) == valid
    assert wf.registry_boundary()["approvedRepresentation"] is None  # nothing persisted


def test_external_sources_untrusted_unavailable_and_bindings(p04):
    pkg, cfg = _ext(p04, source=v.ObservationSource.PACKAGE_ASSERTED)
    rep = v.verify_package(pkg, ext_policy(Representation.REGISTRY_STORED_TEXT), cfg)
    for n in ("external_chain_identity", "external_contract_binding", "registry_contract"):
        assert oc(rep, n) == ("UNTRUSTED", "UNTRUSTED_OBSERVATION")
    assert rep.disposition == "FAILED_UNTRUSTED"
    pkg, cfg = _ext(p04, source=v.ObservationSource.UNAVAILABLE)
    rep = v.verify_package(pkg, ext_policy(), cfg)
    assert {oc(rep, n) for n in ("external_chain_identity", "external_contract_binding", "registry_contract")} \
        == {("UNAVAILABLE", "EXTERNAL_UNAVAILABLE")}
    assert rep.disposition == "UNRESOLVED"  # an outage does not establish tampering
    pkg, cfg = _ext(p04, version_index=999)
    assert oc(v.verify_package(pkg, ext_policy(), cfg), "external_contract_binding") == ("INVALID", "WRONG_VERSION")
    pkg, cfg = _ext(p04, contract_address="0x" + "1" * 40)
    assert oc(v.verify_package(pkg, ext_policy(), cfg), "external_contract_binding") == ("INVALID", "WRONG_CHAIN")
    pkg, cfg = _ext(p04)
    rep = v.verify_package(dataclasses.replace(pkg, expected_version_index=None), ext_policy(), cfg)
    assert oc(rep, "external_contract_binding") == ("MISSING", "MISSING_EVIDENCE")
    rep = v.verify_package(pkg, ext_policy(), TrustConfiguration("no-ref"))
    assert oc(rep, "external_chain_identity") == ("MISSING", "MISSING_REFERENCE")
    assert oc(rep, "external_contract_binding") == ("MISSING", "MISSING_REFERENCE")


def test_live_read_is_never_claimed(p04):
    pkg, cfg = _ext(p04)
    rep = v.verify_package(pkg, ext_policy(extra={"external_live_read"}), cfg)
    assert oc(rep, "external_live_read") == ("UNAVAILABLE", "LIVE_READ_NOT_PERFORMED")
    assert rep.disposition == "UNRESOLVED"
    assert oc(verify(), "external_live_read") == ("NOT_APPLICABLE", "POLICY_NOT_APPLICABLE")


# --------------------------------------------------------- other local checks


def test_raw_digest_binding_requires_explicit_policy_field():
    pol = dataclasses.replace(POL, manifest_raw_digest_field=None)
    assert oc(verify(pol=pol), "raw_sha256") == ("INDETERMINATE", "CONTRACT_UNRESOLVED")
    pol = dataclasses.replace(POL, manifest_raw_digest_field="absentField")
    assert oc(verify(pol=pol), "raw_sha256") == ("INDETERMINATE", "MALFORMED_REFERENCE")
    rep = verify(evidence_bytes=None)
    assert oc(rep, "raw_sha256") == ("MISSING", "MISSING_EVIDENCE") and rep.disposition == "UNRESOLVED"


def test_malformed_manifest_is_indeterminate_not_invalid():
    rep = verify(manifest_bytes=b"{not json")
    assert oc(rep, "manifest_digest") == ("INDETERMINATE", "MALFORMED_INPUT")
    for n in ("raw_sha256", "ed25519_signature", "merkle_inclusion", "chain_membership"):
        assert oc(rep, n) == ("INDETERMINATE", "MISSING_REFERENCE")
    assert rep.disposition == "UNRESOLVED" and rep.computed_manifest_digest is None
    assert oc(verify(manifest_bytes=None), "manifest_digest") == ("MISSING", "MISSING_EVIDENCE")


def test_chain_scope_and_membership():
    other = v.ChainClaim("other-tenant", wf.STREAM, wf.EPOCH, tuple(W.chain), I + 1)
    assert oc(verify(chain=other), "hash_chain") == ("INVALID", "WRONG_CHAIN_IDENTITY")
    for pos, want in ((I + 2, ("INVALID", "CONTENT_MISMATCH")), (99, ("INVALID", "INVALID_REFERENCE")),
                      (0, ("INVALID", "INVALID_REFERENCE")), (None, ("MISSING", "MISSING_EVIDENCE"))):
        claim = v.ChainClaim(wf.TENANT, wf.STREAM, wf.EPOCH, tuple(W.chain), pos)
        assert oc(verify(chain=claim), "chain_membership") == want


def test_sequence_policy_and_scope_controls():
    pol = dataclasses.replace(POL, sequence_profile=None)
    assert oc(verify(pol=pol), "sequence_completeness") == ("INDETERMINATE", "MISSING_REFERENCE")
    pol = dataclasses.replace(POL, sequence_checkpoint=None)
    assert oc(verify(pol=pol), "sequence_completeness") == ("MISSING", "MISSING_REFERENCE")
    # An untrusted or wrong-scope boundary is no boundary at all (it must never close the tail).
    untrusted = dataclasses.replace(W.checkpoint, trusted=False)
    assert oc(verify(pol=dataclasses.replace(POL, sequence_checkpoint=untrusted)), "sequence_completeness") == (
        "MISSING", "MISSING_REFERENCE")
    elsewhere = dataclasses.replace(W.checkpoint, scope=dataclasses.replace(W.scope, epoch="epoch-9"))
    assert oc(verify(pol=dataclasses.replace(POL, sequence_checkpoint=elsewhere)), "sequence_completeness") == (
        "MISSING", "MISSING_REFERENCE")
    other = dataclasses.replace(W.scope, stream="other-stream")
    assert oc(verify(sequence=v.SequenceClaim(other, ())), "sequence_completeness") == ("INVALID",
                                                                                       "WRONG_CHAIN_IDENTITY")
    dup = dataclasses.replace(W.observations[2], digest=hashlib.sha256(b"dup").digest(), observation_id="dup")
    rep = verify(sequence=v.SequenceClaim(W.scope, tuple(W.observations) + (dup,)))
    assert oc(rep, "sequence_completeness") == ("INDETERMINATE", "CONFLICTING_EVIDENCE")


def test_custody_attestation_is_not_implemented_and_says_so():
    pol = dataclasses.replace(POL, required_checks=POL.required_checks | {"custody_attestation"})
    rep = verify(pol=pol)
    assert oc(rep, "custody_attestation") == ("INDETERMINATE", "CONTRACT_UNRESOLVED")
    assert rep.disposition == "UNRESOLVED"


def test_merkle_consistency_trusted_untrusted_and_invalid():
    tree4 = merkle.MerkleTree.from_manifest_digests(W.h_m[:4])
    tree8 = merkle.MerkleTree.from_manifest_digests(W.h_m)
    proof = tuple(tree8.consistency_proof(4))
    claim = v.ConsistencyClaim("old", "new", 4, tree4.root, 8, tree8.root, proof)
    pol = dataclasses.replace(POL, required_checks=POL.required_checks | {"merkle_consistency"})
    cps = (TrustedMerkleCheckpoint(wf.TENANT, "old", 4, tree4.root, "SYNTHETIC"),
           TrustedMerkleCheckpoint(wf.TENANT, "new", 8, tree8.root, "SYNTHETIC"))
    cfg = dataclasses.replace(CFG, merkle_checkpoints=CFG.merkle_checkpoints + cps)
    assert verify(consistency=claim, pol=pol, cfg=cfg).by_name()["merkle_consistency"].is_valid
    assert oc(verify(consistency=claim, pol=pol), "merkle_consistency") == ("UNTRUSTED", "UNTRUSTED_ROOT")
    bad = dataclasses.replace(claim, proof=(hashlib.sha256(b"p").digest(),) + proof[1:])
    assert oc(verify(consistency=bad, pol=pol, cfg=cfg), "merkle_consistency")[0] == "INVALID"
    conflict = dataclasses.replace(cfg, merkle_checkpoints=cfg.merkle_checkpoints + (
        TrustedMerkleCheckpoint(wf.TENANT, "new", 9, tree8.root, "SYNTHETIC"),))
    assert oc(verify(consistency=claim, pol=pol, cfg=conflict), "merkle_consistency") == (
        "INDETERMINATE", "CONFLICTING_EVIDENCE")
    assert oc(verify(pol=pol), "merkle_consistency") == ("MISSING", "MISSING_EVIDENCE")


def test_key_conflict_and_revocation_in_verifier():
    other = signature.public_key_from_seed(hashlib.sha256(b"k2").digest())
    store = KeyTrustStore((TrustedKeyBinding(wf.KEY_REF, W.public_key, wf.TENANT, frozenset({wf.PURPOSE}), "a1"),
                           TrustedKeyBinding(wf.KEY_REF, other, wf.TENANT, frozenset({wf.PURPOSE}), "a2")), "SYNTHETIC")
    rep = verify(cfg=dataclasses.replace(CFG, keys=store))
    assert oc(rep, "signer_trust") == ("INDETERMINATE", "CONFLICTING_EVIDENCE")
    revoked = KeyTrustStore((TrustedKeyBinding(wf.KEY_REF, W.public_key, wf.TENANT, frozenset({wf.PURPOSE}), "a1",
                                               revoked_at=0),), "SYNTHETIC")
    rep = verify(cfg=dataclasses.replace(CFG, keys=revoked))
    assert oc(rep, "signer_trust") == ("UNTRUSTED", "KEY_REVOKED") and rep.disposition == "FAILED_UNTRUSTED"


# ------------------------------------------------------------- SM-02 and input


def test_sm02_table_and_terminal_states():
    S = v.RunState
    run = v.VerificationRun("r")
    with pytest.raises(v.InvalidRunTransition):
        run.advance(S.COMPLETED, "skip local checks")
    run.advance(S.LOCAL_CHECKED, "x")
    run.advance(S.EXTERNAL_PENDING, "x")
    run.advance(S.COMPLETED, "x")
    for to in S:
        with pytest.raises(v.InvalidRunTransition):
            run.advance(to, "terminal")
    assert all(v.SM02[t] == frozenset() for t in (S.COMPLETED, S.FAILED, S.ABORTED))


def test_unsupported_format_and_size_bound(monkeypatch):
    rep = verify(format="veritrace-real-package/1")
    assert {c.reason for c in rep.checks} == {"UNSUPPORTED_FORMAT"}
    assert {c.outcome for c in rep.checks} == {Outcome.INDETERMINATE} and rep.disposition == "UNRESOLVED"
    assert rep.run_state is v.RunState.COMPLETED
    monkeypatch.setattr(v, "MAX_EVIDENCE_BYTES", 4)
    assert oc(verify(), "package_format") == ("INDETERMINATE", "BOUND_EXCEEDED")
    monkeypatch.setattr(v, "MAX_MANIFEST_BYTES", 4)
    assert "manifest exceeds" in verify().by_name()["package_format"].detail


def test_unreadable_inputs_fail_the_run():
    rep = v.verify_package(b"raw archive bytes", POL, CFG)
    assert (rep.run_state, rep.disposition, rep.checks) == (v.RunState.FAILED, "FAILED_INPUT", ())
    # Regression (C03 defect D-K-1): a wrongly typed chain entry raised AttributeError out of the verifier.
    rep = verify(chain=v.ChainClaim(wf.TENANT, wf.STREAM, wf.EPOCH, ("x", "y"), 1))
    assert rep.run_state is v.RunState.FAILED and rep.disposition == "FAILED_INPUT"
    assert "AttributeError" in rep.run_history[-1][2]
    with pytest.raises(ValidationError):
        v.verify_package(wf.package(W, I), "policy", CFG)
    with pytest.raises(ValidationError):
        v.VerificationPolicy("p", "1", frozenset({"made_up_check"}), wf.PURPOSE)


def test_embedded_verdicts_are_never_trusted():
    data = bytearray(W.evidence[I])
    data[-1] ^= 0xFF
    rep = verify(evidence_bytes=bytes(data), producer_assertions={"disposition": "VERIFIED_IN_DECLARED_SCOPE",
                                                                  "raw_sha256": "VALID"})
    assert rep.disposition == "FAILED_INVALID" and oc(rep, "raw_sha256")[0] == "INVALID"
    assert set(rep.to_dict()["ignoredProducerAssertions"]) == {"disposition", "raw_sha256"}


# ----------------------------------------------------------------- composition

NAMES = ("a", "b", "c", "d")
OUT = ("VALID", "INVALID", "UNTRUSTED", "MISSING", "UNAVAILABLE", "INDETERMINATE", "NOT_APPLICABLE")


@given(st.dictionaries(st.sampled_from(NAMES), st.sampled_from(OUT), min_size=1), st.sets(st.sampled_from(NAMES)))
def test_composition_matches_oracle(outcomes, required):
    checks = tuple(ok(n) if o == "VALID" else check(n, Outcome(o), "MISSING_EVIDENCE")
                   for n, o in outcomes.items())
    assert v.compose_disposition(checks, frozenset(required)) == VO.disposition(outcomes, required)


def test_integrity_mapping_for_trust_excludes_signature_and_irrelevant_checks():
    names = {c.check for c in v.integrity_checks_for_trust(verify())}
    assert "ed25519_signature" not in names and "signer_trust" not in names
    assert {"raw_sha256", "manifest_digest", "merkle_inclusion", "hash_chain"} <= names
    assert "registry_contract" not in names  # not required and NOT_APPLICABLE
