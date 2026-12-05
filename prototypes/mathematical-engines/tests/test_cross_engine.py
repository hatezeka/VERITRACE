"""Cross-engine consistency, result model and vector provenance (C01-10, C01-13, C01-17)."""

from __future__ import annotations

import hashlib
import json

import pytest
from conftest import VECTORS, load_json

from veritrace_math import demo, digest, hashchain, jcs, merkle, raw
from veritrace_math.outcomes import DIRECTIVE_STATUS_MAP, CheckResult, Outcome, Reason, result, valid


def _by_check(results):
    return {r.check: r for r in results}


def test_demo_untampered_all_local_checks_valid_and_trust_unresolved():
    b = demo.build_batch()
    res = _by_check(demo.verify_item(b, 2))
    for name in ("raw_sha256", "rfc8785_sha256", "ed25519_signature", "merkle_inclusion"):
        assert res[name].is_valid, name
    assert res["ed25519_signer_trust"].outcome is Outcome.INDETERMINATE


def test_raw_tamper_is_isolated_to_the_raw_domain():
    b = demo.build_batch()
    ev = bytearray(b["evidence"][2])
    ev[-1] ^= 1
    res = _by_check(demo.verify_item(b, 2, evidence=bytes(ev)))
    assert res["raw_sha256"].reason is Reason.CONTENT_MISMATCH
    for name in ("rfc8785_sha256", "ed25519_signature", "merkle_inclusion"):
        assert res[name].is_valid  # manifest-level commitments are separate domains


def test_manifest_tamper_propagates_to_signature_merkle_and_chain():
    b = demo.build_batch()
    changed = b["manifests"][2].replace(b'"sequence": 2', b'"sequence": 3')
    res = _by_check(demo.verify_item(b, 2, manifest=changed))
    assert res["rfc8785_sha256"].reason is Reason.CONTENT_MISMATCH
    assert res["ed25519_signature"].reason is Reason.INVALID_SIGNATURE
    assert res["merkle_inclusion"].reason is Reason.INVALID_PROOF
    forged = list(b["h_m"])
    forged[2] = jcs.jcs_sha256(changed)
    assert hashchain.verify_digest_sequence(forged, trusted_head=b["chain"][-1].head).outcome is Outcome.INVALID


def test_reformatting_manifest_text_does_not_change_jcs_commitments():
    b = demo.build_batch()
    reformatted = jcs.canonicalize(b["manifests"][2])
    assert reformatted != b["manifests"][2]
    res = _by_check(demo.verify_item(b, 2, manifest=reformatted))
    assert all(res[n].is_valid for n in ("rfc8785_sha256", "ed25519_signature", "merkle_inclusion"))
    # ...but the raw-byte domain WOULD see it as different content
    assert raw.sha256_bytes(reformatted) != raw.sha256_bytes(b["manifests"][2])


def test_chain_head_and_merkle_root_are_distinct_commitments_over_same_digests():
    b = demo.build_batch()
    assert b["chain"][-1].head != b["tree"].root
    assert b["tree"].root == merkle.MerkleTree([merkle.veritrace_leaf_hash(d) for d in b["h_m"]]).root


def test_demo_runs_and_is_deterministic():
    a, c = demo.run_demo(), demo.run_demo()
    assert a == c
    sc = a["scenarios"]
    assert sc["chain_full"][0]["outcome"] == "VALID"
    assert sc["chain_reordered"][0]["outcome"] == "INVALID"
    assert sc["chain_without_trusted_head"][0]["outcome"] == "MISSING"
    assert "SYNTHETIC" in a["notice"]
    json.dumps(a)


def test_demo_main_prints(capsys):
    demo.main()
    assert "raw_evidence_byte_flipped" in capsys.readouterr().out


def test_unparseable_manifest_in_pipeline():
    b = demo.build_batch()
    res = _by_check(demo.verify_item(b, 2, manifest=b"{not json"))
    assert res["rfc8785_sha256"].reason is Reason.MALFORMED_INPUT
    assert "ed25519_signature" not in res


# ---------------------------------------------------------------- result model
def test_result_model_invariants():
    with pytest.raises(ValueError):
        result("x", Outcome.VALID, Reason.CONTENT_MISMATCH)
    with pytest.raises(ValueError):
        result("x", Outcome.INVALID, Reason.MATCH)
    r = valid("x", "ok", a=1)
    d = r.to_dict()
    assert d["outcome"] == "VALID" and "does not establish factual accuracy" in d["scope"]
    assert isinstance(r, CheckResult)


def test_directive_vocabulary_maps_onto_canonical_outcomes():
    assert set(DIRECTIVE_STATUS_MAP) == {"VERIFIED", "CONTENT_MISMATCH", "INVALID_PROOF", "INVALID_SIGNATURE",
                                         "INVALID_REFERENCE", "MISSING_EVIDENCE", "UNSUPPORTED_REPRESENTATION",
                                         "INDETERMINATE"}
    assert DIRECTIVE_STATUS_MAP["VERIFIED"][0] is Outcome.VALID
    assert {o.value for o in Outcome} == {"VALID", "INVALID", "UNTRUSTED", "MISSING", "UNAVAILABLE",
                                         "INDETERMINATE", "NOT_APPLICABLE"}


def test_digest_helpers():
    d = hashlib.sha256(b"x").digest()
    assert digest.to_hex(d) == d.hex()
    assert not digest.digests_equal(d, d[:31])
    with pytest.raises(digest.MalformedDigest):
        digest.parse_digest(memoryview(b"\x00" * 30))


# ---------------------------------------------------------------- provenance
def test_third_party_vectors_unchanged_since_import():
    prov = load_json(VECTORS / "PROVENANCE.json")
    total = 0
    for rel, meta in prov["sources"].items():
        base = VECTORS / rel
        on_disk = {str(p.relative_to(base)) for p in base.rglob("*") if p.is_file()}
        assert on_disk == set(meta["files"]), rel
        for name, h in meta["files"].items():
            assert hashlib.sha256((base / name).read_bytes()).hexdigest() == h, (rel, name)
            total += 1
        assert len(meta["commit"]) == 40 and meta["license"] == "Apache-2.0"
    assert total == 213
