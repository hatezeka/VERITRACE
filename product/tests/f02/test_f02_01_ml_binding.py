"""F02.01: ML evidence binding (BR-F03-08 / GAP-F02-BR08-01), ``veritrace.f02.ml_evidence_binding.v1``."""

from __future__ import annotations

import copy
import hashlib
import json

import numpy as np
import pytest

from veritrace.errors import NotVisible

from veritrace_ai.contracts import canonical_json, validate_result
from veritrace_ai.ml import binding as B
from veritrace_ai.ml.service import MLService, ModelRegistry
from veritrace_ai.projection import to_frontend

from .f02_helpers import ctx


@pytest.fixture
def svc(ml_candidates):
    reg = ModelRegistry()
    worker = ctx("worker-a", "tenant-alpha", "ACT-ANALYST", "ACT-WORKER")
    mgr = ctx("mgr-a", "tenant-alpha", "ACT-SOC-MANAGER")
    c = ml_candidates["cands"]["LOGISTIC_REGRESSION"]
    reg.submit(worker, model_id="lr", version="1", bundle_dir=c.bundle_dir, manifest_sha256=c.manifest_sha256,
               policy_sha256=c.policy_sha256, training_data="SYNTHETIC")
    reg.transition(worker, "lr", "1", "VALIDATED", evidence_ref="f02-exp10-dev")
    reg.transition(mgr, "lr", "1", "APPROVED", evidence_ref="exp10")
    return MLService(reg), MLService(reg, require_evidence_binding=True), worker


def _unit(ml_candidates, i=1):
    return copy.deepcopy(ml_candidates["data"]["units"][i])


def _stored(unit) -> bytes:
    """The evidence version is the unit's JSON (verifiable UNIT_JSON_V1 derivation)."""
    return json.dumps(unit, sort_keys=True).encode()


def _records(content: bytes, eid="e1", tenant="tenant-alpha"):
    refs = [{"evidenceId": eid, "evidenceVersion": "1", "tenantId": tenant}]
    recs = [{"evidenceId": eid, "evidenceVersion": "1", "tenantId": tenant, "sha256": hashlib.sha256(content).hexdigest()}]
    return refs, recs


def _infer(s, w, u, content, **kw):
    refs, recs = _records(content)
    args = dict(model_id="lr", version="1", unit=u, input_refs=refs, evidence_records=recs,
                evidence_contents={"e1": content}, unit_derivation=B.UNIT_JSON_V1)
    args.update(kw)
    return s.infer(w, **args)


def test_binding_is_complete_deterministic_and_layered(svc, ml_candidates):
    plain, _, w = svc
    u = _unit(ml_candidates)
    content = _stored(u)
    r1, r2 = _infer(plain, w, u, content), _infer(plain, w, copy.deepcopy(u), content)
    b1, b2 = r1["native"]["evidenceBinding"], r2["native"]["evidenceBinding"]
    assert validate_result(r1) == [] and B.verify_binding(b1) == []
    assert b1 == b2 and b1["bindingDigest"] == b2["bindingDigest"]  # deterministic, independent of job identity
    src = b1["sourceEvidence"][0]
    assert src["sha256"] == hashlib.sha256(content).hexdigest() and src["digestOf"] == "ORIGINAL_EVIDENCE_BYTES"
    assert src["authority"] == "VAULT_RECORD_AND_VERIFIED_BYTES"
    fr = b1["featureRepresentation"]
    assert fr["digestOf"] == "DERIVED_FEATURE_VECTOR_NOT_EVIDENCE" and fr["digest"] != src["sha256"]
    assert fr["schemaVersion"] == "veritrace.b01.feature-pipeline.v1" and fr["encoding"] == "float64-le-row-major"
    assert b1["unit"]["derivation"] == {"id": "UNIT_JSON_V1", "verified": True, "status": "UNIT_EQUALS_EVIDENCE_JSON"}
    assert b1["transformation"]["featurePipelineSha256"] and b1["model"]["manifestSha256"]
    assert b1["inferenceConfiguration"]["policySha256"] and b1["inferenceConfiguration"]["digest"]
    # the feature digest is recomputable from the vector
    eng = plain._engine(plain.registry.get(w, "lr", "1"))
    assert B.feature_digest(eng.featurize([u])[0]) == fr["digest"]
    assert r1["native"]["inputDigest"] == r1["native"]["inputDigest"] and len(r1["native"]["inputDigest"]) == 64


def test_changed_source_evidence_changes_source_digest_and_binding(svc, ml_candidates):
    plain, _, w = svc
    u = _unit(ml_candidates)
    a = _infer(plain, w, u, _stored(u))["native"]["evidenceBinding"]
    b = _infer(plain, w, u, _stored(u) + b" ")["native"]["evidenceBinding"]  # same unit, different stored bytes
    assert a["sourceEvidence"][0]["sha256"] != b["sourceEvidence"][0]["sha256"]
    assert a["featureRepresentation"]["digest"] == b["featureRepresentation"]["digest"]
    assert a["bindingDigest"] != b["bindingDigest"]


def test_changed_feature_values_change_feature_digest(svc, ml_candidates):
    plain, _, w = svc
    u1, u2 = _unit(ml_candidates, 1), _unit(ml_candidates, 2)
    a = _infer(plain, w, u1, _stored(u1))["native"]["evidenceBinding"]
    b = _infer(plain, w, u2, _stored(u2))["native"]["evidenceBinding"]
    assert a["featureRepresentation"]["digest"] != b["featureRepresentation"]["digest"]
    row = np.arange(5, dtype=float)
    row2 = row.copy()
    row2[3] = np.nextafter(row2[3], 10)  # one ulp
    assert B.feature_digest(row) != B.feature_digest(row2)


def _bind(**over):
    base = dict(sources=[{"evidenceId": "e", "evidenceVersion": "1", "tenantId": "t", "sha256": "a" * 64,
                          "digestOf": "ORIGINAL_EVIDENCE_BYTES", "authority": "VAULT_RECORD"}],
                unit={"digest": "b" * 64}, features=np.ones(3), feature_names=["x", "y", "z"],
                feature_schema="veritrace.b01.feature-pipeline.v1", unit_schema="veritrace.b01.unit.v1",
                pipeline_sha256="c" * 64, engine="e/1", model={"modelId": "m", "version": "1"},
                inference_config={"policyId": "p", "threshold": 0.5})
    base.update(over)
    return B.build_binding(**base)


def test_changed_schema_or_transformation_changes_binding():
    ref = _bind()
    assert _bind(feature_schema="veritrace.b01.feature-pipeline.v2")["bindingDigest"] != ref["bindingDigest"]
    assert _bind(feature_names=["x", "z", "y"])["bindingDigest"] != ref["bindingDigest"]  # feature order
    assert _bind(pipeline_sha256="d" * 64)["bindingDigest"] != ref["bindingDigest"]
    assert _bind(engine="e/2")["bindingDigest"] != ref["bindingDigest"]
    assert _bind(inference_config={"policyId": "p", "threshold": 0.6})["bindingDigest"] != ref["bindingDigest"]
    assert _bind(model={"modelId": "m", "version": "2"})["bindingDigest"] != ref["bindingDigest"]
    tampered = copy.deepcopy(ref)
    tampered["transformation"]["id"] = "other"
    assert "BINDING_DIGEST" in B.verify_binding(tampered)
    relabelled = copy.deepcopy(ref)
    relabelled["featureRepresentation"]["digest"] = ref["sourceEvidence"][0]["sha256"]
    relabelled["bindingDigest"] = B.sha256_hex(canonical_json({k: v for k, v in relabelled.items() if k != "bindingDigest"}))
    assert "FEATURE_DIGEST_EQUALS_EVIDENCE_DIGEST" in B.verify_binding(relabelled)


@pytest.mark.parametrize("case, reason", [
    ("contradictory_claim", "CONTRADICTORY_EVIDENCE_DIGEST"),
    ("invalid_record_digest", "INVALID_EVIDENCE_DIGEST"),
    ("bytes_mismatch", "EVIDENCE_BYTES_MISMATCH"),
    ("unit_not_derived", "UNIT_DERIVATION_MISMATCH"),
    ("unknown_derivation", "UNSUPPORTED_UNIT_DERIVATION"),
    ("record_missing", "EVIDENCE_BINDING_MISSING"),
])
def test_invalid_or_contradictory_binding_refused(svc, ml_candidates, case, reason):
    plain, _, w = svc
    u = _unit(ml_candidates)
    content = _stored(u)
    refs, recs = _records(content)
    kw = dict(model_id="lr", version="1", unit=u, input_refs=refs, evidence_records=recs,
              evidence_contents={"e1": content}, unit_derivation=B.UNIT_JSON_V1)
    if case == "contradictory_claim":
        kw["input_refs"] = [{**refs[0], "sha256": "f" * 64}]  # caller claim disagrees with the vault record
    elif case == "invalid_record_digest":
        kw["evidence_records"] = [{**recs[0], "sha256": "XYZ"}]
    elif case == "bytes_mismatch":
        kw["evidence_contents"] = {"e1": content + b"!"}
    elif case == "unit_not_derived":
        kw["unit"] = _unit(ml_candidates, 2)
    elif case == "unknown_derivation":
        kw["unit_derivation"] = "PARSE_ANY_LOG"
    else:
        kw["evidence_records"] = []
    r = plain.infer(w, **kw)
    assert r["jobState"] == "FAILED" and r["reasonCodes"] == [reason] and r["findings"] == []
    assert r["native"]["evidenceBinding"] is None and r["native"]["bindingStatus"] == "REFUSED:" + reason
    assert validate_result(r) == []


def test_matching_caller_claim_is_accepted(svc, ml_candidates):
    plain, _, w = svc
    u = _unit(ml_candidates)
    content = _stored(u)
    refs, recs = _records(content)
    r = plain.infer(w, model_id="lr", version="1", unit=u, input_refs=[{**refs[0], "sha256": recs[0]["sha256"]}],
                    evidence_records=recs)
    b = r["native"]["evidenceBinding"]
    assert r["jobState"] == "RESULT_READY" and b["sourceEvidence"][0]["authority"] == "VAULT_RECORD"
    assert b["unit"]["derivation"]["verified"] is False  # no derivation was asserted: stated as not verified


def test_missing_mandatory_binding_refused(svc, ml_candidates):
    plain, strict, w = svc
    u = _unit(ml_candidates)
    refs = [{"evidenceId": "e1", "evidenceVersion": "1", "tenantId": "tenant-alpha"}]
    r = strict.infer(w, model_id="lr", version="1", unit=u, input_refs=refs)
    assert r["jobState"] == "FAILED" and r["reasonCodes"] == ["EVIDENCE_BINDING_MISSING"]
    legacy = plain.infer(w, model_id="lr", version="1", unit=u, input_refs=refs)  # published default, labelled
    assert legacy["native"]["bindingStatus"] == "NOT_BOUND_NO_VAULT_RECORDS"
    p = to_frontend(legacy)
    assert p["inputDigestKind"] == "ML_JOB_INPUT_UNBOUND" and "evidenceBinding" not in p


def test_cross_tenant_evidence_references_not_visible(svc, ml_candidates):
    plain, _, w = svc
    u = _unit(ml_candidates)
    content = _stored(u)
    refs, recs = _records(content)
    foreign = [{**recs[0], "tenantId": "tenant-beta"}]
    with pytest.raises(NotVisible):
        plain.infer(w, model_id="lr", version="1", unit=u, input_refs=refs, evidence_records=foreign)
    with pytest.raises(NotVisible):
        plain.infer(w, model_id="lr", version="1", unit=u,
                    input_refs=[{"evidenceId": "e9", "evidenceVersion": "1", "tenantId": "tenant-beta"}],
                    evidence_records=foreign)


def test_projection_distinguishes_evidence_and_feature_digests(svc, ml_candidates):
    plain, _, w = svc
    u = _unit(ml_candidates)
    content = _stored(u)
    r = _infer(plain, w, u, content)
    p = to_frontend(r)
    b = r["native"]["evidenceBinding"]
    assert p["inputDigestKind"] == "ML_EVIDENCE_BINDING" and p["inputDigest"] == b["bindingDigest"]
    assert p["evidenceDigests"] == [hashlib.sha256(content).hexdigest()]
    eb = p["evidenceBinding"]
    assert eb["featureDigest"] == b["featureRepresentation"]["digest"] != eb["sourceEvidence"][0]["sha256"]
    assert eb["featureDigestLabel"] == "Derived features - not the evidence digest"
    assert eb["unitDerivationVerified"] is True and eb["modelId"] == "lr" and eb["modelVersion"] == "1"


def test_unscored_unit_binds_without_feature_digest(svc, ml_candidates):
    plain, _, w = svc
    u = _unit(ml_candidates)
    u["profile"] = "OTHER_PROFILE"
    content = _stored(u)
    r = _infer(plain, w, u, content)
    assert r["jobState"] == "ABSTAINED"
    fr = r["native"]["evidenceBinding"]["featureRepresentation"]
    assert fr["digest"] is None and fr["status"] == "NOT_COMPUTED_UNIT_NOT_SCORED"


def test_nlp_and_llm_projection_input_digest():
    nlp = {"discipline": "NLP", "inputRefs": [{"sha256": "a" * 64}], "native": {}}
    from veritrace_ai import projection as P
    assert P._input_digest(nlp) == {"inputDigest": "a" * 64, "inputDigestKind": "EVIDENCE_BYTES",
                                    "evidenceDigests": ["a" * 64]}
    llm = {"discipline": "LLM", "inputRefs": [{"sha256": "c" * 64}, {"sha256": "b" * 64}],
           "native": {"result": {"queryDigest": "d" * 64}}}
    assert P._input_digest(llm) == {"inputDigest": "d" * 64, "inputDigestKind": "QUERY_TEXT",
                                    "evidenceDigests": ["b" * 64, "c" * 64]}
