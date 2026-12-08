"""IN-06 envelope validator, capability guard and SM-12 state machine."""

from __future__ import annotations

import copy
import itertools

import pytest

from veritrace.errors import Forbidden, NotVisible
from veritrace.permissions import matrix

from veritrace_ai import authz
from veritrace_ai.contracts import (JOB_STATES, SM12_TRANSITIONS, EnvelopeError, build_result, canonical_json,
                                    require_valid, seal, span_support, validate_result)
from veritrace_ai.jobs import AnalysisJob, InvalidTransition

from .f02_helpers import ctx

TEXT = "The attacker uploaded shell.aspx to web-01. Ünïcödé 198.51.100.7 follows."


def _env(**over):
    base = dict(
        discipline="LLM", capability="CAP-20-02", tenant_id="t1", job_id="j1", requested_by="u1",
        state_history=["REQUESTED", "QUEUED", "RUNNING", "RESULT_READY"],
        model={"kind": "LLM", "modelId": "m", "version": "1", "runtime": "EXTRACTIVE_FALLBACK_NOT_LLM",
               "trainingData": "NOT_APPLICABLE"},
        input_refs=[{"evidenceId": "e1", "evidenceVersion": "1", "tenantId": "t1"}],
        findings=[{"findingId": "f1", "findingClass": "EVIDENCE_SUPPORTED_FACT", "producer": "EXTRACTIVE_FALLBACK_NOT_LLM",
                   "supports": [span_support("e1", 1, TEXT, 0, 42)]}],
        confidence={"value": None, "semantics": "NONE", "calibrated": False}, uncertainty={}, limitations=[],
        decision_policy={}, human_review={"required": False, "reasons": []}, evidence_state="SUPPORTED",
        protected_integrity=[], native={"schema": "x", "digest": "y"})
    base.update(over)
    return build_result(**base)


def test_valid_envelope_passes_with_source_reverification():
    r = _env()
    assert validate_result(r, sources={("e1", "1"): TEXT}) == []


@pytest.mark.parametrize("mutate,code", [
    (lambda r: r.update(integrityOverride=True), "V-02"),
    (lambda r: r.update(authority="DECISIVE"), "V-02"),
    (lambda r: r["model"].update(kind="ML"), "V-03"),
    (lambda r: r["model"].update(runtime="MAGIC"), "V-03"),
    (lambda r: r.update(stateHistory=["REQUESTED", "RESULT_READY"]), "V-04"),
    (lambda r: r.update(jobState="REVIEWED"), "V-04"),
    (lambda r: r["inputRefs"][0].update(tenantId="t2"), "V-12"),
    (lambda r: r["findings"][0]["supports"][0].update(verified=False), "V-05"),
    (lambda r: r["findings"][0]["supports"][0].update(evidenceId="other"), "V-06"),
    (lambda r: r["confidence"].update(value=0.93), "V-07"),
    (lambda r: r.update(resultDigest="0" * 64), "V-13"),
    (lambda r: r["findings"][0].update(producer="MODEL") or r["model"].update(runtime="UNAVAILABLE"), "V-10"),
    (lambda r: r["findings"][0].update(findingClass="MODEL_INTERPRETATION"), "V-11"),
    (lambda r: r["protectedIntegrity"].append({"evidenceId": "e1", "outcome": "INVALID"}), "V-09"),
    (lambda r: r["protectedIntegrity"].append({"evidenceId": "e1", "outcome": "BROKEN"}), "V-09"),
    (lambda r: r.update(evidenceState="GREAT"), "V-05"),
])
def test_validator_rejects_each_invariant(mutate, code):
    r = _env()
    mutate(r)
    if code != "V-13":
        seal(r)
    errs = validate_result(r)
    assert any(e.startswith(code) for e in errs), errs


def test_quote_mismatch_detected_against_source():
    r = _env()
    assert any(e.startswith("V-06") for e in validate_result(r, sources={("e1", "1"): TEXT.replace("shell", "SHELL")}))


def test_ml_score_cannot_be_published_as_fact():
    r = _env(discipline="ML", capability="CAP-18-02",
             model={"kind": "ML", "modelId": "m", "version": "1", "runtime": "GENUINE_MODEL", "trainingData": "SYNTHETIC"},
             findings=[{"findingId": "f", "findingClass": "EVIDENCE_SUPPORTED_FACT", "producer": "MODEL",
                        "supports": [span_support("e1", 1, TEXT, 0, 5)]}],
             confidence={"value": 0.9, "semantics": "ANOMALY_SCORE_NOT_PROBABILITY", "calibrated": False})
    assert any("ML_SCORE_AS_FACT" in e for e in validate_result(r))


def test_calibrated_probability_requires_calibration_reference():
    r = _env(discipline="ML", capability="CAP-18-02",
             model={"kind": "ML", "modelId": "m", "version": "1", "runtime": "GENUINE_MODEL", "trainingData": "SYNTHETIC"},
             findings=[], confidence={"value": 0.7, "semantics": "CALIBRATED_PROBABILITY", "calibrated": True},
             evidence_state="UNVERIFIED")
    assert "V-08:CALIBRATION_REF_MISSING" in validate_result(r)
    r2 = _env(discipline="ML", capability="CAP-18-02",
              model={"kind": "ML", "modelId": "m", "version": "1", "runtime": "GENUINE_MODEL", "trainingData": "SYNTHETIC"},
              findings=[], confidence={"value": 3.0, "semantics": "ANOMALY_SCORE_NOT_PROBABILITY", "calibrated": True},
              evidence_state="UNVERIFIED")
    assert "V-08:CALIBRATED_FLAG_WITHOUT_PROBABILITY" in validate_result(r2)


def test_review_separation_enforced_in_envelope():
    r = _env(state_history=["REQUESTED", "QUEUED", "RUNNING", "RESULT_READY", "REVIEWED"], review={"reviewer": "u1"})
    assert "V-14:REVIEW_SEPARATION" in validate_result(r)
    r2 = _env(state_history=["REQUESTED", "QUEUED", "RUNNING", "RESULT_READY", "REVIEWED"], review={"reviewer": "u2"})
    assert validate_result(r2) == []


def test_require_valid_raises_and_canonical_json_rejects_nan():
    r = _env()
    r["authority"] = "X"
    with pytest.raises(EnvelopeError):
        require_valid(r)
    with pytest.raises(ValueError):
        canonical_json({"v": float("nan")})


def test_span_support_byte_offsets_multibyte():
    s = TEXT.index("Ünïcödé")
    e = s + len("Ünïcödé")
    bs = len(TEXT[:s].encode())
    be = bs + len("Ünïcödé".encode())
    assert span_support("e1", 1, TEXT, s, e, byte_start=bs, byte_end=be)["verified"]
    assert not span_support("e1", 1, TEXT, s, e, byte_start=s, byte_end=e)["verified"]
    assert not span_support("e1", 1, TEXT, 5, 500)["verified"]


# ------------------------------------------------------------------ authorization


def test_operations_reference_existing_matrix_capabilities():
    caps = {c for _, c, _ in matrix()}
    for op, (cap, verbs) in authz.AI_OPERATIONS.items():
        assert cap in caps, op
        assert any((a, cap, v) in matrix() for a, _, _ in matrix() for v in verbs), op


@pytest.mark.parametrize("role,op,ok", [
    ("ACT-ANALYST", "ai.ml.infer", True), ("ACT-AUDITOR", "ai.ml.infer", False),
    ("ACT-SOC-MANAGER", "ai.ml.promote", True), ("ACT-ANALYST", "ai.ml.promote", False),
    ("ACT-FORENSIC", "ai.nlp.extract", True), ("ACT-CUSTODIAN", "ai.nlp.extract", False),
    ("ACT-CTI", "ai.nlp.adjudicate", True), ("ACT-ANALYST", "ai.nlp.adjudicate", False),
    ("ACT-ANALYST", "ai.llm.explain", True), ("ACT-ANALYST", "ai.llm.review", False),
    ("ACT-CUSTODIAN", "ai.llm.review", True), ("ACT-SOC-MANAGER", "ai.llm.review", True),
    ("ACT-AUDITOR", "ai.llm.result.read", True), ("ACT-ORG-ADMIN", "ai.llm.explain", False),
    ("ACT-ANALYST", "ai.trust.model_inputs.read", True), ("ACT-FORENSIC", "ai.trust.model_inputs.read", False),
])
def test_matrix_derived_decisions(role, op, ok):
    c = ctx("p", "t", role)
    if ok:
        authz.require(c, op)
    else:
        with pytest.raises(Forbidden):
            authz.require(c, op)
        with pytest.raises(NotVisible):
            authz.require(c, op, resource_scoped=True)


def test_unknown_operation_and_scope_checks():
    c = ctx("p", "t", "ACT-ANALYST", grants={"e1"})
    with pytest.raises(Forbidden):
        authz.require(c, "ai.anything")
    with pytest.raises(NotVisible):
        authz.require_same_tenant(c, "other")
    with pytest.raises(NotVisible):
        authz.require_evidence_granted(c, "e2", "t")
    authz.require_evidence_granted(c, "e1", "t")
    with pytest.raises(Forbidden):
        authz.require_distinct_reviewer("p", "p")


# ------------------------------------------------------------------ SM-12


def test_sm12_every_transition_pair():
    for a, b in itertools.product(JOB_STATES, JOB_STATES):
        j = AnalysisJob("t", "ML", "op", "p", "d", "v")
        path = {"REQUESTED": [], "QUEUED": ["QUEUED"], "RUNNING": ["QUEUED", "RUNNING"],
                "RESULT_READY": ["QUEUED", "RUNNING", "RESULT_READY"]}.get(a)
        if path is None:
            continue
        for s in path:
            j.to(s)
        if b in SM12_TRANSITIONS.get(a, frozenset()):
            j.to(b)
            assert j.state == b
        else:
            with pytest.raises(InvalidTransition):
                j.to(b)


def test_terminal_states_cannot_transition():
    for term in ("ABSTAINED", "FAILED", "UNAVAILABLE", "CANCELLED", "REVIEWED"):
        j = AnalysisJob("t", "ML", "op", "p", "d", "v")
        j.start()
        if term == "REVIEWED":
            j.to("RESULT_READY")
        if term == "ABSTAINED":
            j = AnalysisJob("t", "ML", "op", "p", "d", "v")
        j.to(term)
        with pytest.raises(InvalidTransition):
            j.to("RUNNING")


def test_envelope_digest_changes_with_content_not_timing():
    r1 = _env(timing={"seconds": 1.0})
    r2 = _env(timing={"seconds": 9.0})
    assert r1["resultDigest"] == r2["resultDigest"]
    r3 = copy.deepcopy(r1)
    r3["limitations"] = ["x"]
    assert seal(r3)["resultDigest"] != r1["resultDigest"]


def test_v09_integrity_failure_requires_review_in_isolation():
    """No finding cites the failed evidence here, so only the review rule can fire (mutation M02)."""
    r = _env(findings=[], evidence_state="UNVERIFIED",
             protected_integrity=[{"evidenceId": "e1", "outcome": "UNTRUSTED"}])
    assert validate_result(r) == ["V-09:INTEGRITY_FAILURE_WITHOUT_REVIEW"]


def test_v09_fact_citing_failed_evidence_in_isolation():
    """Review is required and evidence state is not SUPPORTED, so only the citation rule can fire (mutation M03)."""
    r = _env(protected_integrity=[{"evidenceId": "e1", "outcome": "INVALID"}], evidence_state="INTEGRITY_FAILED",
             human_review={"required": True, "reasons": ["INTEGRITY_FAILURE_PRESENT"]})
    assert validate_result(r) == ["V-09:FINDING_0:FACT_CITES_INTEGRITY_FAILED_EVIDENCE"]


@pytest.mark.parametrize("runtime", ["UNAVAILABLE", "DETERMINISTIC_RULES", "EXTRACTIVE_FALLBACK_NOT_LLM"])
def test_v10_model_producer_requires_a_model_runtime(runtime):
    r = _env(findings=[{"findingId": "f", "findingClass": "TEXTUAL_ASSERTION", "producer": "MODEL", "supports": []}],
             evidence_state="UNVERIFIED")
    r["model"]["runtime"] = runtime
    seal(r)
    assert validate_result(r) == ["V-10:FINDING_0:MODEL_OUTPUT_WITHOUT_MODEL"]
