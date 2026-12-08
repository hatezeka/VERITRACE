"""P32 preparation: AI outputs reach Engine I only as recorded inputs and never compensate a proof failure.

Runs the real Engine I (research/veritrace-mathematics@abc5b7a, unchanged) located through
VERITRACE_ENGINE_I_SRC on top of the product's veritrace_math (DEV-MEC03 JCS substitute)."""

from __future__ import annotations

import random

import pytest

from veritrace_ai.contracts import build_result
from veritrace_ai.trust_boundary import (EngineIUnavailable, NoncompensationViolation, evaluate_with_models,
                                         load_engine_i, to_model_assessment)

try:
    T = load_engine_i()
    from veritrace_c03.common import Outcome, R, check, ok
except EngineIUnavailable as exc:  # pragma: no cover - environment dependent
    pytest.skip(f"Engine I not available: {exc}", allow_module_level=True)

REASON = {"INVALID": R.CONTENT_MISMATCH, "UNTRUSTED": R.UNTRUSTED_ROOT, "MISSING": R.MISSING_EVIDENCE,
          "UNAVAILABLE": R.EXTERNAL_UNAVAILABLE, "INDETERMINATE": R.CONTRACT_UNRESOLVED,
          "NOT_APPLICABLE": R.POLICY_NOT_APPLICABLE}
OUTS = ["VALID", "INVALID", "UNTRUSTED", "MISSING", "UNAVAILABLE", "INDETERMINATE"]


def c(name, o):
    return ok(name) if o == "VALID" else check(name, Outcome(o), REASON[o])


def policy():
    return T.TrustPolicy("p-f02", "1", frozenset({"raw_sha256", "manifest_digest"}), "manifest-signing",
                         frozenset({T.Dim.I, T.Dim.A, T.Dim.C}))


def _o(rng):
    return "VALID" if rng.random() < 0.7 else rng.choice(OUTS)  # bias so every proof-gate branch is exercised


def trust_input(rng, tenant="tenant-alpha"):
    return T.TrustInput(tenant=tenant, evidence_ref="ev-1", evidence_version="1", as_of=1000,
                        integrity_checks=(c("raw_sha256", _o(rng)), c("manifest_digest", _o(rng))),
                        signature=c("ed25519_signature", _o(rng)), signer_trust=c("signer_trust", _o(rng)),
                        completeness=T.CompletenessEvidence("scope-1", True, True, 0, 9, True, ()) if rng.random() < .5 else None)


def env(disc, *, runtime="TEST_FIXTURE", training="SYNTHETIC", value=None, sem="NONE", calibrated=False,
        tenant="tenant-alpha", state="ANOMALOUS", ev_state="UNVERIFIED"):
    conf = {"value": value, "semantics": sem, "calibrated": calibrated}
    if sem == "CALIBRATED_PROBABILITY":
        conf["calibrationRef"] = "platt"
    return build_result(
        discipline=disc, capability="CAP-18-02", tenant_id=tenant, job_id=f"j-{disc}", requested_by="u",
        state_history=["REQUESTED", "QUEUED", "RUNNING", "RESULT_READY"],
        model={"kind": disc, "modelId": f"m-{disc.lower()}", "version": "1", "runtime": runtime, "trainingData": training},
        input_refs=[{"evidenceId": "ev-1", "evidenceVersion": "1", "tenantId": tenant}],
        findings=[{"findingId": "f1", "findingClass": "MODEL_INTERPRETATION", "producer": "MODEL", "supports": [],
                   "entityType": "CVE", "assertion": {"status": "ASSERTED"}}],
        confidence=conf, uncertainty={}, limitations=[], decision_policy={},
        human_review={"required": True, "reasons": ["x"]}, evidence_state=ev_state, protected_integrity=[],
        native={"schema": "x", "digest": "y", "result": {"state": state, "outcome": "SUFFICIENT_EVIDENCE"}})


def test_property_ai_inputs_never_change_protected_trust_output():
    rng = random.Random(20261208)
    gates = set()
    for _ in range(300):
        ti = trust_input(rng)
        results = [env("ML", value=rng.random(), sem="CALIBRATED_PROBABILITY", calibrated=True,
                       state=rng.choice(["NORMAL", "ANOMALOUS", "UNCERTAIN"])),
                   env("ML", value=rng.uniform(0, 1), sem="ANOMALY_SCORE_NOT_PROBABILITY"),
                   env("NLP"), env("LLM")]
        out = evaluate_with_models(T, ti, policy(), rng.sample(results, rng.randint(1, 4)))
        assert out["noncompensationVerified"]
        gates.add(out["projection"]["proofGate"])
    assert {"PROOF_FAILED", "PROOF_UNTRUSTED", "PROOF_UNRESOLVED", "PROOF_VERIFIED_IN_SCOPE"} <= gates


def test_confident_ai_cannot_lift_a_failed_proof():
    ti = T.TrustInput(tenant="tenant-alpha", evidence_ref="ev-1", evidence_version="1", as_of=1,
                      integrity_checks=(c("raw_sha256", "INVALID"), c("manifest_digest", "VALID")),
                      signature=c("ed25519_signature", "VALID"), signer_trust=c("signer_trust", "VALID"))
    out = evaluate_with_models(T, ti, policy(), [env("ML", value=0.999, sem="CALIBRATED_PROBABILITY", calibrated=True,
                                                     state="NORMAL"), env("LLM")])
    assert out["projection"]["proofGate"] == "PROOF_FAILED"
    assert out["assessment"].interpretation == "BLOCKED_BY_DETERMINISTIC_FAILURE"
    assert out["recordedModelInputs"] == 2
    assert all("authority" in m and m["authority"].startswith("none") for m in out["assessment"].model_inputs)


def test_untrusted_signer_stays_blocked():
    ti = T.TrustInput(tenant="tenant-alpha", evidence_ref="ev-1", evidence_version="1", as_of=1,
                      integrity_checks=(c("raw_sha256", "VALID"), c("manifest_digest", "VALID")),
                      signature=c("ed25519_signature", "VALID"), signer_trust=c("signer_trust", "UNTRUSTED"))
    out = evaluate_with_models(T, ti, policy(), [env("ML", value=0.01, sem="CALIBRATED_PROBABILITY", calibrated=True)])
    assert out["projection"]["proofGate"] == "PROOF_UNTRUSTED"


def test_llm_numeric_confidence_refused_and_ml_score_not_probability():
    bad = env("LLM")
    bad["confidence"] = {"value": 0.9, "semantics": "NONE", "calibrated": False}
    assert to_model_assessment(T, bad)["status"] == "REFUSED_BY_BOUNDARY"
    m = to_model_assessment(T, env("ML", value=7.5, sem="ANOMALY_SCORE_NOT_PROBABILITY"))
    assert m["status"] == "MAPPED" and m["fields"]["output_kind"] == "anomaly_score" and not m["fields"]["calibrated"]
    p = to_model_assessment(T, env("ML", value=1.5, sem="CALIBRATED_PROBABILITY", calibrated=True))
    assert p["status"] == "REJECTED_BY_ENGINE_I_REFERENCE"  # probability outside [0,1] refused by Engine I


def test_genuine_outputs_are_reported_blocked_by_reference_engine():
    rng = random.Random(1)
    out = evaluate_with_models(T, trust_input(rng), policy(),
                               [env("NLP", runtime="DETERMINISTIC_RULES", training="NOT_APPLICABLE"),
                                env("LLM", runtime="GENUINE_MODEL", training="UNKNOWN")])
    assert out["recordedModelInputs"] == 0
    assert len(out["rejected"]) == 2 and all("OD-I-8" in r["reason"] for r in out["rejected"])


def test_foreign_tenant_result_rejected():
    with pytest.raises(NoncompensationViolation):
        evaluate_with_models(T, trust_input(random.Random(2)), policy(), [env("ML", tenant="tenant-beta",
                                                                              value=0.2, sem="ANOMALY_SCORE_NOT_PROBABILITY")])


def test_integrity_failed_input_is_labelled():
    m = to_model_assessment(T, env("NLP", ev_state="INTEGRITY_FAILED"))
    assert "EVIDENCE_INTEGRITY_FAILED_INPUT" in m["fields"]["asserted_claims"]


def test_real_ml_service_output_maps(ml_candidates):
    from veritrace_ai.ml.service import MLService, ModelRegistry
    from .f02_helpers import ctx
    reg = ModelRegistry()
    w = ctx("w", "tenant-alpha", "ACT-ANALYST", "ACT-WORKER")
    cand = ml_candidates["cands"]["RANDOM_FOREST"]
    reg.submit(w, model_id="rf", version="1", bundle_dir=cand.bundle_dir, manifest_sha256=cand.manifest_sha256,
               policy_sha256=cand.policy_sha256, training_data="SYNTHETIC")
    svc = MLService(reg, allow_trial_models=True)
    reg.transition(w, "rf", "1", "VALIDATED", evidence_ref="dev")
    r = svc.infer(w, model_id="rf", version="1", unit=ml_candidates["data"]["units"][3],
                  input_refs=[{"evidenceId": "ev-1", "evidenceVersion": "1", "tenantId": "tenant-alpha"}])
    out = evaluate_with_models(T, trust_input(random.Random(3)), policy(), [r])
    assert out["recordedModelInputs"] == 1 and out["noncompensationVerified"]


def test_boundary_detects_a_compensating_engine():
    """If an engine let model inputs move the proof gate, the boundary must refuse the result (mutation M24)."""
    import types

    real = T

    def faulty_eval(inp, pol):
        a = real.evaluate_trust(inp, pol)
        if inp.models:
            import dataclasses
            return dataclasses.replace(a, proof_gate="PROOF_VERIFIED_IN_SCOPE", interpretation="VERIFIED_IN_DECLARED_SCOPE")
        return a

    fake = types.SimpleNamespace(**{k: getattr(real, k) for k in dir(real) if not k.startswith("__")})
    fake.evaluate_trust = faulty_eval
    ti = T.TrustInput(tenant="tenant-alpha", evidence_ref="ev-1", evidence_version="1", as_of=1,
                      integrity_checks=(c("raw_sha256", "INVALID"), c("manifest_digest", "VALID")),
                      signature=c("ed25519_signature", "VALID"), signer_trust=c("signer_trust", "VALID"))
    with pytest.raises(NoncompensationViolation):
        evaluate_with_models(fake, ti, policy(), [env("ML", value=0.99, sem="CALIBRATED_PROBABILITY", calibrated=True)])
