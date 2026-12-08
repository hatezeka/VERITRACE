"""F02.01.PUBLICATION: integrated-product profile gates (mandatory ML evidence binding, bounded NLP exposure).

The historical profile stays reproducible (``MLService(registry)``) but is labelled on every result and refused
by the integration gates; nothing here relaxes a published assertion.
"""

from __future__ import annotations

import copy
import hashlib
import json

import pytest

from veritrace_ai import profiles as P
from veritrace_ai.ml import binding as B
from veritrace_ai.ml.service import MLService, ModelRegistry
from veritrace_ai.nlp.worker import NLPWorkerGateway
from veritrace_ai.projection import to_frontend

from .f02_helpers import ctx


@pytest.fixture
def reg_w(ml_candidates):
    reg = ModelRegistry()
    worker = ctx("worker-a", "tenant-alpha", "ACT-ANALYST", "ACT-WORKER")
    mgr = ctx("mgr-a", "tenant-alpha", "ACT-SOC-MANAGER")
    c = ml_candidates["cands"]["LOGISTIC_REGRESSION"]
    reg.submit(worker, model_id="lr", version="1", bundle_dir=c.bundle_dir, manifest_sha256=c.manifest_sha256,
               policy_sha256=c.policy_sha256, training_data="SYNTHETIC")
    reg.transition(worker, "lr", "1", "VALIDATED", evidence_ref="f02-exp10-dev")
    reg.transition(mgr, "lr", "1", "APPROVED", evidence_ref="exp10")
    return reg, worker


def _bound_args(ml_candidates):
    u = copy.deepcopy(ml_candidates["data"]["units"][1])
    content = json.dumps(u, sort_keys=True).encode()
    refs = [{"evidenceId": "e1", "evidenceVersion": "1", "tenantId": "tenant-alpha"}]
    recs = [{**refs[0], "sha256": hashlib.sha256(content).hexdigest()}]
    return dict(model_id="lr", version="1", unit=u, input_refs=refs, evidence_records=recs,
                evidence_contents={"e1": content}, unit_derivation=B.UNIT_JSON_V1)


def test_every_result_names_its_binding_profile(reg_w, ml_candidates):
    reg, w = reg_w
    legacy = MLService(reg).infer(w, model_id="lr", version="1", unit=_bound_args(ml_candidates)["unit"],
                                  input_refs=[{"evidenceId": "e1", "evidenceVersion": "1", "tenantId": "tenant-alpha"}])
    assert legacy["native"]["bindingProfile"] == B.PROFILE_HISTORICAL_COMPATIBILITY
    assert to_frontend(legacy)["bindingProfile"] == B.PROFILE_HISTORICAL_COMPATIBILITY
    bound = P.integrated_ml_service(reg).infer(w, **_bound_args(ml_candidates))
    assert bound["native"]["bindingProfile"] == B.PROFILE_MANDATORY and bound["native"]["bindingStatus"] == "BOUND"
    assert to_frontend(bound)["bindingProfile"] == B.PROFILE_MANDATORY


def test_integrated_factory_cannot_disable_binding_or_enable_trial_models(reg_w):
    reg, _ = reg_w
    svc = P.integrated_ml_service(reg)
    assert svc.require_evidence_binding is True and P.require_integrated_ml_service(svc) is svc
    for kw, reason in (({"require_evidence_binding": False}, "EVIDENCE_BINDING_MANDATORY"),
                       ({"require_evidence_binding": None}, "EVIDENCE_BINDING_MANDATORY"),
                       ({"allow_trial_models": True}, "TRIAL_MODELS_NOT_ALLOWED")):
        with pytest.raises(P.ProfileViolation) as e:
            P.integrated_ml_service(reg, **kw)
        assert e.value.reason == reason
    with pytest.raises(P.ProfileViolation):
        P.require_integrated_ml_service(MLService(reg))  # the historical default is never integrated


@pytest.mark.parametrize("value", ["false", "true", 0, 1, None])
def test_non_bool_binding_flag_is_rejected(reg_w, value):
    reg, _ = reg_w
    with pytest.raises(TypeError):
        MLService(reg, require_evidence_binding=value)


def test_result_gate_accepts_only_bound_or_explicitly_refused_mandatory_results(reg_w, ml_candidates):
    reg, w = reg_w
    strict = P.integrated_ml_service(reg)
    bound = strict.infer(w, **_bound_args(ml_candidates))
    assert P.require_bound_ml_result(bound) is bound
    missing = strict.infer(w, model_id="lr", version="1", unit=_bound_args(ml_candidates)["unit"],
                           input_refs=[{"evidenceId": "e1", "evidenceVersion": "1", "tenantId": "tenant-alpha"}])
    assert missing["jobState"] == "FAILED" and P.require_bound_ml_result(missing) is missing  # stored as a refusal
    legacy = MLService(reg).infer(w, **_bound_args(ml_candidates))  # bound, but from the historical profile
    with pytest.raises(P.ProfileViolation):
        P.require_bound_ml_result(legacy)
    forged = copy.deepcopy(bound)
    forged["native"]["evidenceBinding"]["sourceEvidence"][0]["sha256"] = "0" * 64
    with pytest.raises(P.ProfileViolation) as e:
        P.require_bound_ml_result(forged)
    assert e.value.reason == "EVIDENCE_BINDING_INVALID"
    unbound = copy.deepcopy(bound)
    unbound["native"]["bindingStatus"] = "NOT_BOUND_NO_VAULT_RECORDS"
    with pytest.raises(P.ProfileViolation):
        P.require_bound_ml_result(unbound)
    assert P.require_bound_ml_result({"discipline": "NLP"}) == {"discipline": "NLP"}


def test_nlp_exposure_gate_refuses_multi_process_and_unenforced(monkeypatch):
    gw = NLPWorkerGateway()
    assert P.require_nlp_exposure(gw, processes=1)["osLimitsEnforced"] is True
    with pytest.raises(P.ProfileViolation) as e:
        P.require_nlp_exposure(gw, processes=2)
    assert e.value.reason == "NLP_SHARED_LIMITER_REQUIRED"
    monkeypatch.setattr(gw, "enforcement", lambda: {"enforced": False})
    with pytest.raises(P.ProfileViolation) as e:
        P.require_nlp_exposure(gw, processes=1)
    assert e.value.reason == "NLP_RESOURCE_ENFORCEMENT_UNAVAILABLE"
