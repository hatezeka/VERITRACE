"""M18 / P29: JSON artifact parity, engine guards, training data discipline, service governance."""

from __future__ import annotations

import json
import shutil

import numpy as np
import pytest

from veritrace.errors import Conflict, Forbidden, NotVisible, StateNotReady

from veritrace_b01.models import build, model_score

from veritrace_ai.contracts import validate_result
from veritrace_ai.ml import synthetic as S
from veritrace_ai.ml.artifact import (ArtifactError, JsonModel, artifact_sha256, canonical_bytes, export_pipeline)
from veritrace_ai.ml.engine import F02InferenceEngine, validate_unit
from veritrace_ai.ml.service import MLService, ModelRegistry, observe_drift
from veritrace_ai.ml.train import CandidateHeld, to_dataset, train_candidates, unit_content_digest

from .f02_helpers import ctx

PARAMS = {
    "ISOLATION_FOREST": [{"n_estimators": 30, "max_samples": 64, "max_features": 1.0},
                         {"n_estimators": 60, "max_samples": 256, "max_features": 0.5}],
    "LOGISTIC_REGRESSION": [{"C": 0.1}, {"C": 10.0, "class_weight": "balanced"}],
    "RANDOM_FOREST": [{"n_estimators": 25, "max_depth": None, "min_samples_leaf": 1},
                      {"n_estimators": 40, "max_depth": 6, "min_samples_leaf": 5, "class_weight": "balanced_subsample"}],
}


@pytest.mark.parametrize("kind", list(PARAMS))
@pytest.mark.parametrize("seed", [0, 1, 2])
def test_json_artifact_matches_sklearn_exactly(kind, seed):
    """Differential test against the live scikit-learn estimator (property-style over seeds and params)."""
    rng = np.random.default_rng(seed)
    d = int(rng.integers(5, 30))
    X = rng.poisson(rng.uniform(0.5, 6), (600, d)).astype(float)
    y = (X[:, 0] + rng.normal(0, 1.5, 600) > np.median(X[:, 0])).astype(int)
    for p in PARAMS[kind]:
        m = build(kind, p)
        m.fit(X, y) if kind != "ISOLATION_FOREST" else m.fit(X)
        body = export_pipeline(kind, m)
        jm = JsonModel.from_bytes(canonical_bytes(body), artifact_sha256(body))
        Xt = np.vstack([rng.poisson(3, (300, d)).astype(float) * rng.choice([0.0, 0.5, 1, 4, 40], (300, d)),
                        np.zeros((1, d)), X[:5]])
        assert np.max(np.abs(jm.score(Xt) - model_score(kind, m, Xt))) <= 1e-12


def _lr_body():
    X = np.random.default_rng(3).poisson(3, (200, 4)).astype(float)
    m = build("LOGISTIC_REGRESSION", {"C": 1.0})
    m.fit(X, (X[:, 0] > 3).astype(int))
    return export_pipeline("LOGISTIC_REGRESSION", m)


def test_artifact_rejects_tamper_wrong_digest_and_bad_shapes():
    body = _lr_body()
    good = artifact_sha256(body)
    data = canonical_bytes(body)
    with pytest.raises(ArtifactError):
        JsonModel.from_bytes(data, "0" * 64)
    tampered = json.loads(data)
    tampered["linear"]["intercept"] += 1.0
    with pytest.raises(ArtifactError):
        JsonModel.from_bytes(canonical_bytes(tampered), good)
    bad = json.loads(data)
    bad["linear"]["coef"] = bad["linear"]["coef"][:-1]
    with pytest.raises(ArtifactError):
        JsonModel.from_bytes(canonical_bytes(bad), artifact_sha256(bad))
    with pytest.raises(ArtifactError):
        JsonModel.from_bytes(b"\x80\x04pickle", "0" * 64)
    jm = JsonModel.from_bytes(data, good)
    with pytest.raises(ArtifactError):
        jm.score(np.zeros((2, 7)))


def test_artifact_contains_only_json_data():
    body = _lr_body()
    text = canonical_bytes(body).decode()
    assert json.loads(text) == body
    for marker in ("__reduce__", "pickle", "lambda", "import"):
        assert marker not in text


def test_inference_features_equal_training_features(ml_candidates):
    """Train/inference parity: the inference featurizer reproduces FeaturePipeline.transform on the same units."""
    c = ml_candidates["cands"]["LOGISTIC_REGRESSION"]
    eng = F02InferenceEngine.load(c.bundle_dir, c.manifest_sha256)
    units = ml_candidates["data"]["units"][:200]
    ds = to_dataset(S.PROFILE, units, [0] * 200)
    assert np.array_equal(eng.featurize(units), eng.pipeline.transform(ds))


@pytest.mark.parametrize("kind", ["ISOLATION_FOREST", "LOGISTIC_REGRESSION", "RANDOM_FOREST"])
def test_unknown_inputs_reach_expected_guard_states(ml_candidates, kind):
    c = ml_candidates["cands"][kind]
    eng = F02InferenceEngine.load(c.bundle_dir, c.manifest_sha256, expected_policy_sha256=c.policy_sha256)
    assert eng.available and eng.abstention is not None
    for cid, unit, expected in S.unknown_input_set():
        assert eng.predict(unit)["state"] in expected, cid


def test_bundle_tamper_yields_model_unavailable(ml_candidates, tmp_path):
    c = ml_candidates["cands"]["RANDOM_FOREST"]
    for victim in ("model.json", "feature_pipeline.json", "decision.json", "manifest.json"):
        d = tmp_path / victim
        shutil.copytree(c.bundle_dir, d)
        p = d / victim
        p.write_bytes(p.read_bytes().replace(b"0", b"1", 1))
        r = F02InferenceEngine.load(d, c.manifest_sha256).predict(ml_candidates["data"]["units"][0])
        assert r["state"] == "MODEL_UNAVAILABLE", victim
        assert "raw_score" not in r
    assert F02InferenceEngine.load(c.bundle_dir, c.manifest_sha256, expected_policy_sha256="f" * 64).available is False


def test_engine_is_deterministic_and_never_overrides_integrity(ml_candidates):
    c = ml_candidates["cands"]["LOGISTIC_REGRESSION"]
    eng = F02InferenceEngine.load(c.bundle_dir, c.manifest_sha256, expected_policy_sha256=c.policy_sha256)
    u = dict(ml_candidates["data"]["units"][5])
    a, b = eng.predict(u), eng.predict(u)
    assert a == b
    u["integrity_outcome"] = "INVALID"
    r = eng.predict(u)
    assert r["integrity_override"] is False and r["authority"] == "ADVISORY_ONLY"
    assert "INTEGRITY_FAILURE_TAKES_PRECEDENCE" in r["reason_codes"]


def test_validate_unit_strictness():
    base = S.generate(1, seed=4)["units"][0]
    assert validate_unit(base) == []
    assert "UNKNOWN_FIELDS" in validate_unit({**base, "x": 1})
    assert "EVENTS_EMPTY" in validate_unit({**base, "events": []})
    assert "EVENT_TIME_INVALID" in validate_unit({**base, "events": [{**base["events"][0], "time": -1}]})
    assert "EVENT_TIME_INVALID" in validate_unit({**base, "events": [{**base["events"][0], "time": True}]})
    assert validate_unit("x") == ["NOT_AN_OBJECT"]


# ------------------------------------------------------------------ training discipline


def test_split_is_chronological_and_test_is_not_used_for_selection(ml_candidates):
    sp = ml_candidates["split"]
    units = ml_candidates["data"]["units"]
    idx = sp["indices"]
    t_end = {k: max(max(e["time"] for e in units[i]["events"]) for i in v) for k, v in idx.items()}
    t_start = {k: min(min(e["time"] for e in units[i]["events"]) for i in v) for k, v in idx.items()}
    assert t_end["train"] < t_start["validation"] <= t_start["calibration"] <= t_start["test"]
    assert not (set(idx["train"]) & set(idx["test"]))
    for c in ml_candidates["cands"].values():
        pol = json.loads((c.bundle_dir / "policy.json").read_text())
        assert pol["selection"]["split"] == "validation" and pol["selection"]["heldOutDataUsed"] is False
        dec = json.loads((c.bundle_dir / "decision.json").read_text())
        assert dec["thresholdRule"] == "max F1 on validation"
        if dec["calibrator"]:
            assert dec["calibrator"]["fittedOn"] == "calibration"


def test_replayed_training_unit_in_test_split_holds_candidate(tmp_path):
    """BS-M18-001-E: a training unit replayed later (same events, shifted time) lands in test -> HELD."""
    g = S.generate(600, seed=6)
    units, labels = list(g["units"]), list(g["labels"])
    first = min(range(len(units)), key=lambda i: min(e["time"] for e in units[i]["events"]))
    late = max(max(e["time"] for e in u["events"]) for u in units) + 100.0
    t0 = min(e["time"] for e in units[first]["events"])
    replay = {**units[first], "unit_id": "replay-of-first",
              "events": [{**e, "time": e["time"] - t0 + late} for e in units[first]["events"]]}
    assert unit_content_digest(replay) == unit_content_digest(units[first])
    with pytest.raises(CandidateHeld):
        train_candidates(units + [replay], labels + [labels[first]], profile=S.PROFILE, out_dir=tmp_path,
                         dataset_ref={"class": "SYNTHETIC"}, kinds=("LOGISTIC_REGRESSION",))
    # control: without the replay the same data trains
    cands, _ = train_candidates(units, labels, profile=S.PROFILE, out_dir=tmp_path / "ok",
                                dataset_ref={"class": "SYNTHETIC"}, kinds=("LOGISTIC_REGRESSION",))
    assert "LOGISTIC_REGRESSION" in cands


# ------------------------------------------------------------------ service governance


@pytest.fixture
def ml_service(ml_candidates):
    reg = ModelRegistry()
    worker = ctx("worker-a", "tenant-alpha", "ACT-ANALYST", "ACT-WORKER")
    mgr = ctx("mgr-a", "tenant-alpha", "ACT-SOC-MANAGER")
    c = ml_candidates["cands"]["LOGISTIC_REGRESSION"]
    reg.submit(worker, model_id="lr", version="1", bundle_dir=c.bundle_dir, manifest_sha256=c.manifest_sha256,
               policy_sha256=c.policy_sha256, training_data="SYNTHETIC")
    reg.transition(worker, "lr", "1", "VALIDATED", evidence_ref="f02-exp10-dev")
    return reg, worker, mgr


def test_promotion_requires_distinct_approver(ml_service):
    reg, worker, mgr = ml_service
    with pytest.raises(Forbidden):
        reg.transition(worker, "lr", "1", "APPROVED", evidence_ref="x")  # worker lacks approve grant
    self_mgr = ctx("worker-a", "tenant-alpha", "ACT-SOC-MANAGER")
    with pytest.raises(Forbidden):
        reg.transition(self_mgr, "lr", "1", "APPROVED", evidence_ref="x")  # same principal as submitter
    with pytest.raises(StateNotReady):
        reg.transition(mgr, "lr", "1", "APPROVED", evidence_ref="")
    assert reg.transition(mgr, "lr", "1", "APPROVED", evidence_ref="exp10").state == "APPROVED"
    with pytest.raises(Forbidden):
        reg.transition(mgr, "lr", "1", "VALIDATED", evidence_ref="x")  # manager holds no train grant
    with pytest.raises(StateNotReady):
        reg.transition(worker, "lr", "1", "VALIDATED", evidence_ref="x")  # APPROVED -> VALIDATED not allowed


def test_versions_are_immutable(ml_service, ml_candidates):
    reg, worker, _ = ml_service
    c = ml_candidates["cands"]["LOGISTIC_REGRESSION"]
    with pytest.raises(Conflict):
        reg.submit(worker, model_id="lr", version="1", bundle_dir=c.bundle_dir, manifest_sha256=c.manifest_sha256,
                   policy_sha256=None, training_data="SYNTHETIC")


def test_unapproved_model_cannot_infer(ml_service, ml_candidates):
    reg, worker, _ = ml_service
    svc = MLService(reg)
    u = ml_candidates["data"]["units"][0]
    with pytest.raises(Forbidden):
        svc.infer(worker, model_id="lr", version="1", unit=u,
                  input_refs=[{"evidenceId": "e1", "evidenceVersion": "1", "tenantId": "tenant-alpha"}])


def test_infer_envelope_protected_integrity_and_tenancy(ml_service, ml_candidates):
    reg, worker, mgr = ml_service
    reg.transition(mgr, "lr", "1", "APPROVED", evidence_ref="exp10")
    svc = MLService(reg)
    u = {**ml_candidates["data"]["units"][1], "integrity_outcome": "VALID"}  # caller claim must be ignored
    refs = [{"evidenceId": "e1", "evidenceVersion": "1", "tenantId": "tenant-alpha"}]
    checks = [{"checkId": "c1", "tenantId": "tenant-alpha", "evidenceId": "e1", "kind": "RAW_SHA256", "outcome": "INVALID"},
              {"checkId": "c2", "tenantId": "tenant-beta", "evidenceId": "e1", "kind": "RAW_SHA256", "outcome": "VALID"}]
    r = svc.infer(worker, model_id="lr", version="1", unit=u, input_refs=refs, protected_checks=checks)
    assert validate_result(r) == []
    assert r["native"]["result"]["integrity_outcome"] == "INVALID"
    assert r["evidenceState"] == "INTEGRITY_FAILED" and r["humanReview"]["required"]
    assert "INTEGRITY_FAILURE_PRESENT" in r["humanReview"]["reasons"]
    assert [p["checkId"] for p in r["protectedIntegrity"]] == ["c1"]  # foreign-tenant check dropped
    assert r["confidence"]["semantics"] in ("CALIBRATED_PROBABILITY", "ANOMALY_SCORE_NOT_PROBABILITY")
    assert any("SYNTHETIC" in x for x in r["limitations"])
    assert all(f["findingClass"] != "EVIDENCE_SUPPORTED_FACT" for f in r["findings"])
    b = ctx("analyst-b", "tenant-beta", "ACT-ANALYST")
    with pytest.raises(NotVisible):
        svc.infer(b, model_id="lr", version="1", unit=u, input_refs=refs)
    with pytest.raises(NotVisible):
        svc.infer(worker, model_id="lr", version="1", unit=u,
                  input_refs=[{"evidenceId": "e9", "evidenceVersion": "1", "tenantId": "tenant-beta"}])
    events = svc.audit.events
    assert events[-1]["action"] == "ai.ml.infer"
    blob = json.dumps(events)
    assert "Receiving block" not in blob and "dfs." not in blob  # no evidence content in audit


def test_invalid_and_unsupported_units_map_to_sm12(ml_service, ml_candidates):
    reg, worker, mgr = ml_service
    reg.transition(mgr, "lr", "1", "APPROVED", evidence_ref="exp10")
    svc = MLService(reg)
    refs = [{"evidenceId": "e1", "evidenceVersion": "1", "tenantId": "tenant-alpha"}]
    states = {}
    for cid, unit, _ in S.unknown_input_set():
        r = svc.infer(worker, model_id="lr", version="1", unit=unit, input_refs=refs)
        assert validate_result(r) == []
        states[cid] = r["jobState"]
    assert states["U4-unknown-field"] == "FAILED" and states["U1-other-profile"] == "ABSTAINED"
    assert states["U2-all-unseen-templates"] == "ABSTAINED"


def test_drift_observation_never_acts(ml_service, ml_candidates):
    reg, worker, mgr = ml_service
    reg.transition(mgr, "lr", "1", "APPROVED", evidence_ref="exp10")
    svc = MLService(reg)
    refs = [{"evidenceId": "e1", "evidenceVersion": "1", "tenantId": "tenant-alpha"}]
    rs = [svc.infer(worker, model_id="lr", version="1", unit=u, input_refs=refs)
          for u in ml_candidates["data"]["units"][-60:]]
    p99 = svc._engine(reg.get(worker, "lr", "1")).pipeline.stats["oovEventShareP99"]
    rep = observe_drift(ctx("an", "tenant-alpha", "ACT-ANALYST"), rs, training_unseen_p99=p99)
    assert rep.decision == "NO_AUTOMATIC_ACTION"
    assert reg.get(worker, "lr", "1").state == "APPROVED"
    with pytest.raises(NotVisible):
        observe_drift(ctx("an", "tenant-beta", "ACT-ANALYST"), rs, training_unseen_p99=p99)


def test_manifest_edit_with_consistent_file_digests_is_refused(ml_candidates, tmp_path):
    """Changing manifest metadata (mutation M13) must invalidate the trusted manifest digest."""
    c = ml_candidates["cands"]["LOGISTIC_REGRESSION"]
    d = tmp_path / "b"
    shutil.copytree(c.bundle_dir, d)
    m = json.loads((d / "manifest.json").read_text())
    m["modelVersion"] = "9.9.9-forged"
    (d / "manifest.json").write_text(json.dumps(m, sort_keys=True, indent=1))
    assert F02InferenceEngine.load(d, c.manifest_sha256).available is False


def test_caller_integrity_claim_is_not_trusted(ml_service, ml_candidates):
    """Without a protected check the unit-supplied integrity_outcome is discarded (mutation M14)."""
    reg, worker, mgr = ml_service
    reg.transition(mgr, "lr", "1", "APPROVED", evidence_ref="exp10")
    svc = MLService(reg)
    refs = [{"evidenceId": "e1", "evidenceVersion": "1", "tenantId": "tenant-alpha"}]
    for claim in ("VALID", "INVALID"):
        r = svc.infer(worker, model_id="lr", version="1", unit={**ml_candidates["data"]["units"][2],
                                                                 "integrity_outcome": claim}, input_refs=refs)
        assert r["native"]["result"]["integrity_outcome"] is None
        assert r["protectedIntegrity"] == []
