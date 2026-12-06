"""Regression tests for D-B01-01 and abstention policy v2 (SYNTHETIC fixtures; reference values computed
independently in the tests)."""
import json
import math

import numpy as np
import pytest
from hypothesis import given, settings, strategies as st

from veritrace_b01.adapters import parse_hdfs
from veritrace_b01.artifacts import save_bundle
from veritrace_b01.features import FeaturePipeline
from veritrace_b01.inference import DecisionPolicy, InferenceEngine, unit_from_lines
from veritrace_b01.models import build
from veritrace_b01.policy import (LOGIT_LIMIT, AbstentionPolicyV2, PolicyIntegrityError, load_policy, save_policy,
                                  select_margin, v1_regions_reachable)
from veritrace_b01.selective import selective_report
from veritrace_b01.synthetic import hdfs_lines


def _logit(p):
    p = min(max(p, 1e-6), 1 - 1e-6)
    return math.log(p / (1 - p))


def _sig(z):
    return 1 / (1 + math.exp(-z))


@pytest.fixture(scope="module")
def parts(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("v2")
    lines, labels = hdfs_lines(800, 0.15, seed=31)
    (tmp / "HDFS.log").write_text("\n".join(lines) + "\n")
    (tmp / "l.csv").write_text("BlockId,Label\n" + "".join(f"{b},{'Anomaly' if v else 'Normal'}\n" for b, v in labels.items()))
    ds, _ = parse_hdfs(tmp / "HDFS.log", tmp / "l.csv")
    fp = FeaturePipeline(min_support=3).fit(ds)
    m = build("LOGISTIC_REGRESSION", {"C": 1.0, "class_weight": None}).fit(fp.transform(ds), ds.labels)
    x = fp.transform(ds.subset(np.array([int(np.flatnonzero(ds.labels == 0)[0])])))[0]
    return tmp, fp, m, x


def engine(parts, threshold, abst=None, band=0.10):
    _, fp, m, _ = parts
    dp = DecisionPolicy("LOGISTIC_REGRESSION", threshold, band, 0.5, 0.0, 0.5, "CALIBRATED_PROBABILITY", None)
    return InferenceEngine({"modelId": "syn", "profile": "HDFS_v1"}, m, fp, dp, abstention=abst)


def v2(threshold, margin):
    return AbstentionPolicyV2("syn", "0" * 64, "LOGISTIC_REGRESSION", threshold, "logit", margin)


def state(eng, x, p):
    return eng._decide({}, x, p, False)["state"]


# --- D-B01-01 reproduction and detection --------------------------------------------------------

def high_threshold_anomalies_are_decided(eng, x) -> bool:
    """Regression property: a high-confidence anomaly near a high threshold must be reportable."""
    return all(state(eng, x, p) == "ANOMALOUS" for p in (0.99, 0.999, 1.0))


def test_v1_defect_reproduced_and_detected(parts):
    *_, x = parts
    old = engine(parts, 0.966)  # original HDFS LR threshold with the frozen +/-0.10 band
    assert [state(old, x, p) for p in (0.97, 0.994, 0.999, 1.0)] == ["UNCERTAIN"] * 4
    assert v1_regions_reachable(0.966, 0.10, True) == {"ANOMALOUS": False, "NORMAL": True}
    assert not high_threshold_anomalies_are_decided(old, x)  # the regression check flags v1
    assert high_threshold_anomalies_are_decided(engine(parts, 0.966, v2(0.966, 1.0)), x)


def test_v1_low_threshold_normal_unreachable_and_v2_fix(parts):
    *_, x = parts
    old = engine(parts, 0.0725)  # original BGL LR threshold
    assert v1_regions_reachable(0.0725, 0.10, True)["NORMAL"] is False
    assert state(old, x, 0.0001) == "UNCERTAIN"
    assert state(engine(parts, 0.0725, v2(0.0725, 1.0)), x, 0.0001) == "NORMAL"


def test_probability_boundaries_zero_and_one(parts):
    *_, x = parts
    for t in (0.01, 0.5, 0.966, 0.999):
        e = engine(parts, t, v2(t, 1.0))
        assert state(e, x, 0.0) == "NORMAL" and state(e, x, 1.0) == "ANOMALOUS"


def test_high_confidence_normal_near_high_threshold(parts):
    *_, x = parts
    e = engine(parts, 0.966, v2(0.966, 1.0))
    assert state(e, x, 0.5) == "NORMAL" and state(e, x, 0.001) == "NORMAL"


def test_genuine_uncertainty_is_abstained_not_converted(parts):
    *_, x = parts
    t, d = 0.966, 1.0
    e = engine(parts, t, v2(t, d))
    for side in (-0.5, 0.5):  # inside the log-odds margin on both sides
        r = e._decide({}, x, _sig(_logit(t) + side * d), False)
        assert r["state"] == "UNCERTAIN" and "NEAR_DECISION_THRESHOLD" in r["reason_codes"]
        assert r["model_decision"] == ("ANOMALOUS" if side > 0 else "NORMAL")  # disclosed, not acted on
        assert r["policy_version"] == "b01-abstention-v2"
    assert state(e, x, _sig(_logit(t) + 1.01 * d)) == "ANOMALOUS"
    assert state(e, x, _sig(_logit(t) - 1.01 * d)) == "NORMAL"


@settings(max_examples=150, deadline=None)
@given(st.floats(0.0005, 0.9995), st.floats(0.0, 6.0))
def test_property_v2_both_regions_always_reachable(t, d):
    if d >= LOGIT_LIMIT - abs(_logit(t)):
        with pytest.raises(ValueError):
            v2(t, d)
        return
    p = v2(t, d)
    assert not p.near_threshold(1.0)[0] and not p.near_threshold(0.0)[0]


def test_policy_validation_and_identity(tmp_path):
    with pytest.raises(ValueError):
        v2(0.5, -0.1)
    with pytest.raises(ValueError):
        v2(1.0, 0.5)
    with pytest.raises(ValueError):
        v2(0.999999, 1.0)
    with pytest.raises(ValueError):
        AbstentionPolicyV2("m", "0" * 64, "ISOLATION_FOREST", 0.4, "band", 0.1)
    p = v2(0.9, 1.0)
    assert p.sha256() == AbstentionPolicyV2.from_json(p.to_json()).sha256() and p.policy_id.startswith("syn:b01-abstention-v2:")
    sha = save_policy(p, tmp_path / "p.json")
    assert load_policy(tmp_path / "p.json", sha, "0" * 64).margin == 1.0
    with pytest.raises(PolicyIntegrityError, match="different model"):
        load_policy(tmp_path / "p.json", sha, "1" * 64)
    with pytest.raises(PolicyIntegrityError, match="digest"):
        load_policy(tmp_path / "p.json", "f" * 64, "0" * 64)
    with pytest.raises(PolicyIntegrityError, match="schema"):
        AbstentionPolicyV2.from_json(json.dumps({"schema": "x"}))


def test_score_space_policy_for_isolation_forest():
    p = AbstentionPolicyV2("m", "0" * 64, "ISOLATION_FOREST", 0.4, "score", 0.01)
    assert p.near_threshold([0.405, 0.42, 0.39])[0] and not p.near_threshold([0.42])[0]


# --- engine integration under v2: guards and outcomes preserved ---------------------------------

@pytest.fixture(scope="module")
def bundle_v2(parts):
    tmp, fp, m, _ = parts
    dec = {"kind": "LOGISTIC_REGRESSION", "threshold": 0.9, "band": 0.1, "maxOovShare": 0.5, "oovUncertainShare": 0.0,
           "extrapolationMargin": 0.5, "scoreSemantics": "CALIBRATED_PROBABILITY", "calibrator": None}
    msha = save_bundle(tmp / "b", m, fp.to_json(), dec, {"modelId": "syn", "profile": "HDFS_v1", "featurePipelineSha256": fp.digest()})
    p = AbstentionPolicyV2("syn", msha, "LOGISTIC_REGRESSION", 0.9, "logit", 1.0)
    psha = save_policy(p, tmp / "policy.json")
    return tmp, msha, psha


EV = [{"time": 1, "component": "dfs.DataNode$PacketResponder", "level": "INFO", "message": "PacketResponder 1 for block blk_1 terminating"}]


def test_engine_loads_verified_v2_and_preserves_guards(bundle_v2):
    tmp, msha, psha = bundle_v2
    e = InferenceEngine.load(tmp / "b", msha, tmp / "policy.json", psha)
    assert e.available and e.abstention is not None
    ok = e.predict(unit_from_lines("HDFS_v1", EV))
    assert ok["policy_version"] == "b01-abstention-v2" and ok["artifact_manifest_sha256"] == msha
    unsup = e.predict(unit_from_lines("HDFS_v1", [{"time": i, "component": "x.Y", "level": "INFO", "message": f"novel {i}"} for i in range(5)]))
    assert unsup["state"] == "UNSUPPORTED"
    assert e.predict({"schema": "bad"})["state"] == "INVALID"
    integ = e.predict(unit_from_lines("HDFS_v1", EV, integrity_outcome="INVALID"))
    assert integ["integrity_outcome"] == "INVALID" and integ["integrity_override"] is False
    assert "INTEGRITY_FAILURE_TAKES_PRECEDENCE" in integ["reason_codes"]


@pytest.mark.parametrize("bad", ["digest", "missing_digest", "threshold", "bundle"])
def test_untrusted_or_mismatched_policy_makes_model_unavailable(bundle_v2, bad, tmp_path):
    tmp, msha, psha = bundle_v2
    path, sha = tmp / "policy.json", psha
    if bad == "digest":
        sha = "f" * 64
    elif bad == "missing_digest":
        sha = None
    elif bad == "threshold":
        path = tmp_path / "p.json"
        sha = save_policy(AbstentionPolicyV2("syn", msha, "LOGISTIC_REGRESSION", 0.8, "logit", 1.0), path)
    else:
        path = tmp_path / "p.json"
        sha = save_policy(AbstentionPolicyV2("syn", "a" * 64, "LOGISTIC_REGRESSION", 0.9, "logit", 1.0), path)
    e = InferenceEngine.load(tmp / "b", msha, path, sha)
    assert not e.available and e.predict(unit_from_lines("HDFS_v1", EV))["state"] == "MODEL_UNAVAILABLE"


def test_default_remains_original_v1(bundle_v2):
    tmp, msha, _ = bundle_v2
    e = InferenceEngine.load(tmp / "b", msha)
    assert e.abstention is None and e.predict(unit_from_lines("HDFS_v1", EV))["policy_version"] == "b01-abstention-v1"


# --- margin selection and selective metrics: independent reference calculations ---------------

def test_select_margin_known_answer():
    t = 0.5
    z = np.array([-3.0, -0.4, 0.2, 0.6, 3.0, -0.05, 2.5, 0.3, -2.0, 4.0])
    vals = 1 / (1 + np.exp(-z))
    y = np.array([0, 0, 1, 1, 1, 0, 1, 0, 0, 1])
    dec = np.ones(10, bool)
    m, rows = select_margin(vals, y, dec, t, "logit", (0.0, 0.1, 0.25, 0.5), budget=0.25)
    # anomalies |z| = 0.2, 0.6, 3, 2.5, 4 ; normals |z| = 3, 0.4, 0.05, 0.3, 2
    # margin 0.25: anomaly 1/5, normal 1/5 -> ok ; 0.5: anomaly 1/5, normal 3/5 -> over budget
    assert m == 0.25 and [r["withinBudget"] for r in rows] == [True, True, True, False]
    dec2 = dec.copy()
    dec2[5] = False  # a unit already abstained by guards is not charged to the margin
    assert select_margin(vals, y, dec2, t, "logit", (0.25,), budget=0.1)[1][0]["marginAbstentionNormal"] == 0.0


def _oracle(y, s):
    P = sum(1 for v in y if v == 1)
    N = len(y) - P
    tp = sum(1 for v, q in zip(y, s) if v == 1 and q == "ANOMALOUS")
    fp = sum(1 for v, q in zip(y, s) if v == 0 and q == "ANOMALOUS")
    fn = sum(1 for v, q in zip(y, s) if v == 1 and q == "NORMAL")
    dec = sum(1 for q in s if q in ("NORMAL", "ANOMALOUS"))
    return {"cov": dec / len(y), "risk": (fp + fn) / dec if dec else None, "rec": tp / P if P else None,
            "fpr": fp / N if N else None,
            "abst1": sum(1 for v, q in zip(y, s) if v == 1 and q not in ("NORMAL", "ANOMALOUS")) / P if P else None}


def test_selective_report_known_answer_and_denominators():
    y = [1, 1, 1, 1, 0, 0, 0, 0, 0, 0]
    s = ["ANOMALOUS", "NORMAL", "UNCERTAIN", "UNSUPPORTED", "NORMAL", "NORMAL", "ANOMALOUS", "UNCERTAIN", "NORMAL", "INVALID"]
    r = selective_report(np.array(y), s)
    assert r["coverage"] == 0.6 and r["abstentionRate"] == 0.2 and r["unsupportedRate"] == 0.1
    assert r["selectiveRisk"] == pytest.approx(2 / 6)
    assert r["decidedPrecision"] == 0.5 and r["decidedRecall"] == 0.5
    assert r["endToEndRecall"] == 0.25  # abstained and unsupported anomalies stay in the denominator
    assert r["endToEndFnr"] == 0.75 and r["anomaliesNotDecided"] == 2 and r["anomaliesMissedAsNormal"] == 1
    assert r["endToEndFpr"] == pytest.approx(1 / 6)
    assert r["classConditionalNotDecided"] == {"anomaly": 0.5, "normal": pytest.approx(2 / 6)}
    assert r["classConditionalAbstention"]["anomaly"] == 0.25 and r["classConditionalUnsupported"]["anomaly"] == 0.25


def test_mutation_denominator_dropping_abstentions_is_detected():
    y = np.array([1, 1, 1, 1])
    s = ["ANOMALOUS", "UNCERTAIN", "UNCERTAIN", "UNCERTAIN"]
    r = selective_report(y, s)
    assert r["decidedRecall"] == 1.0 and r["endToEndRecall"] == 0.25  # a decided-only denominator would hide 3 misses


@settings(max_examples=200, deadline=None)
@given(st.lists(st.tuples(st.integers(0, 1), st.sampled_from(["NORMAL", "ANOMALOUS", "UNCERTAIN", "UNSUPPORTED"])), min_size=1, max_size=60))
def test_property_selective_report_matches_oracle(pairs):
    y = [a for a, _ in pairs]
    s = [b for _, b in pairs]
    r, o = selective_report(np.array(y), s), _oracle(y, s)
    assert r["coverage"] == pytest.approx(o["cov"])
    assert (r["selectiveRisk"] is None and o["risk"] is None) or r["selectiveRisk"] == pytest.approx(o["risk"])
    assert (r["endToEndRecall"] is None and o["rec"] is None) or r["endToEndRecall"] == pytest.approx(o["rec"])
    assert (r["endToEndFpr"] is None and o["fpr"] is None) or r["endToEndFpr"] == pytest.approx(o["fpr"])
    a = r["classConditionalNotDecided"]["anomaly"]
    assert (a is None and o["abst1"] is None) or a == pytest.approx(o["abst1"])


def test_selective_report_rejects_bad_input():
    with pytest.raises(ValueError, match="unknown"):
        selective_report(np.array([1]), ["MAYBE"])
    with pytest.raises(ValueError, match="shape"):
        selective_report(np.array([1, 0]), ["NORMAL"])
