"""Inference engine behaviour on a SYNTHETIC-trained bundle (pipeline test, not real-data evidence)."""
import copy
import json

import numpy as np
import pytest
from hypothesis import given, settings, strategies as st

from veritrace_b01.adapters import parse_hdfs
from veritrace_b01.artifacts import save_bundle
from veritrace_b01.calibration import PlattCalibrator
from veritrace_b01.features import FeaturePipeline
from veritrace_b01.inference import SCHEMA, STATES, InferenceEngine, unit_from_lines, validate_unit
from veritrace_b01.models import build, model_score
from veritrace_b01.synthetic import hdfs_lines

N_EV = {"component": "dfs.DataNode$PacketResponder", "level": "INFO"}


def ev(t, msg, comp="dfs.DataNode$PacketResponder", level="INFO"):
    return {"time": t, "component": comp, "level": level, "message": msg}


NORMAL_EVENTS = [
    ev(1, "Receiving block blk_9 src: /10.0.0.1:5000 dest: /10.0.0.2:50010", "dfs.DataNode$DataXceiver"),
    ev(2, "BLOCK* NameSystem.addStoredBlock: blockMap updated: 10.0.0.3:50010 is added to blk_9 size 77", "dfs.FSNamesystem"),
    ev(3, "PacketResponder 1 for block blk_9 terminating"),
    ev(4, "Received block blk_9 of size 77 from /10.0.0.4"),
    ev(5, "Receiving block blk_9 src: /10.0.0.1:5000 dest: /10.0.0.2:50010", "dfs.DataNode$DataXceiver"),
]
ANOM_EVENTS = NORMAL_EVENTS + [ev(6, "blk_9 Got exception while serving to /10.0.0.7:", "dfs.DataNode", "WARN")] * 3


@pytest.fixture(scope="module")
def engine_and_bundle(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("inf")
    lines, labels = hdfs_lines(1500, 0.15, seed=21)
    (tmp / "HDFS.log").write_text("\n".join(lines) + "\n")
    (tmp / "l.csv").write_text("BlockId,Label\n" + "".join(f"{b},{'Anomaly' if v else 'Normal'}\n" for b, v in labels.items()))
    ds, _ = parse_hdfs(tmp / "HDFS.log", tmp / "l.csv")
    tr, ca = ds.subset(np.arange(1000)), ds.subset(np.arange(1000, 1500))
    fp = FeaturePipeline(min_support=3).fit(tr)
    X, Xc = fp.transform(tr), fp.transform(ca)
    m = build("LOGISTIC_REGRESSION", {"C": 1.0, "class_weight": None}).fit(X, tr.labels)
    cal = PlattCalibrator().fit(model_score("LOGISTIC_REGRESSION", m, Xc), ca.labels, "calibration")
    decision = {"kind": "LOGISTIC_REGRESSION", "threshold": 0.5, "band": 0.1, "maxOovShare": 0.5, "oovUncertainShare": 0.0,
                "extrapolationMargin": 0.5, "scoreSemantics": "CALIBRATED_PROBABILITY", "calibrator": cal.to_dict()}
    manifest = {"modelId": "synthetic-lr", "modelVersion": "test", "profile": "HDFS_v1", "featurePipelineSha256": fp.digest()}
    sha = save_bundle(tmp / "bundle", m, fp.to_json(), decision, manifest)
    return InferenceEngine.load(tmp / "bundle", sha), tmp / "bundle", sha


def U(events, **kw):
    return unit_from_lines("HDFS_v1", copy.deepcopy(events), **kw)


def test_normal_and_anomalous_unseen_units(engine_and_bundle):
    e, *_ = engine_and_bundle
    assert e.available
    n, a = e.predict(U(NORMAL_EVENTS, unit_id="x")), e.predict(U(ANOM_EVENTS))
    assert n["state"] == "NORMAL" and a["state"] == "ANOMALOUS"
    assert a["calibrated_probability"] > n["calibrated_probability"]
    assert n["unit_id"] == "x" and n["model_id"] == "synthetic-lr" and n["authority"] == "ADVISORY_ONLY"
    assert set(n) >= {"score_semantics", "raw_score", "threshold", "uncertainty", "reason_codes", "feature_context"}
    json.dumps(a)  # structured, serialisable output


def test_reordered_events_give_identical_result(engine_and_bundle):
    e, *_ = engine_and_bundle
    assert e.predict(U(ANOM_EVENTS[::-1])) == e.predict(U(ANOM_EVENTS))


def test_duplicates_flagged(engine_and_bundle):
    e, *_ = engine_and_bundle
    r = e.predict(U(NORMAL_EVENTS + [NORMAL_EVENTS[0]]))
    assert "DUPLICATE_EVENTS_PRESENT" in r["reason_codes"]


def test_unseen_event_types_uncertain_or_unsupported(engine_and_bundle):
    e, *_ = engine_and_bundle
    some = e.predict(U(NORMAL_EVENTS + [ev(9, "totally new message kind", "new.Component")]))
    assert some["state"] == "UNCERTAIN" and "UNSEEN_EVENT_TYPES" in some["reason_codes"]
    most = e.predict(U([ev(i, f"novel thing {i}", "x.Y") for i in range(10)]))
    assert most["state"] == "UNSUPPORTED" and "UNSEEN_EVENT_TYPES_DOMINANT" in most["reason_codes"]


def test_extreme_bounded_values_uncertain(engine_and_bundle):
    e, *_ = engine_and_bundle
    r = e.predict(U(NORMAL_EVENTS * 400))
    assert r["state"] == "UNCERTAIN" and "OUTSIDE_TRAINING_RANGE" in r["reason_codes"]


def test_profile_mismatch_unsupported(engine_and_bundle):
    e, *_ = engine_and_bundle
    u = U(NORMAL_EVENTS)
    u["profile"] = "BGL"
    assert e.predict(u)["state"] == "UNSUPPORTED"


@pytest.mark.parametrize("mutate,code", [
    (lambda u: "not a dict", "NOT_AN_OBJECT"),
    (lambda u: {**u, "schema": "v0"}, "SCHEMA_MISMATCH"),
    (lambda u: {**u, "extra": 1}, "UNKNOWN_FIELDS"),
    (lambda u: {**u, "profile": 3}, "PROFILE_MISSING"),
    (lambda u: {**u, "unit_id": 5}, "UNIT_ID_TYPE"),
    (lambda u: {**u, "integrity_outcome": "PROBABLY_FINE"}, "INTEGRITY_OUTCOME_UNKNOWN"),
    (lambda u: {**u, "events": "x"}, "EVENTS_NOT_LIST"),
    (lambda u: {**u, "events": []}, "EVENTS_EMPTY"),
    (lambda u: {**u, "events": [1]}, "EVENT_NOT_OBJECT"),
    (lambda u: {**u, "events": [{"time": 1, "component": "c", "level": "I"}]}, "EVENT_FIELDS"),
    (lambda u: {**u, "events": [{**u["events"][0], "time": "yesterday"}]}, "EVENT_TIME_INVALID"),
    (lambda u: {**u, "events": [{**u["events"][0], "time": float("nan")}]}, "EVENT_TIME_INVALID"),
    (lambda u: {**u, "events": [{**u["events"][0], "time": True}]}, "EVENT_TIME_INVALID"),
    (lambda u: {**u, "events": [{**u["events"][0], "message": 42}]}, "EVENT_FIELD_TYPE"),
    (lambda u: {**u, "events": [{**u["events"][0], "node": 1}]}, "EVENT_FIELD_TYPE"),
    (lambda u: {**u, "events": [{**u["events"][0], "message": "x" * 5000}]}, "EVENT_FIELD_BOUNDS"),
    (lambda u: {**u, "events": [{**u["events"][0], "component": ""}]}, "EVENT_FIELD_BOUNDS"),
    (lambda u: {**u, "events": [u["events"][0]] * 100_001}, "TOO_MANY_EVENTS"),
])
def test_invalid_inputs(engine_and_bundle, mutate, code):
    e, *_ = engine_and_bundle
    r = e.predict(mutate(U(NORMAL_EVENTS)))
    assert r["state"] == "INVALID" and code in r["reason_codes"]
    assert "raw_score" not in r


@settings(max_examples=80, deadline=None)
@given(st.recursive(st.none() | st.booleans() | st.integers() | st.floats() | st.text(max_size=10),
                    lambda c: st.lists(c, max_size=3) | st.dictionaries(st.text(max_size=8), c, max_size=4), max_leaves=12))
def test_property_arbitrary_input_never_crashes(engine_and_bundle, junk):
    e, *_ = engine_and_bundle
    for cand in (junk, {"schema": SCHEMA, "profile": "HDFS_v1", "events": junk}):
        r = e.predict(cand)
        assert r["state"] in STATES


def test_integrity_failure_is_never_overridden(engine_and_bundle):
    e, *_ = engine_and_bundle
    r = e.predict(U(NORMAL_EVENTS, integrity_outcome="INVALID"))
    assert r["integrity_outcome"] == "INVALID" and r["integrity_override"] is False
    assert "INTEGRITY_FAILURE_TAKES_PRECEDENCE" in r["reason_codes"] and r["authority"] == "ADVISORY_ONLY"


def test_batch_equals_single(engine_and_bundle):
    e, *_ = engine_and_bundle
    units = [U(NORMAL_EVENTS), "bad", U(ANOM_EVENTS)]
    assert e.predict_many(units) == [e.predict(u) for u in units]


def test_model_unavailable(engine_and_bundle, tmp_path):
    _, bdir, sha = engine_and_bundle
    e = InferenceEngine.load(tmp_path / "missing", sha)
    r = e.predict(U(NORMAL_EVENTS))
    assert not e.available and r["state"] == "MODEL_UNAVAILABLE"
    e2 = InferenceEngine.load(bdir, "0" * 64)
    assert e2.predict(U(NORMAL_EVENTS))["state"] == "MODEL_UNAVAILABLE"


def test_validate_unit_accepts_conforming():
    assert validate_unit(U(NORMAL_EVENTS)) == []
