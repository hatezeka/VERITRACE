import math
from fractions import Fraction

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from veritrace_d01 import metrics as m
from veritrace_d01.experiments.exp10 import oracle_scores


def test_ratio_and_undefined():
    assert m.ratio(1, 4, "x") == 0.25
    u = m.ratio(1, 0, "x")
    assert isinstance(u, m.Undefined) and not u and m.as_json(u)["undefined"] is True
    assert m.as_json(None) is None and m.as_json(3) == 3


def test_confusion_known_answers():
    c = m.Confusion.from_labels([1, 1, 0, 0, 1], [1, 0, 1, 0, 1])
    assert (c.tp, c.fp, c.fn, c.tn) == (2, 1, 1, 1)
    assert c.precision() == 2 / 3 and c.recall() == 2 / 3 and c.fpr() == 0.5 and c.accuracy() == 0.6
    assert c.f1() == 2 / 3 and c.specificity() == 0.5 and c.fnr() == 1 / 3
    assert (c + c).tp == 4 and c.n == 5
    empty = m.Confusion(0, 0, 0, 0)
    assert isinstance(empty.precision(), m.Undefined) and isinstance(empty.f1(), m.Undefined)
    with pytest.raises(ValueError):
        m.Confusion(-1, 0, 0, 0)
    with pytest.raises(ValueError):
        m.Confusion.from_labels([1], [1, 0])
    j = c.to_json()
    assert j["tp"] == 2 and j["precision"] == 2 / 3


def test_micro_macro_reports_undefined_classes():
    out = m.micro_macro({"a": m.Confusion(1, 0, 0, 0), "b": m.Confusion(0, 0, 0, 3)})
    assert out["micro"]["precision"] == 1.0
    assert out["macro"]["precisionClassesUndefined"] == 1


def test_scores_known_answers():
    s, y = [0.9, 0.8, 0.7, 0.1], [True, False, True, False]
    assert m.roc_auc(s, y) == 0.75
    assert abs(m.average_precision(s, y) - (1 + 2 / 3) / 2) < 1e-15
    assert abs(m.brier(s, y) - 0.1875) < 1e-15
    assert isinstance(m.roc_auc([0.1, 0.2], [True, True]), m.Undefined)
    assert isinstance(m.average_precision([0.1], [False]), m.Undefined)
    assert isinstance(m.brier([], []), m.Undefined)
    with pytest.raises(ValueError):
        m.roc_auc([float("nan"), 0.2], [True, False])
    with pytest.raises(ValueError):
        m.brier([1.5], [True])
    with pytest.raises(ValueError):
        m.roc_auc([0.1], [True, False])


def test_ece_bins_and_edges():
    e = m.expected_calibration_error([0.25, 0.75, 1.0], [False, True, True], 2)
    assert abs(e["ece"] - (1 / 3 * 0.25 + 2 / 3 * abs(1 - 0.875))) < 1e-15
    assert [b["count"] for b in e["bins"]] == [1, 2]
    assert m.expected_calibration_error([], [], 3)["ece"]["undefined"]
    assert m.expected_calibration_error([0.5], [True], 4)["bins"][0]["count"] == 0
    with pytest.raises(ValueError):
        m.expected_calibration_error([0.5], [True], 0)
    with pytest.raises(ValueError):
        m.expected_calibration_error([2.0], [True], 2)


scores = st.lists(st.tuples(st.sampled_from([0.0, 0.1, 0.25, 0.5, 0.5, 0.75, 1.0]), st.booleans()),
                  min_size=1, max_size=30)


@settings(max_examples=200, deadline=None)
@given(scores)
def test_metrics_agree_with_exact_oracle(pairs):
    s, y = [p for p, _ in pairs], [b for _, b in pairs]
    o = oracle_scores(s, [int(v) for v in y], 5, 0.5)
    auc = m.roc_auc(s, y)
    assert (o["rocAuc"] is None) == isinstance(auc, m.Undefined)
    if o["rocAuc"] is not None:
        assert abs(auc - o["rocAuc"]) < 1e-12
    ap = m.average_precision(s, y)
    if o["averagePrecision"] is not None:
        assert abs(ap - o["averagePrecision"]) < 1e-12 and 0 <= ap <= 1
    assert abs(m.brier(s, y) - o["brier"]) < 1e-12
    assert abs(m.expected_calibration_error(s, y, 5)["ece"] - o["ece"]) < 1e-12


def test_selective_metrics():
    O = m.SelectiveOutcome
    out = m.selective_metrics([O(True, True), O(True, False), O(False, None), O(True, None, answerable=False),
                               O(False, None, answerable=False)])
    assert out["coverage"] == 0.6 and abs(out["selectiveRisk"] - 2 / 3) < 1e-15
    assert out["correctAbstention"] == 0.5 and out["falseAnswerRate"] == 0.5 and out["answerableCoverage"] == 2 / 3
    with pytest.raises(ValueError):
        m.selective_metrics([O(True, None)])
    assert m.selective_metrics([])["coverage"]["undefined"]


def test_ranking_metrics():
    r = ["a", "b", "c", "d"]
    assert m.recall_at_k(r, {"b", "z"}, 2) == 0.5
    assert m.precision_at_k(["a"], {"a"}, 5) == 0.2
    assert m.reciprocal_rank(r, {"c"}) == 1 / 3 and m.reciprocal_rank(r, {"z"}) == 0.0
    assert isinstance(m.recall_at_k(r, set(), 2), m.Undefined)
    assert isinstance(m.reciprocal_rank(r, set()), m.Undefined)
    assert m.ndcg_at_k(["a", "b"], {"a": 3, "b": 2}, 2) == 1.0
    assert isinstance(m.ndcg_at_k(["a"], {"a": 0}, 1), m.Undefined)
    with pytest.raises(ValueError):
        m.ndcg_at_k(["a"], {"a": -1}, 1)
    with pytest.raises(ValueError):
        m.precision_at_k(["a", "a"], {"a"}, 1)
    with pytest.raises(ValueError):
        m.recall_at_k(r, {"a"}, 0)
    md = m.mean_defined([0.5, m.Undefined("x"), 1.0])
    assert md == {"mean": 0.75, "eligible": 2, "ineligible": 1}
    assert m.mean_defined([m.Undefined("x")])["mean"]["undefined"]


def test_percentiles_and_summary():
    assert m.percentile([1, 2, 3, 4, 5], 95) == 4.8
    assert m.percentile([1, 2, 3, 4, 5], 95, "nearest-rank") == 5
    assert m.percentile([7], 50) == 7 and m.percentile([1, 2], 0, "nearest-rank") == 1
    assert isinstance(m.percentile([], 50), m.Undefined)
    with pytest.raises(ValueError):
        m.percentile([1], 101)
    with pytest.raises(ValueError):
        m.percentile([1], 50, "magic")
    s = m.summarize([1, 2, 3, 4, 100])
    assert s["median"] == 3 and s["mad"] == 1 and s["n"] == 5 and s["max"] == 100
    assert m.summarize([])["n"] == 0 and m.summarize([2.0])["stdev"]["undefined"]


@settings(max_examples=100, deadline=None)
@given(st.lists(st.integers(-1000, 1000), min_size=1, max_size=40), st.floats(0, 100), st.floats(0, 100))
def test_percentile_monotone_and_bounded(xs, q1, q2):
    lo, hi = sorted((q1, q2))
    a, b = m.percentile(xs, lo), m.percentile(xs, hi)
    assert min(xs) <= a <= b <= max(xs)


def test_inconsistent_reports_are_detected():
    ok = {"tp": 8, "fp": 2, "fn": 2, "tn": 8, "precision": 0.8, "recall": 0.8, "f1": 0.8, "accuracy": 0.8, "n": 20}
    assert m.check_reported_consistency(ok) == []
    bad = dict(ok, precision=0.9)
    assert any("precision" in i for i in m.check_reported_consistency(bad))
    assert any("harmonic" in i for i in m.check_reported_consistency({"precision": 0.5, "recall": 0.5, "f1": 0.9}))
    assert any("outside" in i for i in m.check_reported_consistency({"recall": 1.2}))
    assert any("undefined" in i for i in m.check_reported_consistency({"tp": 0, "fp": 0, "fn": 1, "tn": 1,
                                                                       "precision": 1.0}))
    assert any("disagrees" in i for i in m.check_reported_consistency(dict(ok, n=21)))
    assert any("!= 1" in i for i in m.check_reported_consistency({"coverage": 0.7, "abstentionRate": 0.4}))
    assert any("decided" in i for i in m.check_reported_consistency({"decided": 5, "n": 4}))
    # the historical B03.01 '32/36' misreading: a sum of fractional recalls is not a query count
    rec = m.fraction_record(32, 36, "S1 recall@1 sum")
    assert math.isclose(rec["value"], 0.8888888888888888) and m.fraction_record(1, 0, "x")["value"]["undefined"]


def test_exact_oracle_matches_fraction_arithmetic():
    o = oracle_scores([0.2, 0.2, 0.9], [1, 0, 1], 2, 0.5)
    assert o["rocAuc"] == float(Fraction(3, 4))
