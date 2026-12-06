"""Metric checks against (a) hand-computed known answers, (b) brute-force definitional oracles written
independently here, and (c) scikit-learn as an independent reference implementation."""
import itertools

import numpy as np
import pytest
from hypothesis import given, settings, strategies as st
from sklearn import metrics as skm

from veritrace_b01 import metrics as M


def test_confusion_and_report_known_answer():
    y = np.array([1, 1, 1, 0, 0, 0, 0, 0, 0, 0])
    p = np.array([1, 1, 0, 1, 0, 0, 0, 0, 0, 0])
    r = M.classification_report(y, p)
    assert r["confusion"] == {"tp": 2, "fp": 1, "fn": 1, "tn": 6}
    assert r["precision"] == pytest.approx(2 / 3) and r["recall"] == pytest.approx(2 / 3)
    assert r["f1"] == pytest.approx(2 / 3) and r["fpr"] == pytest.approx(1 / 7) and r["fnr"] == pytest.approx(1 / 3)
    assert r["accuracy"] == pytest.approx(0.8)
    assert r["balanced_accuracy"] == pytest.approx((2 / 3 + 6 / 7) / 2)
    f1n = 2 * (6 / 7) * (6 / 7) / (12 / 7)
    assert r["macro_f1"] == pytest.approx((2 / 3 + f1n) / 2)
    assert r["weighted_f1"] == pytest.approx((2 / 3 * 3 + f1n * 7) / 10)


def test_undefined_denominators_are_none():
    r = M.classification_report(np.zeros(4, int), np.zeros(4, int))
    assert r["precision"] is None and r["recall"] is None and r["f1"] is None and r["fnr"] is None
    assert r["fpr"] == 0.0
    assert M.roc_auc(np.zeros(3), np.arange(3)) is None
    assert M.average_precision(np.zeros(3), np.arange(3)) is None
    assert M.brier(np.array([]), np.array([])) is None


def test_roc_known_answer_with_ties():
    # pairs (pos, neg): scores pos=[0.8, 0.5], neg=[0.5, 0.1] -> wins: (0.8>0.5),(0.8>0.1),(0.5=0.5 -> 0.5),(0.5>0.1) = 3.5/4
    assert M.roc_auc(np.array([1, 1, 0, 0]), np.array([0.8, 0.5, 0.5, 0.1])) == pytest.approx(0.875)


def test_ap_known_answer():
    # ranking: 0.9(1) 0.8(0) 0.7(1) 0.1(0); P=2 -> AP = 0.5*1 + 0.5*(2/3)
    assert M.average_precision(np.array([1, 0, 1, 0]), np.array([0.9, 0.8, 0.7, 0.1])) == pytest.approx(0.5 + 1 / 3)


def _brute_auc(y, s):
    pos = [a for a, t in zip(s, y) if t == 1]
    neg = [a for a, t in zip(s, y) if t == 0]
    tot = sum(1.0 if a > b else 0.5 if a == b else 0.0 for a, b in itertools.product(pos, neg))
    return tot / (len(pos) * len(neg))


def _brute_ap(y, s):
    P = sum(y)
    ap, prev_r = 0.0, 0.0
    for thr in sorted(set(s), reverse=True):
        sel = [t for a, t in zip(s, y) if a >= thr]
        tp = sum(sel)
        r = tp / P
        ap += (r - prev_r) * (tp / len(sel))
        prev_r = r
    return ap


scores = st.lists(st.sampled_from([0.0, 0.1, 0.25, 0.5, 0.75, 0.9, 1.0]), min_size=2, max_size=40)


@settings(max_examples=200, deadline=None)
@given(st.data())
def test_property_against_bruteforce_and_sklearn(data):
    s = data.draw(scores)
    y = data.draw(st.lists(st.integers(0, 1), min_size=len(s), max_size=len(s)))
    y, s = np.array(y), np.array(s)
    if 0 < y.sum() < y.size:
        assert M.roc_auc(y, s) == pytest.approx(_brute_auc(y, s))
        assert M.roc_auc(y, s) == pytest.approx(skm.roc_auc_score(y, s))
    if y.sum() > 0:
        assert M.average_precision(y, s) == pytest.approx(_brute_ap(y, s))
        assert M.average_precision(y, s) == pytest.approx(skm.average_precision_score(y, s))
    p = (s >= 0.5).astype(int)
    r = M.classification_report(y, p)
    assert r["accuracy"] == pytest.approx(skm.accuracy_score(y, p))
    if r["precision"] is not None and r["recall"] is not None and 0 < y.sum() < y.size and 0 < p.sum() < p.size:
        assert r["f1"] == pytest.approx(skm.f1_score(y, p))
        assert r["macro_f1"] == pytest.approx(skm.f1_score(y, p, average="macro"))
        assert r["weighted_f1"] == pytest.approx(skm.f1_score(y, p, average="weighted"))
        assert r["balanced_accuracy"] == pytest.approx(skm.balanced_accuracy_score(y, p))
    assert M.brier(y, s) == pytest.approx(skm.brier_score_loss(y, s))


def test_mutation_swapped_precision_recall_is_detected():
    y = np.array([1, 1, 1, 0, 0])
    p = np.array([1, 0, 0, 0, 0])
    r = M.classification_report(y, p)
    assert r["precision"] == 1.0 and r["recall"] == pytest.approx(1 / 3)  # a swap would fail here


def test_mutation_trapezoid_ap_differs():
    y = np.array([1, 0, 1, 0])
    s = np.array([0.9, 0.8, 0.7, 0.1])
    trapezoid = skm.auc(*skm.precision_recall_curve(y, s)[1::-1])
    assert abs(trapezoid - M.average_precision(y, s)) > 1e-3


def test_reliability_and_ece_known_answer():
    y = np.array([0, 1, 1, 1])
    p = np.array([0.1, 0.1, 0.9, 0.9])
    r = M.reliability(y, p, bins=2)
    # bin0: mean 0.1 vs observed 0.5 ; bin1: mean 0.9 vs observed 1.0 -> 0.5*0.4 + 0.5*0.1
    assert r["ece"] == pytest.approx(0.25)
    assert [b["n"] for b in r["bins"]] == [2, 2]
    with pytest.raises(ValueError):
        M.reliability(y, np.array([1.2, 0, 0, 0]))
    assert M.reliability(np.array([1.0]), np.array([1.0]), bins=3)["bins"][2]["n"] == 1  # p=1 lands in last bin


def test_best_f1_threshold():
    y = np.array([0, 0, 1, 1, 0])
    s = np.array([0.1, 0.2, 0.8, 0.9, 0.85])
    thr, f1 = M.best_f1_threshold(y, s)
    assert thr == 0.8 and f1 == pytest.approx(0.8)
    thr, f1 = M.best_f1_threshold(np.zeros(3, int), np.arange(3.0))
    assert f1 == 0.0 and thr > 2


def test_block_bootstrap_deterministic_and_paired():
    rng = np.random.default_rng(1)
    y = rng.integers(0, 2, 400)
    good = y + rng.normal(0, 0.3, 400)
    bad = rng.normal(size=400)
    blocks = np.arange(400) // 20
    a = M.block_bootstrap(y, {"good": good, "bad": bad}, M.average_precision, blocks, reps=100, pairs=[("good", "bad")])
    b = M.block_bootstrap(y, {"good": good, "bad": bad}, M.average_precision, blocks, reps=100, pairs=[("good", "bad")])
    assert a == b
    lo, hi = a["pairedDifferences95"]["good-bad"]
    assert lo > 0 and a["blocks"] == 20
