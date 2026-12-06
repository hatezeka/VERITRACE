import numpy as np
import pytest

from veritrace_b01 import metrics as M
from veritrace_b01.calibration import PlattCalibrator
from veritrace_b01.models import (MAD_RULE_THRESHOLD, ZERO_SCALE_SCORE, PriorBaseline, ResourceMonitor, RobustMadBaseline,
                                  build, grid, model_score)
from veritrace_b01.synthetic import tabular


def test_robust_mad_zero_policy_known_answer():
    b = RobustMadBaseline().fit_from_stats([1.0, 0.0, 5.0], [2.0, 0.0, 0.0], [1.0, 0.4, 0.0])
    z = b.per_feature(np.array([[5.0, 1.0, 5.0], [1.0, 0.0, 6.0]]))
    assert z[0].tolist() == pytest.approx([2.0, 1.0 / (1.2533 * 0.4), 0.0])
    assert z[1].tolist() == pytest.approx([0.0, 0.0, ZERO_SCALE_SCORE])
    assert MAD_RULE_THRESHOLD == 3.5


def test_prior_baseline_ranking_is_chance():
    X, y = tabular(500, 6, 0.2)
    s = PriorBaseline().fit(X, y).score(X)
    assert M.roc_auc(y, s) == 0.5 and M.average_precision(y, s) == pytest.approx(y.mean())


@pytest.mark.parametrize("kind", ["LOGISTIC_REGRESSION", "RANDOM_FOREST", "ISOLATION_FOREST"])
def test_models_learn_beyond_prior_and_are_reproducible(kind):
    # Isolation Forest is unsupervised: it only finds anomalies that are rare AND isolated, so its
    # synthetic fixture uses a larger class shift than the supervised models need.
    shift = 12.0 if kind == "ISOLATION_FOREST" else 2.0
    X, y = tabular(3000, 10, 0.05, seed=5, shift=shift)
    Xt, yt = tabular(1500, 10, 0.05, seed=6, shift=shift)
    params = grid(kind)[0]
    m1 = build(kind, params).fit(X, None if kind == "ISOLATION_FOREST" else y)
    m2 = build(kind, params).fit(X, None if kind == "ISOLATION_FOREST" else y)
    s1, s2 = model_score(kind, m1, Xt), model_score(kind, m2, Xt)
    np.testing.assert_array_equal(s1, s2)
    assert M.average_precision(yt, s1) > yt.mean() + 0.2
    if kind != "ISOLATION_FOREST":
        assert np.all((s1 >= 0) & (s1 <= 1))


def test_build_rejects_unknown():
    with pytest.raises(ValueError):
        build("XGBOOST", {})


def test_platt_improves_miscalibrated_scores_and_guards_split():
    rng = np.random.default_rng(0)
    true_p = rng.uniform(0, 0.3, 20000)
    y = (rng.random(20000) < true_p).astype(int)
    overconfident = np.clip(true_p * 3, 0, 1)
    cal = PlattCalibrator().fit(overconfident[:10000], y[:10000], "calibration")
    after = cal.transform(overconfident[10000:])
    assert M.brier(y[10000:], after) < M.brier(y[10000:], overconfident[10000:])
    assert M.reliability(y[10000:], after)["ece"] < M.reliability(y[10000:], overconfident[10000:])["ece"]
    with pytest.raises(ValueError, match="calibration split"):
        PlattCalibrator().fit(overconfident, y, "test")
    with pytest.raises(ValueError, match="both classes"):
        PlattCalibrator().fit(overconfident, np.zeros_like(y), "calibration")
    again = PlattCalibrator.from_dict(cal.to_dict())
    np.testing.assert_allclose(again.transform(overconfident), cal.transform(overconfident))
    with pytest.raises(ValueError):
        PlattCalibrator.from_dict({"method": "isotonic"})


def test_resource_monitor_measures():
    with ResourceMonitor() as r:
        a = np.ones((2000, 2000))
        a.sum()
    assert r.wall_s > 0 and r.peak_rss_mib >= r.start_rss_mib > 0
