import pytest

from veritrace_d01 import stats


def test_wilson_known_values():
    w = stats.wilson_interval(8, 10)
    assert abs(w["low"] - 0.4901624) < 1e-6 and abs(w["high"] - 0.9433178) < 1e-6
    assert stats.wilson_interval(0, 0)["undefined"]
    assert stats.wilson_interval(0, 5)["low"] == 0.0 and stats.wilson_interval(5, 5)["high"] == 1.0
    with pytest.raises(ValueError):
        stats.wilson_interval(6, 5)


def test_rule_of_three():
    assert stats.rule_of_three_upper(300)["upper95"] == 0.01
    assert stats.rule_of_three_upper(2)["upper95"] == 1.0 and stats.rule_of_three_upper(0)["undefined"]


def test_cluster_bootstrap_guards_and_determinism():
    mean = lambda xs: sum(xs) / len(xs)  # noqa: E731
    spec = stats.BootstrapSpec(replicates=200, seed=7, min_units=5)
    few = stats.cluster_bootstrap(["a", "a", "b"], [1, 2, 3], mean, spec)
    assert few["undefined"] and "minimum" in few["reason"]
    units = [i // 3 for i in range(30)]
    vals = [float(i % 7) for i in range(30)]
    a = stats.cluster_bootstrap(units, vals, mean, spec)
    b = stats.cluster_bootstrap(units, vals, mean, spec)
    assert a == b and a["low"] <= a["estimate"] <= a["high"] and a["units"] == 10
    with pytest.raises(ValueError):
        stats.cluster_bootstrap([1], [1, 2], mean, spec)
    from veritrace_d01.metrics import Undefined
    undef = stats.cluster_bootstrap(units, vals, lambda xs: Undefined("x"), spec)
    assert undef["undefined"]


def test_paired_differences_reports_unmatched():
    d = stats.paired_differences({"a": 1.0, "b": 2.0}, {"b": 3.5, "c": 1.0})
    assert d["units"] == 1 and d["unmatchedA"] == 1 and d["unmatchedB"] == 1 and d["differences"] == {"'b'": 1.5}
