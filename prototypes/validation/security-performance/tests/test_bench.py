"""Percentile, failure/timeout accounting and bounded benchmark execution."""
import math

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from veritrace_d03 import bench, schema
from veritrace_d03.bounded import Limits


def test_percentile_nearest_rank_hand_values():
    v = [15, 20, 35, 40, 50]
    assert bench.percentile(v, 30) == 20       # ceil(1.5)=2 -> 20
    assert bench.percentile(v, 40) == 20       # ceil(2.0)=2 -> 20
    assert bench.percentile(v, 50) == 35
    assert bench.percentile(v, 100) == 50
    assert bench.percentile(list(range(1, 101)), 95) == 95
    assert bench.percentile(list(range(1, 101)), 99) == 99
    assert bench.percentile([7], 99) == 7
    assert bench.percentile([], 50) is None


@pytest.mark.parametrize("p", [0, -1, 100.5])
def test_percentile_rejects_out_of_range(p):
    with pytest.raises(ValueError):
        bench.percentile([1, 2], p)


@settings(max_examples=200, deadline=None)
@given(st.lists(st.floats(allow_nan=False, allow_infinity=False, width=32), min_size=1, max_size=300),
       st.floats(min_value=0.01, max_value=100))
def test_percentile_properties(vals, p):
    r = bench.percentile(vals, p)
    s = sorted(vals)
    assert r in vals
    # nearest-rank definition: at least ceil(p/100*n) values are <= r
    assert sum(1 for x in s if x <= r) >= math.ceil(p / 100 * len(s))
    assert bench.percentile(vals, 50) <= bench.percentile(vals, 95) <= bench.percentile(vals, 99)


def test_summarize_counts_failures_and_timeouts_separately():
    # distinct counts (1 failure, 2 timeouts) so that confusing the two is observable
    rep = {"lat_ns": [1_000_000, 2_000_000, 3_000_000, 50_000_000, 4_000_000, 60_000_000],
           "status": ["ok", "fail", "ok", "timeout", "ok", "timeout"], "wall_ns": 1_000_000_000}
    s = bench.summarize_rep(rep)
    assert (s["attempted"], s["succeeded"], s["failed"], s["timedOut"]) == (6, 3, 1, 2)
    assert s["throughputOpsPerSecond"] == 3.0          # successful operations only
    assert s["latencyMsSuccessful"]["p99"] == 4.0      # timeouts excluded from successful latency
    assert s["latencyMsAllAttempts"]["p99"] == 60.0    # but visible in all-attempts latency


def test_fault_injection_accounting_matches_hand_calculation():
    spec = next(s for s in bench.DEFAULT_SUITE if s["workload"] == "fault_injection")
    r = bench.run_benchmark(spec, 1, Limits(), warmup=0, repetitions=1)
    assert schema.validate(r, schema.load("benchmark-result")) == []
    n = spec["iterations"]
    fails = sum(1 for i in range(n) if i % 7 == 3)
    slow = sum(1 for i in range(n) if i % 7 != 3 and i % 11 == 5)
    t = r["measurement"]["totals"]
    assert (t["attempted"], t["failed"], t["timedOut"], t["succeeded"]) == (n, fails, slow, n - fails - slow)


def test_benchmark_records_cold_and_peak_rss():
    spec = next(s for s in bench.DEFAULT_SUITE if s["workload"] == "sha256")
    r = bench.run_benchmark({**spec, "iterations": 20}, 1, Limits(), warmup=2, repetitions=2)
    m = r["measurement"]
    assert r["execution"] == "COMPLETED" and m["coldFirstOpMs"] is not None and m["peakRssKiB"] > 0
    assert m["totals"]["succeeded"] == 40


def test_benchmark_under_tiny_wall_limit_is_timeout_not_result():
    spec = next(s for s in bench.DEFAULT_SUITE if s["workload"] == "sha256")
    r = bench.run_benchmark({**spec, "iterations": 10_000_000}, 1, Limits(wall_seconds=1.0), warmup=0, repetitions=1)
    assert r["execution"] in ("TIMEOUT", "RESOURCE_LIMIT")
    assert "measurement" not in r


def test_future_workloads_defined_and_unexecuted():
    assert len(bench.FUTURE_WORKLOADS) >= 15
    for name, blocker, status in bench.FUTURE_WORKLOADS:
        assert status in ("BLOCKED", "EXECUTED_REFERENCE") and blocker
    # every directive workload that needs the integrated product stays BLOCKED
    blocked = {n for n, _, s in bench.FUTURE_WORKLOADS if s == "BLOCKED"}
    assert {"Evidence ingestion", "Registry operations", "CTI processing", "LLM/RAG"} <= blocked


def test_resource_limit_suite_all_pass():
    res = bench.resource_limit_suite(Limits())
    assert len(res) == 6 and all(r["pass"] for r in res), res
