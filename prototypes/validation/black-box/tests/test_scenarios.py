"""Harness validation of every scenario: correct target passes, every deliberate fault is detected,
formal status stays BLOCKED, product targets stay TARGET_UNAVAILABLE, denominators are exact."""
import pytest

from conftest import FAST, SLOW, cached_run
from veritrace_d02.vocab import TargetKind


def _assert_harness(r):
    assert r["harnessStatus"] == "PASS", r["harnessProblems"]
    assert r["formalStatus"] == "BLOCKED"
    assert r["survivingIncorrectTargets"] == []
    assert not r["leakageGuard"]["failures"]
    assert all(s["ok"] for s in r["oracleSelfCheck"]) and r["oracleSelfCheck"]
    assert all(m["ok"] for m in r["metamorphic"]) and r["metamorphic"]
    kinds = [t["target"]["kind"] for t in r["targets"]]
    assert kinds.count(TargetKind.CONTROLLED_CORRECT.value) == 1
    faults = [t for t in r["targets"] if t["target"]["kind"] == TargetKind.CONTROLLED_FAULT.value]
    assert faults, "at least one negative control per scenario"
    for t in r["targets"]:
        c = t["counts"]
        assert c["total"] == r["inventory"]["cases"], "every case of every target stays in the inventory"
        assert c["scored"] + c["CASE_DIAGNOSTIC"] + c["CASE_NOT_EXECUTED"] == c["total"]
        assert c["scored"] == r["inventory"]["scoredCases"]
    for f in faults:
        assert f["status"] == "FAIL" and f["detected"] and f["detectingCases"]
    assert len(r["productTargets"]) == 4
    assert all(p["status"] == "TARGET_UNAVAILABLE" and p["casesExecuted"] == 0 for p in r["productTargets"])
    for x in r["referenceEngineChecks"]:
        assert x.get("disagree", 0) == 0


@pytest.mark.parametrize("sid", FAST)
def test_fast_scenario_harness(sid):
    _assert_harness(cached_run(sid))


@pytest.mark.slow
@pytest.mark.parametrize("sid", SLOW)
def test_process_heavy_scenario_harness(sid):
    _assert_harness(cached_run(sid))


def test_scenario_coverage_is_complete():
    from veritrace_d02.catalog import SCENARIO_IDS
    assert list(SCENARIO_IDS) == [f"BB-{i:02d}" for i in range(1, 19)]
    assert sorted(FAST + SLOW) == list(SCENARIO_IDS)


@pytest.mark.parametrize("sid", ["BB-03", "BB-17"])
def test_diagnostics_are_unscored_and_recorded(sid):
    r = cached_run(sid)
    corr = next(t for t in r["targets"] if t["target"]["kind"] == TargetKind.CONTROLLED_CORRECT.value)
    diag = [c for c in corr["cases"] if c["verdict"] == "CASE_DIAGNOSTIC"]
    assert diag and all(not c["scored"] for c in diag) and all(c["reasons"] for c in diag)


def test_pkg_0016_engine_outcome_preserved():
    r = cached_run("BB-17")
    rows = [c for x in r["referenceEngineChecks"] for c in x.get("cases", []) if c["comparison"] == "DIAGNOSTIC"]
    assert rows and "INVALID" in rows[0]["notes"][0]
