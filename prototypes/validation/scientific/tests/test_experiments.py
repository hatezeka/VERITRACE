"""Every experiment definition, exercised in-process (the runner tests cover isolated execution)."""
import importlib

import pytest

from veritrace_d01 import config
from veritrace_d01.canonical import load_catalog
from veritrace_d01.experiments import registry
from veritrace_d01.hashing import manifest_digest
from veritrace_d01.sealing import assert_public

from .conftest import ALL

SMALL = {"EXP-01": {"largeBytes": 2048, "originals": 3}, "EXP-04": {"maxTreeSize": 12},
         "EXP-08": {"casesPerScenario": 2}, "EXP-12": {"traces": 4, "itemsPerTrace": 20}}


def _fn(path):
    mod, name = path.split(":")
    return getattr(importlib.import_module(mod), name)


def _cases(exp_id, seed=7):
    exp = registry.get(exp_id)
    raw = config.default_config(exp_id, seed)
    raw["parameters"] = SMALL.get(exp_id, {})
    v = config.validate(raw)
    return exp, exp.generate(v.seed, v.parameters)


def _mismatches(exp, cases, fn):
    bad = 0
    for c in cases:
        try:
            out = fn(c.input)
        except Exception:  # noqa: BLE001 - a crash is a mismatch
            bad += 1
            continue
        ok, _ = exp.compare(c, out)
        bad += not ok
    return bad


@pytest.mark.parametrize("exp_id", ALL)
def test_definition_and_oracle(exp_id):
    exp = registry.get(exp_id)
    d = exp.definition()
    for key in ("independentVariables", "dependentVariables", "baseline", "metrics", "failureConditions",
                "acceptanceThreshold", "scopeLimit", "formalPrerequisites", "openDecisions"):
        assert d.get(key), (exp_id, key)
    assert d["acceptanceThreshold"].startswith("canonical:")  # quotes the canonical criterion, adds nothing
    checks = exp.oracle_self_check()
    assert checks and all(c["pass"] for c in checks), [c for c in checks if not c["pass"]]
    assert exp.id == exp_id and load_catalog()[exp_id]
    assert all(h["rerunHere"] is False for h in exp.historical())


@pytest.mark.parametrize("exp_id", ALL)
def test_fixtures_deterministic_public_and_unique(exp_id):
    exp, a = _cases(exp_id)
    _, b = _cases(exp_id)
    assert manifest_digest([c.public() for c in a]) == manifest_digest([c.public() for c in b])
    assert manifest_digest({c.case_id: c.expected for c in a}) == manifest_digest({c.case_id: c.expected for c in b})
    assert len({c.case_id for c in a}) == len(a) > 0
    assert_public([c.public() for c in a])


@pytest.mark.parametrize("exp_id", ALL)
def test_reference_correct_and_every_fault_detected(exp_id):
    exp, cases = _cases(exp_id)
    assert _mismatches(exp, cases, _fn(exp.reference_sut)) == 0
    for name, path in exp.faults.items():
        assert _mismatches(exp, cases, _fn(path)) > 0, f"{exp_id} fault {name} undetected"
    assert len(exp.faults) >= 4


def test_seed_changes_generated_inputs():
    for exp_id in ("EXP-01", "EXP-05", "EXP-08", "EXP-09", "EXP-12"):
        _, a = _cases(exp_id, 1)
        _, b = _cases(exp_id, 2)
        assert manifest_digest([c.public() for c in a]) != manifest_digest([c.public() for c in b]), exp_id


def test_registry_rejects_unknown_ids():
    with pytest.raises(KeyError):
        registry.get("EXP-13")
    assert registry.all_ids() == tuple(f"EXP-{i:02d}" for i in range(1, 13))


def test_metric_functions_handle_failed_results():
    from veritrace_d01.adapters import CaseResult
    for exp_id in ALL:
        exp, cases = _cases(exp_id)
        res = {c.case_id: CaseResult(c.case_id, error={"type": "TIMEOUT"}, timed_out=True) for c in cases}
        exp.metrics(cases, res)  # must not raise on all-failed runs
        assert exp.score(cases, res).mismatch_count == len(cases)


def test_exp09_indicators_stay_in_reserved_space():
    from veritrace_d01.experiments import exp09
    _, cases = _cases("EXP-09")
    for c in cases:
        if c.input["task"] == "normalize" and c.expected["type"] != "INVALID":
            assert exp09.is_reserved(c.expected)
        for a in c.input.get("assertions", []):
            assert exp09.is_reserved(exp09.normalize(a["indicator"]))


def test_exp10_published_reachability_matches_d_b01_01():
    exp = registry.get("EXP-10")
    by_id = {e["id"]: e for e in exp.extra_checks()}
    assert by_id["d-b01-01-analytic-reproduction"]["status"] == "PASS"
    assert by_id["opened-holdout-rejection"]["status"] == "PASS"
