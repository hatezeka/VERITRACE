"""Section 33 bounds, section 34 multi-step halting and invalid evaluation inputs, section 30 evaluator binding."""
import json

import pytest

from veritrace_d02 import cli, holdout
from veritrace_d02.adapters import Limits, TargetSpec, make_adapter
from veritrace_d02.protocol import Case, Step
from veritrace_d02.runner import InvalidEvaluation, execute_case, run_scenario
from veritrace_d02.scenarios.base import CaseDef, Scenario
from veritrace_d02.scenarios.bb07 import BB07
from veritrace_d02.vocab import CaseVerdict, TargetKind

SEED = "0123456789abcdef" * 4


class _Plain(Scenario):
    ID = "SELFTEST"


def _three_step_case():
    return CaseDef(Case("tok-multistep", [Step("request", "echo", {"x": 1}), Step("request", "echo", {"x": 2}),
                                          Step("request", "echo", {"x": 3})]), {"category": "multi-step"})


@pytest.mark.parametrize("cls,first", [("Echo", "OK"), ("Exit", "TARGET_ERROR"), ("Hang", "TIMEOUT")])
def test_multi_step_case_halts_after_first_failed_step(cls, first, tmp_path):
    spec = TargetSpec(f"selftest/{cls}", TargetKind.HARNESS_SELFTEST, "veritrace_d02.targets.selftest", cls)
    ad = make_adapter(spec, Limits(request_timeout_s=1.0))
    assert ad.open() == "AVAILABLE"
    try:
        obs, _ = execute_case(_Plain(), ad, _three_step_case(), str(tmp_path), timeout_s=1.0)
    finally:
        ad.close()
    statuses = [o["status"] for o in obs]
    if first == "OK":
        assert statuses == ["OK", "OK", "OK"]
        assert [o["response"] for o in obs] == [{"echo": {"x": i}} for i in (1, 2, 3)]
    else:
        # later steps are never sent to a failed target and are reported, not silently dropped
        assert statuses == [first, "NOT_EXECUTED", "NOT_EXECUTED"]
        assert all("case halted" in o["error"] for o in obs[1:])
        verdict, _ = _Plain().evaluate(_three_step_case(), {"category": "multi-step"}, obs, {})
        assert verdict in (CaseVerdict.CASE_TARGET_ERROR, CaseVerdict.CASE_TIMEOUT)


def test_scenario_duration_bound_marks_cases_not_executed():
    r = run_scenario(BB07(), seed="bound", variants=1, include_reference_engines=False,
                     limits=Limits(scenario_timeout_s=0.0))
    for t in r["targets"]:
        assert t["counts"]["CASE_NOT_EXECUTED"] == t["counts"]["total"] > 0
        assert t["status"] == "NOT_EXECUTED"
        assert all(c["execution"]["stepStatuses"] and set(c["execution"]["stepStatuses"]) == {"NOT_EXECUTED"}
                   for c in t["cases"])
    # unexecuted negative controls are never counted as detected; the harness cannot pass
    assert r["harnessStatus"] == "FAIL" and r["survivingIncorrectTargets"]


def test_case_inventory_bound_is_invalid_evaluation(tmp_path):
    with pytest.raises(InvalidEvaluation, match="bound is 3"):
        run_scenario(BB07(), seed="bound", variants=1, include_reference_engines=False,
                     limits=Limits(max_cases_per_scenario=3))
    cfg = json.loads(open(cli.DEFAULT_CONFIG, encoding="utf-8").read())
    cfg["limits"]["maxCasesPerScenario"] = 1
    p = tmp_path / "c.json"
    p.write_text(json.dumps(cfg))
    assert cli.main(["--config", str(p), "run", "--scenario", "BB-07", "--variants", "1", "--out", str(tmp_path / "o")]) == 2


def test_case_records_carry_duration_and_exit_status():
    r = run_scenario(BB07(), seed="timing", variants=1, include_reference_engines=False)
    for t in r["targets"]:
        for c in t["cases"]:
            assert isinstance(c["execution"]["durationMs"], float) and c["execution"]["durationMs"] >= 0
            assert len(c["execution"]["stepStatuses"]) == len(c["steps"])


@pytest.mark.parametrize("mutate", [
    lambda c: c["limits"].update(requestTimeoutS=0),
    lambda c: c["limits"].update(scenarioTimeoutS=5),
    lambda c: c["limits"].pop("maxCasesPerScenario"),
    lambda c: c.update(variants=0),
    lambda c: c.update(variants="2"),
    lambda c: c.update(unexpected=True),
    lambda c: c["limits"].update(addressSpaceBytes=2 ** 40),
])
def test_invalid_configuration_is_rejected(mutate, tmp_path):
    cfg = json.loads(open(cli.DEFAULT_CONFIG, encoding="utf-8").read())
    mutate(cfg)
    p = tmp_path / "c.json"
    p.write_text(json.dumps(cfg))
    with pytest.raises(SystemExit) as e:
        cli.main(["--config", str(p), "validate-config"])
    assert e.value.code == 2


def test_unknown_scenario_and_malformed_replay_inputs_are_rejected(tmp_path):
    with pytest.raises(SystemExit) as e:
        cli.main(["run", "--scenario", "BB-99", "--out", str(tmp_path / "o")])
    assert e.value.code == 2
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises((ValueError, SystemExit)):
        cli.main(["replay", "--seed-from", str(bad)])
    assert cli.main(["verify-manifest", str(tmp_path / "missing")]) != 0


def test_holdout_refuses_changed_evaluator(tmp_path, monkeypatch):
    seed = tmp_path / "seed.txt"
    seed.write_text(SEED)
    led = tmp_path / "led"
    e = holdout.prepare(seed_file=seed, ledger_dir=led, candidate_digest="c" * 64, scenarios=["BB-07"], variants=1)
    assert e["evaluator"]["sourceTreeSha256"] and len(e["evaluator"]["sourceTreeSha256"]) == 64
    monkeypatch.setattr(holdout, "evaluator_identity",
                        lambda: {"name": "veritrace-d02", "version": "x", "sourceTreeSha256": "0" * 64})
    with pytest.raises(holdout.HoldoutError, match="evaluator implementation changed"):
        holdout.run(seed_file=seed, ledger_dir=led, candidate_digest="c" * 64, execute=lambda *a: {})
