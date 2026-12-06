"""The harness itself must fail visibly when its negative controls do not work."""
from veritrace_d02.runner import run_scenario
from veritrace_d02.scenarios.base import FaultDef
from veritrace_d02.scenarios.bb07 import BB07
from veritrace_d02.scenarios.bb08 import BB08


class UndetectableFault(BB07):
    FAULTS = [FaultDef("Correct", "not-actually-faulty", "A correct implementation mislabelled as a fault.")]


class WrongCorrect(BB08):
    CORRECT = "CountsTwice"


class BrokenMetamorphic(BB07):
    def metamorphic(self, cases, correct_obs):
        return [{"name": "always-violated", "ok": False}]


class NoNegativeControls(BB07):
    FAULTS = []


def test_surviving_fault_fails_harness():
    r = run_scenario(UndetectableFault(), seed="neg", variants=1, include_reference_engines=False)
    assert r["harnessStatus"] == "FAIL"
    assert r["survivingIncorrectTargets"] == ["BB-07/fault/not-actually-faulty"]


def test_failing_correct_target_fails_harness():
    r = run_scenario(WrongCorrect(), seed="neg", variants=1, include_reference_engines=False)
    assert r["harnessStatus"] == "FAIL" and any("controlled correct" in p for p in r["harnessProblems"])


def test_violated_metamorphic_relation_fails_harness():
    r = run_scenario(BrokenMetamorphic(), seed="neg", variants=1, include_reference_engines=False)
    assert r["harnessStatus"] == "FAIL" and "metamorphic relation violated" in r["harnessProblems"]


def test_missing_negative_controls_fail_harness():
    r = run_scenario(NoNegativeControls(), seed="neg", variants=1, include_reference_engines=False)
    assert r["harnessStatus"] == "FAIL" and "no negative controls" in r["harnessProblems"]
