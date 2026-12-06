import copy
import json

import pytest

from veritrace_d01 import config, reporting, runner
from veritrace_d01.experiments import registry
from veritrace_d01.experiments.base import Experiment
from veritrace_d01.experiments.exp01 import Exp01
from veritrace_d01.vocab import Status


def _cfg(exp_id, **params):
    raw = config.default_config(exp_id)
    raw["parameters"] = params
    raw["limits"] = {"timeoutS": 60, "memoryMb": 1024, "cpuS": 60}
    return config.validate(raw)


@pytest.fixture(scope="module")
def exp07(tmp_path_factory):
    out = tmp_path_factory.mktemp("runs")
    return runner.run_experiment(_cfg("EXP-07"), out), out


def test_run_passes_and_validates(exp07):
    r, out = exp07
    assert r["harnessStatus"] == Status.PASS and r["formalStatus"] == Status.BLOCKED
    assert (out / "EXP-07.result.json").is_file()
    assert reporting.validate_result(json.loads((out / "EXP-07.result.json").read_text())) == []
    m = r["manifest"]
    for k in ("sourceCommit", "baselineCommit", "implementationDigest", "configurationDigest", "datasetDigest",
              "referenceAnswerDigest", "dependencies", "runtime", "seed", "resultDigest"):
        assert m[k] is not None
    assert m["canonicalSourcesMatchPins"] is True


def test_result_digest_reproduces(exp07):
    r, _ = exp07
    again = runner.run_experiment(_cfg("EXP-07"))
    assert again["resultDigest"] == r["resultDigest"]
    assert again["fixtures"]["sealCommitment"] != r["fixtures"]["sealCommitment"]  # fresh salt per run


@pytest.mark.parametrize("tamper,needle", [
    (lambda r: r["runs"][1].update(mismatches=0), "resultDigest"),
    (lambda r: r["revealedExpected"].update({next(iter(r["revealedExpected"])): "X"}), "seal commitment"),
    (lambda r: r.update(formalStatus="PASS"), "formalStatus PASS"),
    (lambda r: r.update(evidenceLevel="ACTUAL_INTEGRATED_PRODUCT_EXPERIMENT"), "cannot be produced"),
    (lambda r: r["runs"][1].update(detected=False), "not every deliberate fault"),
    (lambda r: r["oracleSelfCheck"].update({"pass": False}), "oracle self-check"),
    (lambda r: r["productTargets"][0].update(availability="AVAILABLE"), "claims AVAILABLE"),
    (lambda r: r["manifest"].update(resultDigest="0" * 64), "manifest resultDigest"),
    (lambda r: r.pop("manifest"), "missing field"),
])
def test_tampered_or_fabricated_results_detected(exp07, tamper, needle):
    r = copy.deepcopy(exp07[0])
    tamper(r)
    issues = reporting.validate_result(json.loads(json.dumps(r, default=str)))
    assert any(needle in i for i in issues), issues


def _swap(monkeypatch, exp):
    monkeypatch.setitem(registry._CACHE, "EXP-01", exp)


class _Base(Exp01):
    params = Exp01.params


@pytest.mark.parametrize("variant,problem", [
    ("wrong-reference", "disagreed with oracle"),
    ("undetected-fault", "not detected"),
    ("oracle-fails", "oracle self-check failed"),
    ("extra-fails", "extra checks failed"),
    ("no-faults", "no deliberately incorrect"),
])
def test_runner_never_passes_a_broken_harness(monkeypatch, variant, problem):
    e = _Base()
    if variant == "wrong-reference":
        e.reference_sut = "veritrace_d01.experiments.exp01:fault_accept_all"
    elif variant == "undetected-fault":
        e.faults = dict(Exp01.faults, **{"actually-correct": "veritrace_d01.experiments.exp01:reference_sut"})
    elif variant == "oracle-fails":
        e.oracle_self_check = lambda: [{"vector": "broken", "pass": False}]
    elif variant == "extra-fails":
        e.extra_checks = lambda: [{"id": "x", "status": Status.FAIL}]
    else:
        e.faults = {}
    _swap(monkeypatch, e)
    r = runner.run_experiment(_cfg("EXP-01", largeBytes=1024, originals=2))
    assert r["harnessStatus"] == Status.FAIL
    assert any(problem in p for p in r["harnessProblems"]), r["harnessProblems"]
    assert r["formalStatus"] != Status.PASS


def test_reference_timeout_is_a_failure(monkeypatch):
    e = _Base()
    e.reference_sut = "veritrace_d01.workloads:hang"
    _swap(monkeypatch, e)
    raw = config.default_config("EXP-01")
    raw["parameters"] = {"largeBytes": 1024, "originals": 2}
    raw["limits"] = {"timeoutS": 1, "memoryMb": 512, "cpuS": 30}
    raw["targets"] = ["harness-reference", "faults"]
    r = runner.run_experiment(config.validate(raw))
    ref = r["runs"][0]
    assert r["harnessStatus"] == Status.FAIL and ref["summary"]["timedOut"]
    assert ref["mismatchSample"][0]["problem"] == "timeout"
    assert r["productTargets"] == [] and r["formalStatus"] == Status.NOT_EXECUTED


def test_duplicate_case_ids_rejected(monkeypatch):
    e = _Base()
    orig = Exp01.generate
    e.generate = lambda seed, p: (lambda cs: cs + cs[:1])(orig(e, seed, p))
    _swap(monkeypatch, e)
    with pytest.raises(ValueError, match="duplicate"):
        runner.run_experiment(_cfg("EXP-01", largeBytes=1024, originals=2))


def test_blocked_configuration_does_not_run():
    raw = config.default_config("EXP-05")
    raw.update(purpose="FORMAL_EXPERIMENT", dataset={"id": "DS04"})
    r = runner.run_experiment(config.validate(raw))
    assert r["harnessStatus"] == Status.BLOCKED and r["formalStatus"] == Status.BLOCKED and "runs" not in r
    assert r["blockedReasons"] and r["manifest"]["datasetDigest"] is None


def test_base_experiment_is_abstract():
    b = Experiment()
    for fn in (b.definition, b.oracle_self_check):
        with pytest.raises(NotImplementedError):
            fn()
    with pytest.raises(NotImplementedError):
        b.generate(1, {})
    assert b.metrics([], {}) == {} and b.engine_checks([]) == [] and b.extra_checks() == [] and b.historical() == []
