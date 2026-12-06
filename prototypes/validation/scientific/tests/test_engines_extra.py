"""In-process execution of published-engine drivers, extra checks and the worker protocol.

The runner executes these in isolated workers; running them in-process here gives the
coverage measurement visibility and pins the expected agreement counts.
"""
import importlib
import io
import json
import sys

import pytest

from veritrace_d01 import config, worker
from veritrace_d01.experiments import registry
from veritrace_d01.vocab import Availability, EvidenceLevel, TargetKind, evidence_level_for

from .conftest import needs_git

# Known engine disagreements (preserved, not "fixed"): EXP-02 integer beyond 2^53 (OD-JCS-1)
EXPECTED_ENGINE_MISMATCHES = {"EXP-01": 0, "EXP-02": 1, "EXP-03": 0, "EXP-04": 0}


@needs_git
@pytest.mark.parametrize("exp_id", list(EXPECTED_ENGINE_MISMATCHES))
def test_package_c_engine_agreement_in_process(exp_id, monkeypatch):
    exp = registry.get(exp_id)
    v = config.validate(config.default_config(exp_id))
    cases = exp.generate(v.seed, v.parameters)
    mismatches = 0
    checks = exp.engine_checks(cases)
    for ec in checks:
        assert ec.adapter.availability()[0] == Availability.AVAILABLE
        for p in ec.adapter.extra_paths:
            monkeypatch.syspath_prepend(p)
        mod, fn = ec.adapter.callable_path.split(":")
        call = getattr(importlib.import_module(mod), fn)
        map_input = getattr(ec.adapter, "map_input", lambda x: x)
        for c in (c for c in cases if ec.case_filter(c)):
            ok, _ = (ec.compare or exp.compare)(c, call(map_input(c.input)))
            mismatches += not ok
    assert checks and mismatches == EXPECTED_ENGINE_MISMATCHES[exp_id]


@needs_git
@pytest.mark.parametrize("exp_id", ["EXP-02", "EXP-04", "EXP-10", "EXP-11", "EXP-12"])
def test_extra_checks_pass(exp_id):
    exp = registry.get(exp_id)
    if exp_id == "EXP-12":
        exp._bench_params = {"benchRepetitions": 3, "benchWarmup": 1}
    extra = exp.extra_checks()
    assert extra and all(e["status"] == "PASS" for e in extra), [(e["id"], e["status"]) for e in extra]


def test_exp05_engine_not_executed_is_reported():
    exp = registry.get("EXP-05")
    v = config.validate(config.default_config("EXP-05"))
    checks = exp.engine_checks(exp.generate(v.seed, v.parameters))
    assert all(ec.adapter.availability()[0] != Availability.AVAILABLE for ec in checks)


def _run_worker(monkeypatch, capsys, request):
    monkeypatch.setattr(sys, "stdin", io.StringIO(request if isinstance(request, str) else json.dumps(request)))
    rc = worker.main()
    return rc, [json.loads(line) for line in capsys.readouterr().out.splitlines()]


def test_worker_protocol_in_process(monkeypatch, capsys):
    rc, lines = _run_worker(monkeypatch, capsys, {"callable": "veritrace_d01.workloads:sha256_buffer",
                                                  "cases": [{"caseId": "a", "input": {"kib": 1}},
                                                            {"caseId": "b", "input": {}}]})
    assert rc == worker.EXIT_OK and lines[0]["caseId"] == "a" and "output" in lines[0]
    assert lines[1]["error"]["type"] == "KeyError" and lines[-1]["done"] is True
    rc, lines = _run_worker(monkeypatch, capsys, "{not json")
    assert rc == worker.EXIT_BAD_REQUEST and lines[0]["fatal"] == "bad request"
    rc, lines = _run_worker(monkeypatch, capsys, {"callable": "veritrace_d01.absent:x", "cases": []})
    assert rc == worker.EXIT_IMPORT_FAILURE

    def oom(_):
        raise MemoryError
    monkeypatch.setattr(sys.modules["veritrace_d01.workloads"], "sha256_buffer", oom)
    rc, lines = _run_worker(monkeypatch, capsys, {"callable": "veritrace_d01.workloads:sha256_buffer",
                                                  "cases": [{"caseId": "m", "input": {}}]})
    assert lines[0]["error"]["type"] == "MemoryError"


def test_evidence_level_mapping():
    assert evidence_level_for(TargetKind.HARNESS_REFERENCE) == EvidenceLevel.SYNTHETIC_HARNESS_VALIDATION
    assert evidence_level_for(TargetKind.PYTHON_REFERENCE_ENGINE) == EvidenceLevel.REFERENCE_ENGINE_CHECK
    assert evidence_level_for(TargetKind.EXTERNAL_REGISTRY) == EvidenceLevel.INTEGRATED_PRODUCT
    assert evidence_level_for(TargetKind.HARNESS_REFERENCE, independent_evaluator=True) == \
        EvidenceLevel.INDEPENDENT_EVALUATOR


def test_environment_capture_has_no_secrets(monkeypatch):
    from veritrace_d01 import environment
    monkeypatch.setenv("SECRET_TOKEN", "do-not-record")
    cap = json.dumps(environment.capture())
    assert "do-not-record" not in cap and "python" in cap
