import sys

import pytest

from veritrace_d01 import adapters
from veritrace_d01.adapters import Limits
from veritrace_d01.vocab import Availability, TargetKind

from .conftest import needs_git


def _adapter(path):
    return adapters.SubprocessCallableAdapter("t", TargetKind.HARNESS_REFERENCE, path)


def test_worker_streams_results_and_errors(small_limits):
    rec = _adapter("veritrace_d01.workloads:sha256_buffer").execute(
        [{"caseId": "a", "input": {"kib": 1}}, {"caseId": "b", "input": None}], small_limits)
    assert rec.exit_code == 0 and rec.max_rss_kb
    assert rec.results["a"].ok and len(rec.results["a"].output) == 64 and rec.results["a"].elapsed_ns > 0
    assert rec.results["b"].error["type"] == "TypeError" and not rec.results["b"].ok
    assert rec.summary()["caseErrors"] == 1
    assert "trace" not in rec.results["b"].to_json()["error"]


def test_import_failure_and_bad_target(small_limits):
    rec = _adapter("veritrace_d01.nope:fn").execute([{"caseId": "a", "input": 1}], small_limits)
    assert rec.exit_code == 3 and rec.fatal.startswith("import failure")
    assert rec.results["a"].error["type"] == "RESOURCE_LIMIT_OR_CRASH"
    rec = _adapter("no-colon").execute([{"caseId": "a", "input": 1}], small_limits)
    assert rec.exit_code == 2 and "bad request" in rec.fatal


def test_timeout_keeps_finished_cases():
    rec = _adapter("veritrace_d01.workloads:hang").execute([{"caseId": "h", "input": {}}],
                                                            Limits(timeout_s=1, memory_mb=256, cpu_s=10))
    assert rec.timed_out and rec.results["h"].timed_out and rec.results["h"].error["type"] == "TIMEOUT"
    assert rec.results["h"].to_json()["timedOut"] is True


def test_memory_limit_enforced():
    rec = _adapter("veritrace_d01.workloads:memory_hog").execute([{"caseId": "m", "input": {"chunkMb": 32}}],
                                                                  Limits(timeout_s=30, memory_mb=200, cpu_s=30))
    assert rec.results["m"].error["type"] in ("MemoryError", "RESOURCE_LIMIT_OR_CRASH")


def test_payload_boundary_enforced(small_limits):
    with pytest.raises(ValueError, match="sealed-answer boundary"):
        _adapter("x:y").execute([{"caseId": "a", "input": 1, "expected": 2}], small_limits)


PROGRAM = ("import json,sys\nreq=json.load(sys.stdin)\nfor c in req['cases']:\n"
           " print(json.dumps({'caseId':c['caseId'],'output':c['input']*2,'elapsedNs':1}))\n"
           "print('not json')\nprint(json.dumps({'done':True,'maxRssKb':1}))")


def test_command_adapter(small_limits):
    ca = adapters.CommandAdapter("cmd", [sys.executable, "-I", "-c", PROGRAM], {"version": "t"})
    assert ca.availability()[0] == Availability.AVAILABLE and ca.identity()["version"] == "t"
    rec = ca.execute([{"caseId": "a", "input": 21}], small_limits)
    assert rec.results["a"].output == 42 and rec.fatal == "unparseable worker output" and rec.max_rss_kb == 1
    missing = adapters.CommandAdapter("cmd", ["/nonexistent/tool"])
    assert missing.availability()[0] == Availability.BLOCKED


def test_unavailable_adapter_cannot_run_or_be_available(small_limits):
    with pytest.raises(ValueError):
        adapters.UnavailableAdapter("x", TargetKind.BACKEND_API, Availability.AVAILABLE, "r", [])
    u = adapters.UnavailableAdapter("x", TargetKind.BACKEND_API, Availability.BLOCKED, "why", ["p"])
    assert u.availability() == (Availability.BLOCKED, "why") and u.identity()["implemented"] is False
    with pytest.raises(RuntimeError, match="BLOCKED"):
        u.execute([], small_limits)


@pytest.mark.parametrize("exp_id,expect", [
    ("EXP-01", {"package-a-browser-verifier"}), ("EXP-02", {"package-a-browser-verifier", "genuine-compellio-registry"}),
    ("EXP-06", {"genuine-compellio-registry"}), ("EXP-09", {"genuine-bcbcti"}),
    ("EXP-10", {"published-model-inference"}), ("EXP-07", set())])
def test_product_targets_never_available(exp_id, expect):
    t = adapters.product_targets(exp_id)
    names = {a.name for a in t}
    assert {"integrated-veritrace-application", "approved-backend-api"} <= names
    assert names - {"integrated-veritrace-application", "approved-backend-api"} == expect
    assert all(a.availability()[0] != Availability.AVAILABLE for a in t)


@needs_git
def test_package_c_adapter_available_and_read_only():
    a = adapters.package_c_adapter("c", "veritrace_d01.engines.package_c:raw_verify")
    assert a.availability()[0] == Availability.AVAILABLE
    tree = adapters.extract_published_tree(adapters.PACKAGE_C_COMMIT, adapters.PACKAGE_C_PATH)
    some = next(p for p in tree.rglob("*.py"))
    assert not some.stat().st_mode & 0o222
