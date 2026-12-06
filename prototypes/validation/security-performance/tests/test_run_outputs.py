"""Run directory: manifest integrity, report, schemas, gates, dependency honesty, CLI."""
import json
import shutil

import pytest

from veritrace_d03 import cli, manifest, report, schema


def test_manifest_verifies_and_detects_tamper(run_dir, tmp_path):
    assert manifest.verify(run_dir)["ok"]
    copy = tmp_path / "copy"
    shutil.copytree(run_dir, copy)
    (copy / "recovery.json").write_text("{}")
    v = manifest.verify(copy)
    assert not v["ok"] and v["mismatched"] == ["recovery.json"]
    (copy / "extra.txt").write_text("x")
    assert "extra.txt" in manifest.verify(copy)["unlisted"]


def test_report_renders_all_sections(run_dir):
    text = report.render(run_dir)
    for h in ("## Security controls", "## Bounded benchmarks", "## Resource limits", "## Recovery", "## Release gates", "## Dependencies"):
        assert h in text
    assert text.count("| SC-") == 20
    assert "not\nformal" in text or "not formal" in text.replace("\n", " ")


def test_actual_gates_blocked_in_run(run_dir):
    g = json.loads((run_dir / "release-gates.json").read_text())
    assert g["checkerValidation"]["status"] == "PASS"
    assert set(v["status"] for v in g["actualRepositoryAssessment"].values()) <= {"BLOCKED", "FAIL", "NOT_VERIFIED"}
    assert set(g["formalReleaseGateStatus"].values()) == {"NOT_PASSED"}


def test_offline_dependency_run_is_incomplete_not_clean(run_dir):
    d = json.loads((run_dir / "dependencies.json").read_text())
    assert d["positiveControlLive"]["status"] == "NOT_ATTEMPTED"
    assert d["positiveControlOffline"]["matched"] is True
    assert d["coverage"]["advisorySourceChecked"] == 0
    assert d["coverage"]["statement"].startswith("INCOMPLETE")


def test_unavailable_advisory_source_is_not_clean(monkeypatch):
    from veritrace_d03 import depaudit
    monkeypatch.setattr(depaudit, "query_pypi", lambda n, v, timeout=15.0: {"status": "UNREACHABLE:Test", "ids": [], "records": []})
    deps = [depaudit.Dep("x", "1.0", "PyPI", True)]
    cov = depaudit.coverage(deps, {"PyPI:x==1.0": "UNREACHABLE:Test"}, False, "UNREACHABLE:Test")
    assert cov["advisorySourceChecked"] == 0 and cov["statement"].startswith("INCOMPLETE")


def test_alias_grouping():
    from veritrace_d03.depaudit import distinct_vulnerabilities
    g = distinct_vulnerabilities([{"id": "GHSA-1", "aliases": ["CVE-1", "PYSEC-1"]}, {"id": "PYSEC-1", "aliases": ["CVE-1"]},
                                  {"id": "GHSA-2", "aliases": []}])
    assert g == [["CVE-1", "GHSA-1", "PYSEC-1"], ["GHSA-2"]]


def test_resource_limits_and_workloads_in_run(run_dir):
    lims = json.loads((run_dir / "resource-limits.json").read_text())
    assert len(lims) == 6 and all(x["pass"] for x in lims)
    perf = json.loads((run_dir / "performance.json").read_text())
    for b in perf["benchmarks"]:
        assert schema.validate(b, schema.load("benchmark-result")) == []


@pytest.mark.parametrize("cfg,ok", [
    ({}, True), ({"seed": 1, "limits": {"cpu_seconds": 5}}, True),
    ({"seed": True}, False), ({"bogus": 1}, False), ({"limits": {"cpu_seconds": 0}}, False),
    ({"limits": {"nope": 1}}, False), ({"controls": ["SC-21"]}, False), ({"bench": {"repetitions": 0}}, False),
])
def test_config_validation(cfg, ok):
    assert (cli.validate_config(cfg) == []) is ok
    assert (schema.validate(cfg, schema.load("config")) == []) is ok


def test_default_config_valid():
    from pathlib import Path
    cfg = json.loads((Path(__file__).resolve().parents[1] / "configs" / "default.json").read_text())
    assert cli.validate_config(cfg) == [] and schema.validate(cfg, schema.load("config")) == []


def test_cli_exit_codes(tmp_path, capsys, run_dir):
    assert cli.main(["list"]) == 0
    assert cli.main(["verify-pins"]) == 0
    assert cli.main(["product-target"]) == 3
    assert cli.main(["run-control", "SC-99"]) == 2
    assert cli.main(["verify-manifest", str(run_dir)]) == 0
    assert cli.main(["run-all", "--out", str(run_dir)]) == 2      # refuses to overwrite
    bad = tmp_path / "bad.json"
    bad.write_text('{"seed": "x"}')
    assert cli.main(["validate-config", str(bad)]) == 2
    bad.write_text("{not json")
    assert cli.main(["validate-config", str(bad)]) == 2
    assert cli.main(["run-control", "SC-12"]) == 0
    assert cli.main(["report", str(run_dir)]) == 0
    capsys.readouterr()


def test_schema_validator_basics():
    s = {"type": "object", "required": ["a"], "additionalProperties": False,
         "properties": {"a": {"type": "integer", "minimum": 1}, "b": {"type": "array", "minItems": 1, "items": {"enum": ["x"]}}}}
    assert schema.validate({"a": 1, "b": ["x"]}, s) == []
    assert schema.validate({"a": True}, s) and schema.validate({"a": 0}, s) and schema.validate({}, s)
    assert schema.validate({"a": 1, "c": 1}, s) and schema.validate({"a": 1, "b": []}, s) and schema.validate({"a": 1, "b": ["y"]}, s)
    assert schema.validate("s", {"type": "string", "pattern": "^a"}) and not schema.validate("ab", {"type": "string", "pattern": "^a"})


def test_sc06_digest_reproducible_despite_random_nonces(tmp_path):
    from veritrace_d03.bounded import Limits
    from veritrace_d03.controls import harness
    from veritrace_d03.framework import RunContext
    a = harness("SC-06").run(RunContext(5, tmp_path / "a", Limits()))
    b = harness("SC-06").run(RunContext(5, tmp_path / "b", Limits()))
    assert a["harnessOutcome"] == "PASS" and a["outcomeDigest"] == b["outcomeDigest"]


def test_manifest_separates_nondeterministic_files(run_dir):
    m = json.loads((run_dir / "manifest.json").read_text())
    assert "performance.json" in m["measurementFiles"] and "report.md" in m["measurementFiles"]
    assert "secrets-repo-scan.json" in m["perRunSaltedFiles"]
