import csv
import io
import json

import pytest

from veritrace_d01 import cli, config, reporting, runner

from .conftest import needs_git


@pytest.fixture(scope="module")
def results(tmp_path_factory):
    out = tmp_path_factory.mktemp("rep")
    rs = []
    for eid, params in (("EXP-07", {}), ("EXP-09", {"normalizeCases": 4, "groups": 1})):
        raw = config.default_config(eid)
        raw["parameters"] = params
        rs.append(runner.run_experiment(config.validate(raw), out))
    return rs, out


def test_reports_written(results, tmp_path):
    rs, _ = results
    rep = reporting.write_reports(rs, tmp_path)
    assert rep["files"] == ["metrics.csv", "report.md", "summary.json"]
    rows = list(csv.DictReader(io.StringIO((tmp_path / "metrics.csv").read_text())))
    assert {r["experimentId"] for r in rows} == {"EXP-07", "EXP-09"}
    assert any(r["role"] == "fault" and r["detectedOrAgreement"] == "True" for r in rows)
    md = (tmp_path / "report.md").read_text()
    assert "| EXP-07 |" in md and "not a P36 result" in md and "- none" in md
    summ = json.loads((tmp_path / "summary.json").read_text())
    assert all(s["formalStatus"] == "BLOCKED" and not s["validationIssues"] for s in summ)


def test_markdown_lists_failures_and_engine_disagreements(results):
    rs, _ = results
    bad = json.loads(json.dumps(rs[0], default=str))
    bad["harnessProblems"] = ["synthetic problem"]
    bad["runs"].append(dict(bad["runs"][0], role="engine", mismatches=1, agreement="FAIL",
                            mismatchSample=[{"caseId": "x"}]))
    md = reporting.markdown([bad], [reporting.summarize_result(bad)])
    assert "synthetic problem" in md and "disagreed on 1 case" in md and "result validation" in md


def test_cli_commands(results, tmp_path, capsys):
    rs, out = results
    assert cli.main(["list"]) == 0 and "EXP-12" in capsys.readouterr().out
    good = tmp_path / "good.json"
    good.write_text(json.dumps(config.default_config("EXP-03")))
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(dict(config.default_config("EXP-03"), seed=None)))
    notjson = tmp_path / "x.json"
    notjson.write_text("{")
    assert cli.main(["validate-config", str(good)]) == 0
    assert cli.main(["validate-config", str(good), str(bad)]) == 2
    assert cli.main(["validate-config", str(notjson)]) == 2
    blocked = tmp_path / "formal.json"
    blocked.write_text(json.dumps(dict(config.default_config("EXP-05"), purpose="FORMAL_EXPERIMENT",
                                       dataset={"id": "DS04"})))
    assert cli.main(["validate-config", str(blocked)]) == 0 and "BLOCKED" in capsys.readouterr().out
    assert cli.main(["run", "EXP-05", "--config", str(blocked)]) == 0
    assert cli.main(["run", "EXP-04", "--config", str(good)]) == 2
    assert cli.main(["run", "EXP-03", "--config", str(bad)]) == 2
    assert cli.main(["run", "EXP-07", "--out", str(tmp_path / "r")]) == 0
    files = [str(p) for p in out.glob("EXP-*.result.json")]
    assert cli.main(["verify-manifest", *files]) == 0
    t = json.loads(open(files[0]).read())
    t["harnessStatus"] = "FAIL"
    tampered = tmp_path / "t.json"
    tampered.write_text(json.dumps(t))
    assert cli.main(["verify-manifest", str(tampered)]) == 3
    assert cli.main(["report", "--runs", str(out), "--out", str(tmp_path / "rep")]) == 0
    empty = tmp_path / "empty"
    empty.mkdir()
    assert cli.main(["report", "--runs", str(empty)]) == 2
    (empty / "EXP-01.result.json").write_text(json.dumps(t))
    assert cli.main(["report", "--runs", str(empty)]) == 3


@needs_git
def test_cli_qualify_published(tmp_path):
    out = tmp_path / "q.json"
    assert cli.main(["qualify-published", "--out", str(out)]) == 0
    q = json.loads(out.read_text())
    assert all(p["status"] == "PASS" for p in q["published"])
    assert all(d["formalUse"] == "NOT_QUALIFIED" for d in q["datasets"])


def test_cli_run_all_on_subset(tmp_path, monkeypatch):
    from veritrace_d01 import canonical
    monkeypatch.setattr(cli, "EXPERIMENT_IDS", ("EXP-07",))
    cfgs = tmp_path / "configs"
    cfgs.mkdir()
    assert cli.main(["run-all", "--configs", str(cfgs), "--out", str(tmp_path / "all")]) == 0
    assert (tmp_path / "all" / "report.md").is_file() and canonical.EXPERIMENT_IDS[0] == "EXP-01"
