import json
import os
from pathlib import Path

import pytest

from conftest import cached_run
from veritrace_d02 import cli, evidence, holdout, schema
from veritrace_d02.catalog import repo_root

SEED = "0123456789abcdef" * 4


@pytest.fixture(scope="module")
def evdir(tmp_path_factory):
    d = tmp_path_factory.mktemp("ev")
    evidence.write_run([cached_run("BB-07"), cached_run("BB-12")], d, {"seed": "d02-test-seed-alpha", "variants": 1})
    return d


def test_manifest_verifies_and_detects_tampering(evdir, tmp_path):
    assert evidence.verify_manifest(evdir)["ok"]
    import shutil
    t = tmp_path / "copy"
    shutil.copytree(evdir, t)
    (t / "summary.csv").write_text("x")
    r = evidence.verify_manifest(t)
    assert not r["ok"] and any("summary.csv" in p for p in r["problems"])
    body = json.loads((t / "results" / "BB-07.json").read_text())
    body["targets"][0]["cases"][0]["verdict"] = "CASE_PASS" if body["targets"][0]["cases"][0]["verdict"] != "CASE_PASS" else "CASE_FAIL"
    (t / "results" / "BB-07.json").write_text(json.dumps(body))
    assert any("does not reproduce" in p for p in evidence.verify_manifest(t)["problems"])
    (t / "extra.txt").write_text("x")
    assert any("unlisted" in p for p in evidence.verify_manifest(t)["problems"])
    assert not evidence.verify_manifest(tmp_path)["ok"]


def test_outputs_contents(evdir):
    rows = (evdir / "summary.csv").read_text().splitlines()
    assert rows[0].startswith("scenario,target,kind")
    assert any("TARGET_UNAVAILABLE" in r for r in rows)
    fails = [json.loads(x) for x in (evdir / "failures.jsonl").read_text().splitlines()]
    assert fails and all(f["expectedForNegativeControl"] for f in fails)
    assert all(f["reproduce"].startswith("python -m veritrace_d02 replay") for f in fails)
    rep = (evdir / "report.md").read_text()
    assert "not a formal scenario PASS" in rep and "| BB-07 | PASS | BLOCKED |" in rep
    res = json.loads((evdir / "results" / "BB-12.json").read_text())
    assert schema.validate(res, schema.load("scenario-result.schema.json")) == []


def test_cli_commands(evdir, tmp_path, capsys):
    assert cli.main(["list"]) == 0
    assert cli.main(["validate-config"]) == 0
    assert cli.main(["verify-pins"]) == 0
    assert cli.main(["verify-manifest", str(evdir)]) == 0
    assert cli.main(["report", str(evdir)]) == 0
    assert cli.main(["replay", "--seed-from", str(evdir / "results" / "BB-07.json")]) == 0
    r = json.loads((evdir / "results" / "BB-07.json").read_text())
    t = r["targets"][1]
    assert cli.main(["replay", "--seed-from", str(evdir / "results" / "BB-07.json"), "--target", t["target"]["target_id"],
                     "--case", t["cases"][0]["case"]]) == 0
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"schema": "veritrace-d02-config/1", "seed": "x"}))
    with pytest.raises(SystemExit) as e:
        cli.main(["--config", str(bad), "validate-config"])
    assert e.value.code == 2
    out = tmp_path / "run"
    assert cli.main(["run", "--scenario", "BB-08", "--variants", "1", "--out", str(out)]) == 0
    assert evidence.verify_manifest(out)["ok"]
    priv = json.loads((out / "results" / "BB-08.json").read_text())
    priv["seedDisclosure"] = {"class": "EVALUATOR_PRIVATE", "seedSha256": "0" * 64}
    p2 = tmp_path / "priv.json"
    p2.write_text(json.dumps(priv))
    assert cli.main(["replay", "--seed-from", str(p2)]) == 3


def test_schema_validator_rules():
    s = {"type": "object", "required": ["a"], "additionalProperties": False,
         "properties": {"a": {"type": "integer", "minimum": 1, "maximum": 3}, "b": {"oneOf": [{"type": "string", "pattern": "^x"},
                                                                                              {"type": "null"}]}}}
    assert schema.validate({"a": 2, "b": "xy"}, s) == []
    assert schema.validate({"a": 2, "b": None}, s) == []
    assert schema.validate({"a": 0}, s) and schema.validate({"a": 5}, s) and schema.validate({}, s)
    assert schema.validate({"a": 1, "c": 1}, s) and schema.validate({"a": 1, "b": "y"}, s)
    assert schema.validate({"a": True}, s) and schema.validate([], s)


def _seed(tmp_path, text=SEED, name="seed.txt"):
    p = tmp_path / name
    p.write_text(text)
    return p


def test_holdout_protocol(tmp_path):
    led = tmp_path / "ledger"
    cand = "c" * 64
    with pytest.raises(holdout.HoldoutError, match="inside the repository"):
        holdout.prepare(seed_file=repo_root() / "AGENTS.md", ledger_dir=led, candidate_digest=cand, scenarios=["BB-07"], variants=1)
    with pytest.raises(holdout.HoldoutError, match="ledger directory is inside"):
        holdout.prepare(seed_file=_seed(tmp_path), ledger_dir=repo_root() / "prototypes/validation/black-box/runs/scratch/led",
                        candidate_digest=cand, scenarios=["BB-07"], variants=1)
    with pytest.raises(holdout.HoldoutError, match="256 bits"):
        holdout.prepare(seed_file=_seed(tmp_path, "short", "short.txt"), ledger_dir=led, candidate_digest=cand, scenarios=["BB-07"], variants=1)
    seed = _seed(tmp_path)
    e = holdout.prepare(seed_file=seed, ledger_dir=led, candidate_digest=cand, scenarios=["BB-07"], variants=1)
    assert SEED not in json.dumps(e)
    with pytest.raises(holdout.HoldoutError, match="single use"):
        holdout.prepare(seed_file=seed, ledger_dir=led, candidate_digest=cand, scenarios=["BB-07"], variants=1)
    with pytest.raises(holdout.HoldoutError, match="no completed run"):
        holdout.open_holdout(seed_file=seed, ledger_dir=led, authorized_by="eval", decision_ref="D-1")
    with pytest.raises(holdout.HoldoutError, match="candidate digest differs"):
        holdout.run(seed_file=seed, ledger_dir=led, candidate_digest="d" * 64, execute=lambda *a: {})
    with pytest.raises(holdout.HoldoutError, match="commitment"):
        holdout.run(seed_file=_seed(tmp_path, "f" * 64, "other.txt"), ledger_dir=led, candidate_digest=cand, execute=lambda *a: {})
    calls = []
    holdout.run(seed_file=seed, ledger_dir=led, candidate_digest=cand, execute=lambda *a: calls.append(a) or {"BB-07": "x"})
    assert len(calls) == 1 and calls[0][0] == SEED
    with pytest.raises(holdout.HoldoutError, match="already used"):
        holdout.run(seed_file=seed, ledger_dir=led, candidate_digest=cand, execute=lambda *a: {})
    with pytest.raises(holdout.HoldoutError, match="authorizing party"):
        holdout.open_holdout(seed_file=seed, ledger_dir=led, authorized_by=" ", decision_ref="D-1")
    holdout.open_holdout(seed_file=seed, ledger_dir=led, authorized_by="independent-evaluator", decision_ref="D-1")
    with pytest.raises(holdout.HoldoutError, match="already opened"):
        holdout.open_holdout(seed_file=seed, ledger_dir=led, authorized_by="x", decision_ref="y")
    assert holdout.status(led)["events"] == ["PREPARED", "RUN", "OPENED"] and holdout.verify_ledger(led)["ok"]
    lines = (led / "ledger.jsonl").read_text().splitlines()
    lines[1] = lines[1].replace('"RUN"', '"RUN "')
    (led / "ledger.jsonl").write_text("\n".join(lines) + "\n")
    assert not holdout.verify_ledger(led)["ok"]
    with pytest.raises(holdout.HoldoutError, match="integrity"):
        holdout.run(seed_file=seed, ledger_dir=led, candidate_digest=cand, execute=lambda *a: {})


def test_holdout_cli_end_to_end(tmp_path):
    seed = _seed(tmp_path)
    led = tmp_path / "l"
    cand = "a" * 64
    assert cli.main(["holdout", "prepare", "--ledger", str(led), "--seed-file", str(seed), "--candidate-digest", cand,
                     "--scenario", "BB-07", "--variants", "1"]) == 0
    assert cli.main(["holdout", "run", "--ledger", str(led), "--seed-file", str(seed), "--candidate-digest", cand]) == 0
    res = json.loads((led / "results" / "results" / "BB-07.json").read_text())
    assert res["seedDisclosure"]["class"] == "EVALUATOR_PRIVATE" and SEED not in json.dumps(res)
    assert cli.main(["holdout", "run", "--ledger", str(led), "--seed-file", str(seed), "--candidate-digest", cand]) == 3
    assert cli.main(["holdout", "status", "--ledger", str(led)]) == 0
    assert os.path.exists(led / "ledger.jsonl")
