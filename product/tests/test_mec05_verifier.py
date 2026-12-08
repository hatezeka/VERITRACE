"""MEC05 independent custody-record check (``veritrace_verify custody-check``), run as a separate process.

Expected results: a consistent exported timeline is at best INCONCLUSIVE (custody records are unsigned; the check
never reports VERIFIED); each single falsification of the record is FAILED by the named check.
"""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

from mec05_helpers import approved, established, evidence, stored_path
from test_workflow_services import login

ROOT = Path(__file__).resolve().parents[1]


def run_check(tmp_path: Path, timeline: dict, original: bytes | None = None) -> tuple[int, dict]:
    tp = tmp_path / f"t-{len(list(tmp_path.glob('t-*')))}.json"
    tp.write_text(json.dumps(timeline, default=str))
    out = tmp_path / "report.json"
    args = [sys.executable, "-s", "-m", "veritrace_verify", "custody-check", "--timeline", str(tp), "--format", "json",
            "--out", str(out)]
    if original is not None:
        ev = tmp_path / "original.bin"
        ev.write_bytes(original)
        args += ["--evidence", str(ev)]
    proc = subprocess.run(args, capture_output=True, env={"PYTHONPATH": str(ROOT / "src"), "PATH": "/usr/bin:/bin"},
                          timeout=60)
    return proc.returncode, json.loads(out.read_text())


@pytest.fixture()
def exported(lab_env, services):
    s = services
    data = b"custody-check-" + __import__("uuid").uuid4().bytes
    eid = evidence(s, data=data)
    a = established(s, eid)
    c1 = login(s, "t-alpha", "custodian")
    b = approved(s, c1, eid, "EXAMINATION_HANDOVER", a, recipient_username="forensic")
    s.custody.record(login(s, "t-alpha", "forensic"), b, correlation_id="t")
    rejected = approved(s, login(s, "t-alpha", "forensic"), eid, "RETURN", b, recipient_username="custodian")
    s.custody.decline(c1, rejected, reason="return declined for the check", correlation_id="t")
    return json.loads(json.dumps(s.custody.timeline(c1, eid), default=str)), data


def outcomes(rep):
    return {c["id"]: c["outcome"] for c in rep["checks"]}


def test_consistent_timeline_is_inconclusive_never_verified(exported, tmp_path):
    tl, data = exported
    code, rep = run_check(tmp_path, tl, data)
    o = outcomes(rep)
    assert (code, rep["disposition"], rep["verified"]) == (2, "INCONCLUSIVE", False)
    assert o.pop("authenticity") == "INDETERMINATE" and set(o.values()) == {"VALID"}, o
    code, rep = run_check(tmp_path, tl)
    assert outcomes(rep)["evidence_bytes"] == "MISSING" and code == 2


def _mutate(tl, fn):
    t = copy.deepcopy(tl)
    fn(t)
    return t


def _recorded(t, i=0):
    return [a for a in t["actions"] if a["recorded_at"]][i]


@pytest.mark.parametrize("name,fn,check_id", [
    ("reason rewritten", lambda t: _recorded(t).__setitem__("reason", "rewritten afterwards"), "request_digests"),
    ("approver is requester", lambda t: _recorded(t)["approval"]["approver"].__setitem__(
        "principal_id", _recorded(t)["requested_by"]["principal_id"]), "separation_of_duties"),
    ("approval removed", lambda t: _recorded(t, 1).__setitem__("approval", None), "approval_binding"),
    ("wrong recorder", lambda t: _recorded(t, 1).__setitem__("recorded_by", _recorded(t, 1)["requested_by"]),
     "named_executor"),
    ("second evidence version", lambda t: _recorded(t, 1).__setitem__("evidence_sha256", "00" * 32),
     "single_exact_version"),
    ("forked chain", lambda t: t["actions"].append(dict(copy.deepcopy(_recorded(t, 1)), action_id="ffffffff-0000-0000-"
                                                         "0000-000000000000")), "recorded_chain"),
    ("head moved", lambda t: t["head"].__setitem__("action_id", _recorded(t)["action_id"]), "recorded_chain"),
    ("time reversed", lambda t: _recorded(t, 1).__setitem__("recorded_at", "2000-01-01T00:00:00+00:00"),
     "temporal_order"),
    ("dispute without conflict", lambda t: [a for a in t["actions"] if a["state"] == "DISPUTED"][0].__setitem__(
        "dispute_conflict_id", None), "disputes_retained"),
])
def test_each_falsification_is_detected(exported, tmp_path, name, fn, check_id):
    tl, data = exported
    code, rep = run_check(tmp_path, _mutate(tl, fn), data)
    assert code == 1 and rep["disposition"] == "FAILED" and outcomes(rep)[check_id] == "INVALID", (name, outcomes(rep))


def test_substituted_original_is_detected(exported, tmp_path):
    tl, data = exported
    code, rep = run_check(tmp_path, tl, data + b"x")
    assert code == 1 and outcomes(rep)["evidence_bytes"] == "INVALID"


def test_unknown_schema_is_refused(exported, tmp_path):
    tl, _ = exported
    code, rep = run_check(tmp_path, dict(tl, schema="something/else"))
    assert code == 1 and outcomes(rep)["schema"] == "INVALID"
