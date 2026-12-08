"""Deployment audit log: chain integrity, tamper evidence, file-safety refusals, redaction, concurrency."""
from __future__ import annotations

import json
import multiprocessing as mp
import os

import pytest

from vt_deploy.deploy_audit import AuditLogError, DeploymentAuditLog, verify


def _writer(path, n, tag):
    log = DeploymentAuditLog(path)
    for i in range(n):
        log.append("CONCURRENT", writer=tag, i=i)


def test_chain_and_verification(tmp_path):
    p = str(tmp_path / "a.jsonl")
    log = DeploymentAuditLog(p)
    for i in range(5):
        log.append("EVENT", i=i)
    v = verify(p)
    assert v["ok"] and v["records"] == 5
    assert oct(os.stat(p).st_mode & 0o777) == "0o600"


def test_tampering_is_detected(tmp_path):
    p = tmp_path / "a.jsonl"
    log = DeploymentAuditLog(str(p))
    for i in range(3):
        log.append("EVENT", i=i)
    lines = p.read_text().splitlines()
    rec = json.loads(lines[1])
    rec["fields"]["i"] = 99
    lines[1] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
    p.write_text("\n".join(lines) + "\n")
    v = verify(str(p))
    assert not v["ok"] and "line 2" in v["first_error"]
    # A writer refuses to extend a chain whose tail no longer verifies.
    lines = p.read_text().splitlines()
    last = json.loads(lines[-1])
    last["event"] = "FORGED"
    lines[-1] = json.dumps(last, sort_keys=True, separators=(",", ":"))
    p.write_text("\n".join(lines) + "\n")
    with pytest.raises(AuditLogError, match="AUDIT_TAIL_HASH_MISMATCH"):
        log.append("NEXT")


def test_deletion_of_a_middle_record_breaks_the_chain(tmp_path):
    p = tmp_path / "a.jsonl"
    log = DeploymentAuditLog(str(p))
    for i in range(4):
        log.append("EVENT", i=i)
    lines = p.read_text().splitlines()
    del lines[1]
    p.write_text("\n".join(lines) + "\n")
    assert not verify(str(p))["ok"]


def test_unsafe_files_refused(tmp_path):
    p = tmp_path / "open.jsonl"
    p.write_text("")
    os.chmod(p, 0o644)
    with pytest.raises(AuditLogError, match="AUDIT_FILE_UNSAFE"):
        DeploymentAuditLog(str(p)).append("X")
    target = tmp_path / "t.jsonl"
    target.write_text("")
    os.chmod(target, 0o600)
    link = tmp_path / "link.jsonl"
    link.symlink_to(target)
    with pytest.raises(AuditLogError, match="AUDIT_OPEN_REFUSED"):
        DeploymentAuditLog(str(link)).append("X")
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo, 0o600)
    with pytest.raises(AuditLogError):
        DeploymentAuditLog(str(fifo)).append("X")


def test_secret_like_fields_are_redacted(tmp_path):
    p = str(tmp_path / "a.jsonl")
    rec = DeploymentAuditLog(p).append("E", db_app_password="hunter2-synthetic", nested={"api_token": "x"}, ok=1)
    assert rec["fields"]["db_app_password"] == "***" and rec["fields"]["nested"]["api_token"] == "***"
    assert "hunter2" not in open(p).read()


def test_concurrent_writers_keep_one_valid_chain(tmp_path):
    p = str(tmp_path / "a.jsonl")
    procs = [mp.Process(target=_writer, args=(p, 50, t)) for t in range(4)]
    for x in procs:
        x.start()
    for x in procs:
        x.join(60)
    v = verify(p)
    assert v["ok"] and v["records"] == 200
