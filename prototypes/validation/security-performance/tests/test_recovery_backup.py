"""Recovery harness, backup/restore fixtures and evaluator-owned deletion guard."""
import random

import pytest

from veritrace_d03 import backup_fixture as bf
from veritrace_d03 import recovery


def test_recovery_harness(tmp_path):
    r = recovery.run_all(tmp_path, 20261206)
    assert r["harnessOutcome"] == "PASS"
    assert all(s["invariantsHold"] for s in r["scenarios"])
    assert {n["variant"]: n["outcome"] for n in r["negativeControls"]} == {v: "DETECTED" for v in recovery.FAULTY}
    assert r["backupRestoreAfterRecovery"] == {"invariantsEqual": True, "logicalDumpIdentical": True}
    assert r["formalStatus"] == "BLOCKED" and "NOT_APPROVED" in r["rtoRpo"]
    assert not (tmp_path / "recovery").exists(), "temporary evaluator data must be removed"


def test_backup_restore_roundtrip_and_corruption(tmp_path):
    src = tmp_path / "src"
    bf.make_source(src, random.Random(1), n=12)
    dst = tmp_path / "bak"
    bf.reference_backup(src, dst)
    assert bf.read_dataset(dst) == bf.read_dataset(src)
    blob = next((dst / "blobs").iterdir())
    bf.flip_byte(blob)
    assert bf.read_dataset(dst) != bf.read_dataset(src)


def test_restore_failure_on_corrupt_database(tmp_path):
    src = tmp_path / "src"
    bf.make_source(src, random.Random(2), n=8)
    (src / "db.sqlite").write_bytes(b"not a database" * 100)
    assert bf.read_dataset(src) is None


def test_missing_audit_detected(tmp_path):
    src = tmp_path / "src"
    bf.make_source(src, random.Random(3), n=4)
    before = bf.read_dataset(src)
    (src / "audit.log").unlink()
    assert bf.read_dataset(src)["__audit__"] is None and before["__audit__"] is not None


def test_safe_rmtree_refuses_outside_owner(tmp_path):
    outside = tmp_path.parent
    with pytest.raises(PermissionError):
        bf.safe_rmtree(outside, tmp_path)
    inside = tmp_path / "x"
    inside.mkdir()
    bf.safe_rmtree(inside, tmp_path)
    assert not inside.exists()
