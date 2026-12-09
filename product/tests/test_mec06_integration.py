"""Regression of the F04 and MEC05 integration boundaries."""

import asyncio
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import uuid

import pytest
from starlette.requests import Request

from mec05_helpers import audit_rows, evidence, examination, stored_path, stored_plaintext
from test_http import call, token
from veritrace.api import json_body
from veritrace.errors import PayloadTooLarge
from veritrace.forensics import examine
from veritrace.forensics.service import ForensicService
from veritrace.storage import ObjectStore, StorageIntegrityError


def test_declared_json_limit_precedes_any_body_receive():
    limit = 16 * 1024

    async def receive():
        pytest.fail("the JSON parser read the body despite the oversized declaration")

    request = Request({"type": "http", "headers": [(b"content-type", b"application/json"),
                       (b"content-length", str(limit + 1).encode("ascii"))]}, receive=receive)
    with pytest.raises(PayloadTooLarge) as result:
        asyncio.run(json_body(request, limit=limit))
    assert result.value.detail == {"max_bytes": limit}


def test_forensic_json_admission_preserves_route_contract(http_app):
    base = http_app["base"]
    bearer = token(base, "t-alpha", "forensic")
    path = "/api/v1/forensics/examinations"
    key = str(uuid.uuid4())
    raw = b'{"title":"Integration","purpose":"controlled fixture"}'

    def submit(data, media):
        status, body, _ = call(base, "POST", path, bearer, data,
                               {"Content-Type": media, "Idempotency-Key": key})
        return status, json.loads(body)

    status, error = submit(raw, "text/plain")
    assert (status, error["error"]["code"]) == (415, "UNSUPPORTED_MEDIA_TYPE")
    assert error["error"]["detail"]["reason"] == "UNSUPPORTED_MEDIA_TYPE"
    status, error = submit(b'{"title":"Duplicate","title":"Integration","purpose":"controlled fixture"}',
                           "application/json")
    assert status == 400 and error["error"]["detail"]["reason"] == "DUPLICATE_KEY"
    status, created = submit(raw, "application/json; charset=utf-8")
    assert status == 201 and created["api_version"] == "mec05.v1" and created["status"] == "PROPOSED"


def test_forensic_run_audits_refused_symlink(services, tmp_path):
    evidence_id = evidence(services, data=b"controlled original\n")
    examiner, examination_id = examination(services, evidence_ids=[evidence_id])
    original = stored_path(services, examiner.tenant_id, evidence_id)
    target = tmp_path / "fixture-target"
    stored = original.read_bytes()
    target.write_bytes(stored)
    original.unlink()
    original.symlink_to(target)

    run = services.forensics.run(examiner, examination_id, correlation_id="mec06-symlink")
    assert run["status"] == "PARTIAL"
    availability, = [o for o in run["observations"] if o["kind"] == "CONTENT_AVAILABILITY"]
    assert availability["outcome"] == "UNAVAILABLE"
    assert not any(o["kind"] == "SHA256_VERIFICATION" for o in run["observations"])
    audit, = audit_rows(services, examiner.tenant_id, "forensic.run", run["run_id"])
    assert audit["detail"]["status"] == "PARTIAL"
    assert original.is_symlink() and target.read_bytes() == stored


def test_forensic_input_is_bounded_and_tenant_scoped(tmp_path, monkeypatch):
    store = ObjectStore(tmp_path)
    tenant = str(uuid.uuid4())
    writer = store.writer(64)
    writer.write(b"123456789")
    reference = store.commit(tenant, writer.finish())
    reader = ForensicService(None, store, None)
    assert reader._read_original(tenant, {"storage_ref": reference}) == (b"123456789", None)
    assert reader._read_original(str(uuid.uuid4()), {"storage_ref": reference}) == (None, "UNAVAILABLE")
    monkeypatch.setattr(examine, "STAT_BYTES", 1)
    assert reader._read_original(tenant, {"storage_ref": reference}) == (None, "UNAVAILABLE")


def test_vault_reads_refuse_linked_parent_directory(tmp_path):
    store = ObjectStore(tmp_path / "vault")
    tenant = str(uuid.uuid4())
    data = b"regular original under synthetic fixture root"
    writer = store.writer(128)
    writer.write(data)
    staged = writer.finish()
    ref = store.commit(tenant, staged)
    original = store.resolve(ref, tenant)
    directory = original.parent
    moved = directory.with_name(directory.name + "-retained")
    directory.rename(moved)
    directory.symlink_to(moved, target_is_directory=True)
    with pytest.raises(StorageIntegrityError):
        store.read_verified(ref, tenant, staged.sha256, expected_size=len(data))
    assert ForensicService(None, store, None)._read_original(tenant, {"storage_ref": ref}) == (None, "UNAVAILABLE")
    assert stored_plaintext(store.root, moved / original.name, bound_to=original) == data


def test_collector_vault_forward_migration_from_tenant_signer_checkpoint(lab_env, monkeypatch):
    from test_mec05_database import _owner_db
    from veritrace import cli
    from veritrace.db import migrate

    conn = _owner_db(lab_env)
    published = migrate.discover()
    with monkeypatch.context() as stage:
        stage.setattr(migrate, "discover", lambda: [m for m in published if m.version <= 7])
        assert migrate.upgrade(conn) == list(range(1, 8))
        tenant = cli.create_tenant(conn, "mec06-retained", "Retained tenant")
    monkeypatch.setattr(migrate, "discover", lambda: [m for m in published if m.version <= 8])
    assert migrate.upgrade(conn) == [8]
    assert migrate.upgrade(conn) == []
    assert str(conn.execute("SELECT vt.admin_tenant_by_slug('mec06-retained') AS id").one()["id"]) == tenant
    state = migrate.status(conn)
    assert state["current"] and state["applied"] == list(range(1, 9))
    guard = conn.execute("SELECT relrowsecurity, relforcerowsecurity FROM pg_class "
                         "WHERE oid = 'vt.collector_enrollment'::regclass").one()
    assert all(guard.values())
    conn.close()


def test_forensic_reader_refuses_fifo_without_waiting(tmp_path):
    store = ObjectStore(tmp_path)
    tenant = str(uuid.uuid4())
    digest = hashlib.sha256(b"fixture").hexdigest()
    ref = f"obj:{tenant}/{digest}"
    original = store.resolve(ref, tenant)
    original.parent.mkdir(parents=True)
    os.mkfifo(original)
    script = """from pathlib import Path
import sys
from veritrace.forensics.service import ForensicService
from veritrace.storage import ObjectStore
root, tenant, ref = sys.argv[1:]
assert ForensicService(None, ObjectStore(Path(root)), None)._read_original(tenant, {'storage_ref': ref}) == (None, 'UNAVAILABLE')
"""
    env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")}
    subprocess.run([sys.executable, "-B", "-c", script, str(tmp_path), tenant, ref], env=env,
                   check=True, timeout=4, capture_output=True)


def test_package_reads_verify_stored_length_digest_and_regular_type(tmp_path):
    store = ObjectStore(tmp_path / "vault")
    tenant, package = str(uuid.uuid4()), str(uuid.uuid4())
    data = b"controlled package\n"
    digest = hashlib.sha256(data).digest()
    ref = store.put_package(tenant, package, data)
    assert store.read_package_verified(ref, tenant, digest, len(data)) == data
    with pytest.raises(StorageIntegrityError):
        store.read_package_verified(ref, tenant, digest, len(data) - 1)
    with pytest.raises(StorageIntegrityError):
        store.read_package_verified(ref, tenant, bytes(32), len(data))
    original = store.package_path(ref, tenant)
    original.unlink()
    target = tmp_path / "fixture-target"
    target.write_bytes(data)
    original.symlink_to(target)
    with pytest.raises(StorageIntegrityError):
        store.read_package_verified(ref, tenant, digest, len(data))


def test_commit_refuses_link_before_changing_permissions(tmp_path):
    store = ObjectStore(tmp_path / "vault")
    tenant = str(uuid.uuid4())
    writer = store.writer(64)
    writer.write(b"unchanged fixture")
    staged = writer.finish()
    original = store.resolve(f"obj:{tenant}/{staged.sha256.hex()}", tenant)
    original.parent.mkdir(parents=True)
    target = tmp_path / "fixture-target"
    target.write_bytes(b"unchanged fixture")
    target.chmod(0o600)
    original.symlink_to(target)
    with pytest.raises(StorageIntegrityError):
        store.commit(tenant, staged)
    assert target.read_bytes() == b"unchanged fixture" and stat.S_IMODE(target.stat().st_mode) == 0o600
