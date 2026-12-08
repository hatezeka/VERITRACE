"""Evidence vault on the product object store: tenant-scoped exact-version retrieval, tamper and link refusal,
bounded reads, ENT-VAULT records, archive inspection, PD-02 holds, partial-write recovery, derived namespace."""
from __future__ import annotations

import hashlib
import io
import os
import shutil
import stat
import time
import uuid
import zipfile

import pytest

from conftest import cid, submit, worker
from veritrace.db import pgwire
from veritrace.errors import BadRequest, Forbidden, NotVisible, StateNotReady
from vt_mec06 import vault as VS
from vt_mec06.vault import PolicyHeld, VaultIntegrityFailure


def evidence(mec, stream, data: bytes, seq=0):
    return submit(mec, stream, data, sequence=seq)


def obj_path(env, tenant, data: bytes):
    sha = hashlib.sha256(data).hexdigest()
    return env["data"] / "objects" / tenant / sha[:2] / sha


def last_audit(svc, tenant, action):
    with svc.db.tenant_tx(tenant) as t:
        return t.one("SELECT outcome, detail FROM vt.audit WHERE action=$1 ORDER BY seq DESC LIMIT 1", action)


def test_exact_version_read_with_access_audit(mec, stream, svc, who):
    data = b"vault read " + uuid.uuid4().bytes
    r = evidence(mec, stream, data)
    got, meta = mec.vault.read_original(who("forensic"), r["evidence_id"], purpose="case review",
                                        expected_sha256=hashlib.sha256(data).hexdigest(), correlation_id=cid())
    assert got == data and meta["encryption_status"] == "NOT_APPLIED_PD04_OPEN"
    a = last_audit(svc, stream.tenant_id, "vault.read_original")
    assert a["outcome"] == "SUCCESS" and a["detail"]["purpose"] == "case review"
    assert data.hex() not in str(a["detail"]) and "vault read" not in str(a["detail"])        # no payload in audit
    with pytest.raises(NotVisible):                # bound to another version digest
        mec.vault.read_original(who("forensic"), r["evidence_id"], purpose="case review", expected_sha256="00" * 32,
                                correlation_id=cid())
    assert last_audit(svc, stream.tenant_id, "vault.read_original")["detail"]["reason"] == "VERSION_DIGEST_NOT_GRANTED"
    with pytest.raises(NotVisible):                # collector: no CAP-08-02 read
        mec.vault.read_original(stream.principal, r["evidence_id"], purpose="x" * 5, correlation_id=cid())
    with pytest.raises(BadRequest):
        mec.vault.read_original(who("forensic"), r["evidence_id"], purpose="", correlation_id=cid())


def test_cross_tenant_read_is_not_visible_and_audited_in_caller_tenant(mec, stream, svc, who):
    r = evidence(mec, stream, b"alpha only")
    bravo = who("custodian", "t-bravo")
    with pytest.raises(NotVisible):
        mec.vault.read_original(bravo, r["evidence_id"], purpose="probe", correlation_id=cid())
    a = last_audit(svc, str(bravo.tenant_id), "vault.read_original")
    assert a["outcome"] == "DENIED" and a["detail"]["reason"] == "NOT_VISIBLE"
    with pytest.raises(NotVisible):
        VS.locator_parts(f"obj:{stream.tenant_id}/{'a' * 64}", str(bravo.tenant_id))
    with pytest.raises(NotVisible):
        VS.locator_parts("obj:../../etc/passwd", stream.tenant_id)


def test_tampered_original_detected_and_quarantined(mec, stream, svc, who, mec06_env):
    data = b"pristine " + uuid.uuid4().bytes
    r = evidence(mec, stream, data)
    reg = mec.vault.register_original(stream.custodian, r["evidence_id"], correlation_id=cid())
    assert reg["state"] == "ACTIVE" and reg["encryption_status"] == "NOT_APPLIED_PD04_OPEN"
    assert mec.vault.register_original(stream.custodian, r["evidence_id"], correlation_id=cid())["replayed"]
    p = obj_path(mec06_env, stream.tenant_id, data)
    os.chmod(p, 0o600)
    p.write_bytes(b"X" + data[1:])
    with pytest.raises(VaultIntegrityFailure):
        mec.vault.read_original(who("forensic"), r["evidence_id"], purpose="review", correlation_id=cid())
    assert last_audit(svc, stream.tenant_id, "vault.read_original")["outcome"] == "FAILED"
    with svc.db.tenant_tx(stream.tenant_id) as t:
        assert t.one("SELECT state FROM vt.vault_object WHERE evidence_id=$1", r["evidence_id"])["state"] == "QUARANTINED"
    p.write_bytes(data)                            # restore for later tests in the session


def test_symlink_swaps_refused(mec, stream, who, mec06_env, tmp_path):
    data = b"link target " + uuid.uuid4().bytes
    r = evidence(mec, stream, data)
    p = obj_path(mec06_env, stream.tenant_id, data)
    decoy = tmp_path / "decoy"
    decoy.write_bytes(data)                        # identical bytes behind a link are still refused
    backup = tmp_path / "orig"
    shutil.copy2(p, backup)
    p.unlink()
    os.symlink(decoy, p)
    try:
        with pytest.raises(VaultIntegrityFailure):
            mec.vault.read_original(who("forensic"), r["evidence_id"], purpose="review", correlation_id=cid())
    finally:
        p.unlink()
        shutil.copy2(backup, p)
    d = p.parent
    moved = d.with_name(d.name + ".moved")
    os.rename(d, moved)
    os.symlink(moved, d)                           # intermediate directory replaced by a link
    try:
        with pytest.raises(VaultIntegrityFailure):
            mec.vault.read_original(who("forensic"), r["evidence_id"], purpose="review", correlation_id=cid())
    finally:
        d.unlink()
        os.rename(moved, d)
    assert mec.vault.read_original(who("forensic"), r["evidence_id"], purpose="review", correlation_id=cid())[0] == data


def test_bounded_read_refusal(mec, stream, who, svc):
    r = evidence(mec, stream, b"0123456789" * 10)
    with pytest.raises(StateNotReady):
        mec.vault.read_original(who("forensic"), r["evidence_id"], purpose="review", max_bytes=50,
                                correlation_id=cid())
    assert last_audit(svc, stream.tenant_id, "vault.read_original")["detail"]["vault_outcome"] == "REFUSED"


def zip_bytes(entries, *, symlink=None, ratio_bomb=False):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
        if symlink:
            zi = zipfile.ZipInfo(symlink)
            zi.external_attr = (stat.S_IFLNK | 0o777) << 16
            z.writestr(zi, "/etc/passwd")
        if ratio_bomb:
            z.writestr("bomb.bin", b"\0" * (4 << 20))
    return buf.getvalue()


@pytest.mark.parametrize("payload, ok, problem", [
    (zip_bytes([("logs/a.txt", b"hello"), ("logs/b.txt", b"world")]), True, None),
    (zip_bytes([("../../etc/cron.d/x", b"evil")]), False, "UNSAFE_NAME"),
    (zip_bytes([("/abs/path", b"evil")]), False, "UNSAFE_NAME"),
    (zip_bytes([("a.txt", b"1"), ("A.TXT", b"2")]), False, "CASE_OR_NORMALIZATION_COLLISION"),
    (zip_bytes([("ok.txt", b"1")], symlink="link"), False, "SYMLINK_ENTRY"),
    (zip_bytes([], ratio_bomb=True), False, "COMPRESSION_RATIO"),
    (b"PK\x03\x04 not really a zip", False, "NOT_A_ZIP"),
])
def test_archive_inspection_never_extracts(mec, stream, who, mec06_env, payload, ok, problem):
    r = evidence(mec, stream, payload)
    out = mec.vault.inspect_archive(who("forensic"), r["evidence_id"], correlation_id=cid())
    assert out["ok"] is ok and out["extracted"] is False and out["executed"] is False
    assert out["guard"]["sha256"] == VS.VAULT_GUARD_SHA256
    if problem:
        assert any(p.startswith(problem) for p in out["problems"])
    tdir = mec06_env["data"]
    assert not any(n in ("etc", "abs", "logs") for n in os.listdir(tdir))


def test_retention_disposal_and_hold_are_held_on_pd02(mec, stream, svc, who):
    r = evidence(mec, stream, b"retained " + uuid.uuid4().bytes)
    vid = mec.vault.register_original(stream.custodian, r["evidence_id"], correlation_id=cid())["vault_object_id"]
    for action in ("HOLD", "DISPOSE", "EXPIRE", "RELEASE_HOLD"):
        with pytest.raises(PolicyHeld) as ei:
            mec.vault.request_retention_action(stream.custodian, vault_object_id=vid, action=action,
                                               reason="requested by custodian for review", correlation_id=cid())
        assert ei.value.detail["policy_decision"] == "PD-02"
    with pytest.raises(Forbidden):
        mec.vault.request_retention_action(who("forensic"), vault_object_id=vid, action="DISPOSE",
                                           reason="not my capability at all", correlation_id=cid())
    with svc.db.tenant_tx(stream.tenant_id) as t:
        rows = t.q("SELECT action, outcome FROM vt.vault_retention_request WHERE vault_object_id=$1", vid)
    assert {x["outcome"] for x in rows} == {"HELD_POLICY_DECISION_REQUIRED"} and len(rows) == 4
    with pytest.raises(pgwire.DatabaseError):
        with svc.db.tenant_tx(stream.tenant_id) as t:
            t.run("UPDATE vt.vault_retention_request SET outcome='DONE' WHERE vault_object_id=$1", vid)
    with pytest.raises(pgwire.DatabaseError):      # the schema cannot even express an effected disposal
        with svc.db.tenant_tx(stream.tenant_id) as t:
            t.run("INSERT INTO vt.vault_retention_request (tenant_id, request_id, vault_object_id, action, requested_by,"
                  " reason, outcome, policy_decision, correlation_id) VALUES ($1,$2,$3,'DISPOSE',$4,'xxxxxxxxxxxx',"
                  "'DISPOSED','PD-02','c')", stream.tenant_id, str(uuid.uuid4()), vid, stream.custodian.principal_id)
    with pytest.raises(pgwire.DatabaseError):
        with svc.db.tenant_tx(stream.tenant_id) as t:
            t.run("DELETE FROM vt.vault_object WHERE vault_object_id=$1", vid)


def test_partial_write_recovery(mec, stream, svc, mec06_env):
    data = b"committed " + uuid.uuid4().bytes
    evidence(mec, stream, data)
    staging = mec06_env["data"] / "staging"
    old = time.time() - 7200
    committed_dup = staging / f"{uuid.uuid4()}.part"   # crash between link and unlink
    committed_dup.write_bytes(data)
    orphan = staging / f"{uuid.uuid4()}.part"          # crash mid-write: never committed
    orphan.write_bytes(b"half-written")
    young = staging / f"{uuid.uuid4()}.part"           # an upload in progress right now
    young.write_bytes(b"in flight")
    planted = staging / "planted.part"
    os.symlink("/etc/hostname", planted)
    for f in (committed_dup, orphan):
        os.utime(f, (old, old))
    stray = obj_path(mec06_env, stream.tenant_id, b"stray-object-without-owner")
    stray.parent.mkdir(parents=True, exist_ok=True)
    stray.write_bytes(b"stray-object-without-owner")
    rep = mec.vault.recover_staging(worker(stream.tenant_id), older_than_seconds=3600, correlation_id=cid())
    assert rep["committed_duplicates_removed"] == 1 and rep["quarantined_partials"] == 1
    assert rep["quarantined_links_or_special"] == 1 and rep["young_partials_left"] == 1
    assert any(o["name"] == stray.name for o in rep["orphan_objects_reported"])
    assert stray.exists()                              # reported, never removed
    assert not committed_dup.exists() and not orphan.exists() and young.exists() and not os.path.lexists(planted)
    q = mec06_env["data"] / "quarantine"
    assert any(p.read_bytes() == b"half-written" for p in q.iterdir() if p.is_file() and not p.is_symlink())
    young.unlink()
    stray.unlink()
    with pytest.raises(Forbidden):
        mec.vault.recover_staging(stream.custodian, older_than_seconds=0, correlation_id=cid())


def test_derived_namespace_is_separate_from_originals(mec, stream, who, mec06_env):
    data = b"same bytes as an original " + uuid.uuid4().bytes
    r = evidence(mec, stream, data)
    out = mec.vault.put_derived_bytes(stream.tenant_id, [data], max_bytes=1024)
    assert out["locator"].startswith("drv:") and out["outcome"] == "CREATED"
    dpath = mec06_env["data"] / "derived" / stream.tenant_id / out["sha256"][:2] / out["sha256"]
    opath = obj_path(mec06_env, stream.tenant_id, data)
    assert dpath.exists() and opath.exists() and os.stat(dpath).st_ino != os.stat(opath).st_ino
    assert VS.locator_parts(out["locator"], stream.tenant_id)[0] == "derived"
    with pytest.raises(NotVisible):
        VS.locator_parts(out["locator"], str(who("custodian", "t-bravo").tenant_id))
    assert mec.vault.read_original(who("forensic"), r["evidence_id"], purpose="cmp", correlation_id=cid())[0] == data


def test_vendored_guard_is_the_published_contract():
    assert VS.vendored_guard_digest() == VS.VAULT_GUARD_SHA256
