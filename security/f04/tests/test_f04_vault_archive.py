"""F04 evidence-vault and archive controls (M08, SC-06 candidate, SC-09, SC-18 boundary).

Synthetic files only, inside pytest tmp directories. No uploaded evidence is executed or extracted.
"""
from __future__ import annotations

import hashlib
import io
import os
import stat
import zipfile
from pathlib import Path

import pytest

from vt_f04 import vault_guard as vg

TENANT = "11111111-1111-4111-8111-111111111111"


def _store(tmp_path):
    from veritrace.storage import ObjectStore
    return ObjectStore(tmp_path / "vault")


def _commit(store, data: bytes):
    w = store.writer(1 << 20)
    w.write(data)
    staged = w.finish()
    return store.commit(TENANT, staged), hashlib.sha256(data).digest()


# ------------------------------------------------------------------ product ObjectStore (candidate behaviour)
def test_vault_read_refuses_a_planted_symlink(tmp_path):
    from veritrace.storage import StorageIntegrityError
    store = _store(tmp_path)
    secret = tmp_path / "outside.txt"
    secret.write_bytes(b"not evidence")
    digest = hashlib.sha256(b"not evidence").digest()
    p = store.objects / TENANT / digest.hex()[:2] / digest.hex()
    p.parent.mkdir(parents=True)
    os.symlink(secret, p)
    ref = f"obj:{TENANT}/{digest.hex()}"
    with pytest.raises(StorageIntegrityError):
        store.read_verified(ref, TENANT, digest)
    with pytest.raises(StorageIntegrityError):
        store.verify(ref, TENANT, digest, len(b"not evidence"))


def test_vault_read_refuses_a_non_regular_file(tmp_path):
    from veritrace.storage import StorageIntegrityError
    store = _store(tmp_path)
    digest = hashlib.sha256(b"x").digest()
    p = store.objects / TENANT / digest.hex()[:2] / digest.hex()
    p.parent.mkdir(parents=True)
    os.mkfifo(p)
    with pytest.raises(StorageIntegrityError):
        store.read_verified(f"obj:{TENANT}/{digest.hex()}", TENANT, digest)
    d2 = hashlib.sha256(b"y").digest()
    q = store.objects / TENANT / d2.hex()[:2] / d2.hex()
    q.mkdir(parents=True)  # a planted directory at an object path
    with pytest.raises(StorageIntegrityError):
        store.read_verified(f"obj:{TENANT}/{d2.hex()}", TENANT, d2)
    with pytest.raises(StorageIntegrityError):
        store.verify(f"obj:{TENANT}/{d2.hex()}", TENANT, d2, 1)


def test_staging_file_is_created_0600_and_never_through_a_symlink(tmp_path, monkeypatch):
    import uuid as _uuid
    store = _store(tmp_path)
    old = os.umask(0o000)  # a permissive umask must not widen the staging file
    try:
        w = store.writer(1024)
        assert stat.S_IMODE(os.stat(w.path).st_mode) == 0o600
        w.abort()
        fixed = _uuid.UUID("22222222-2222-4222-8222-222222222222")
        target = tmp_path / "victim"
        os.symlink(target, store.staging / f"{fixed}.part")
        monkeypatch.setattr("veritrace.storage.uuid.uuid4", lambda: fixed)
        with pytest.raises(OSError):
            store.writer(1024)
        assert not target.exists()
    finally:
        os.umask(old)


def test_interrupted_and_oversize_writes_leave_no_object(tmp_path):
    from veritrace.errors import PayloadTooLarge
    store = _store(tmp_path)
    w = store.writer(10)
    with pytest.raises(PayloadTooLarge):
        w.write(b"x" * 11)
    assert not w.path.exists()
    w2 = store.writer(1024)
    w2.write(b"partial")
    path = w2.path
    w2._fh.close()  # simulated crash before finish(): staging only, never under objects/
    os.utime(path, (0, 0))
    assert store.sweep_staging(older_than_seconds=60) >= 1
    assert not path.exists()
    assert list(store.objects.rglob("*")) == []


def test_committed_object_is_read_only_content_addressed_and_tenant_scoped(tmp_path):
    from veritrace.storage import StorageIntegrityError
    store = _store(tmp_path)
    ref, digest = _commit(store, b"evidence bytes")
    p = store.resolve(ref, TENANT)
    assert p.name == digest.hex() and stat.S_IMODE(p.stat().st_mode) == 0o400
    assert store.read_verified(ref, TENANT, digest) == b"evidence bytes"
    with pytest.raises(StorageIntegrityError):
        store.resolve(ref, "33333333-3333-4333-8333-333333333333")
    for bad in (f"obj:{TENANT}/../../etc/passwd", f"obj:{TENANT}/{'0' * 63}", "obj:x/y"):
        with pytest.raises(StorageIntegrityError):
            store.resolve(bad, TENANT)


# ------------------------------------------------------------------ display names
def test_safe_display_name():
    assert vg.safe_display_name("report.pdf") == "report.pdf"
    assert vg.safe_display_name("invoice\u202efdp.exe") == "invoice_fdp.exe"
    assert vg.safe_display_name("../../etc/passwd") == "_.._etc_passwd"
    assert vg.safe_display_name("a\x00b\r\nc") == "a_b__c"
    assert vg.safe_display_name("CON.txt") == "evidence.bin"
    assert vg.safe_display_name("..") == "evidence.bin"
    assert vg.safe_display_name(None) == "evidence.bin"
    assert len(vg.safe_display_name("a" * 1000)) == 255


# ------------------------------------------------------------------ archive inspection
def _zip(tmp_path, entries, name="t.zip", compression=zipfile.ZIP_DEFLATED):
    p = tmp_path / name
    with zipfile.ZipFile(p, "w", compression) as zf:
        for e in entries:
            if isinstance(e, zipfile.ZipInfo):
                zf.writestr(e, b"x")
            else:
                zf.writestr(e[0], e[1])
    return str(p)


def test_inspect_zip_accepts_a_normal_package(tmp_path):
    v = vg.inspect_zip(_zip(tmp_path, [("manifest/m.json", b"{}"), ("evidence/a.bin", os.urandom(512))]))
    assert v.ok and v.entries == 2, v.problems


def test_inspect_zip_rejects_hostile_archives(tmp_path):
    link = zipfile.ZipInfo("link")
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    cases = {
        "UNSAFE_NAME": [("../evil", b"x")],
        "UNSAFE_NAME:'/abs'": [("/abs", b"x")],
        "CASE_OR_NORMALIZATION_COLLISION": [("a/File", b"x"), ("a/file", b"y")],
        "SYMLINK_ENTRY": [link],
        "COMPRESSION_RATIO": [("bomb", b"\0" * (4 << 20))],
    }
    for expect, entries in cases.items():
        v = vg.inspect_zip(_zip(tmp_path, entries, name=f"{abs(hash(expect))}.zip"))
        assert not v.ok and any(p.startswith(expect.split(":")[0]) for p in v.problems), (expect, v.problems)
    many = [(f"f{i}", b"x") for i in range(300)]
    assert "TOO_MANY_ENTRIES" in vg.inspect_zip(_zip(tmp_path, many, name="many.zip")).problems
    (tmp_path / "nz.zip").write_bytes(b"PK\x03\x04garbage")
    assert vg.inspect_zip(str(tmp_path / "nz.zip")).problems == ["NOT_A_ZIP"]


def test_bounded_member_read_detects_a_lying_size(tmp_path):
    p = _zip(tmp_path, [("a", b"0123456789")], compression=zipfile.ZIP_STORED)
    with zipfile.ZipFile(p) as zf:
        info = zf.getinfo("a")
        info.file_size = 4  # declared smaller than real
        with pytest.raises((ValueError, zipfile.BadZipFile)):
            vg.read_member_bounded(zf, info)


def test_independent_verifier_rejects_hostile_package_structures(tmp_path):
    """Qualification of the existing verifier bounds (veritrace_verify.core.read_package)."""
    from veritrace_verify import core
    hostile = {
        "traversal": [("../x", b"x")],
        "duplicate": [("a", b"1"), ("a", b"2")],
        "absolute": [("/etc/x", b"x")],
    }
    for name, entries in hostile.items():
        p = tmp_path / f"{name}.zip"
        with zipfile.ZipFile(p, "w") as zf:
            for n, d in entries:
                zf.writestr(n, d)
        rep = core.Report("anchored")
        assert core.read_package(p, rep) is None, name
        assert rep.get("package_structure").outcome == "INVALID", name
    enc = tmp_path / "enc.zip"
    with zipfile.ZipFile(enc, "w") as zf:
        info = zipfile.ZipInfo("a")
        zf.writestr(info, b"x")
    raw = bytearray(enc.read_bytes())
    for sig in (b"PK\x03\x04", b"PK\x01\x02"):  # set the encryption bit in local and central headers
        i = raw.find(sig)
        off = 6 if sig == b"PK\x03\x04" else 8
        raw[i + off] |= 0x1
    enc.write_bytes(bytes(raw))
    rep = core.Report("anchored")
    assert core.read_package(enc, rep) is None


# ------------------------------------------------------------------ encryption-at-rest candidate (PD-04 open)
def test_envelope_candidate_round_trip_and_binding():
    from cryptography.exceptions import InvalidTag
    kek = bytes(range(32))
    c = vg.EnvelopeCipher(kek, "lab-kek-1")
    data = b"synthetic evidence"
    h = hashlib.sha256(data).hexdigest()
    blob = c.seal(data, tenant_id=TENANT, sha256_hex=h)
    assert data not in blob and c.open(blob, tenant_id=TENANT, sha256_hex=h) == data
    assert c.seal(data, tenant_id=TENANT, sha256_hex=h) != blob  # fresh data key and nonces
    with pytest.raises(InvalidTag):
        c.open(blob, tenant_id="33333333-3333-4333-8333-333333333333", sha256_hex=h)  # tenant bound
    with pytest.raises(InvalidTag):
        c.open(blob, tenant_id=TENANT, sha256_hex=hashlib.sha256(b"other").hexdigest())  # identity bound
    tampered = bytearray(blob)
    tampered[-1] ^= 1
    with pytest.raises(InvalidTag):
        c.open(bytes(tampered), tenant_id=TENANT, sha256_hex=h)
    with pytest.raises(InvalidTag):
        vg.EnvelopeCipher(bytes(32), "other").open(blob, tenant_id=TENANT, sha256_hex=h)
    with pytest.raises(ValueError):
        c.open(b"VTE0" + blob[4:], tenant_id=TENANT, sha256_hex=h)
