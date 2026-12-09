"""P18 upload staging must not hold plaintext while a laboratory vault key is active (PRB-CL-24).

Codex reproduced the defect at C0 (docs/evidence/C0_LOCAL_VALIDATION/P18_UPLOAD_STORAGE_QUALIFICATION.json): both
staging paths (HTTP evidence intake, veritrace/storage.py, and the collector/derived stager, vt_mec06/vault_io.py)
held the exact synthetic plaintext for at least 50 ms before encrypted publication. These tests assert the
required behaviour at every observable instant: after each write, after finish, after an explicit abort, after
an interrupted publication, and after the process has lost the staging key.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import subprocess
import sys
import uuid

import pytest

from veritrace.storage import ObjectStore
from vt_mec06 import vault_crypt, vault_io

BODY = b"VERITRACE synthetic P18 staging observation\n" * 1024 + os.urandom(64)
WINDOW = 48  # any 48-byte run of the plaintext must be absent from the staging bytes


def _leaks(raw: bytes, body: bytes) -> bool:
    return any(body[i:i + WINDOW] in raw for i in range(0, len(body) - WINDOW, 997))


@pytest.fixture()
def keyed():
    vault_crypt.configure(vault_crypt.VaultCipher(os.urandom(32)))
    try:
        yield
    finally:
        vault_crypt.configure(None)


def test_http_evidence_staging_never_holds_plaintext(tmp_path, keyed):
    store = ObjectStore(tmp_path / "vault")
    tenant = str(uuid.uuid4())
    writer = store.writer(1 << 20)
    for i in range(0, len(BODY), 4096):
        writer.write(BODY[i:i + 4096])
        assert not _leaks(writer.path.read_bytes(), BODY)
    staged = writer.finish()
    raw = staged.path.read_bytes()
    assert not _leaks(raw, BODY) and raw.startswith(vault_crypt.STAGE_MAGIC)
    assert staged.sha256 == hashlib.sha256(BODY).digest() and staged.size == len(BODY)
    ref = store.commit(tenant, staged)
    assert not staged.path.exists() and list(store.staging.iterdir()) == []
    assert store.read_verified(ref, tenant, staged.sha256, expected_size=len(BODY)) == BODY
    assert store.resolve(ref, tenant).read_bytes().startswith(vault_crypt.MAGIC)


def test_collector_staging_never_holds_plaintext(tmp_path, keyed):
    root = tmp_path / "vault"
    root.mkdir(mode=0o700)
    tenant = str(uuid.uuid4())
    writer = vault_io.BoundedWriter(root, ("staging",), max_bytes=1 << 20)
    path = root.joinpath(*writer.parts)
    for i in range(0, len(BODY), 4096):
        writer.write(BODY[i:i + 4096])
        assert not _leaks(path.read_bytes(), BODY)
    staged = writer.finish()
    assert not _leaks(path.read_bytes(), BODY)
    digest = hashlib.sha256(BODY).hexdigest()
    dest = ("objects", tenant, digest[:2], digest)
    assert vault_io.publish_immutable(root, staged, dest) == "CREATED"
    assert not path.exists()
    assert vault_io.read_beneath(root, dest, max_bytes=len(BODY), expected_sha256=staged.sha256) == BODY


def test_explicit_abort_and_bound_refusal_remove_staging(tmp_path, keyed):
    store = ObjectStore(tmp_path / "vault")
    writer = store.writer(1 << 20)
    writer.write(BODY)
    writer.abort()
    assert not writer.path.exists()
    small = store.writer(100)
    with pytest.raises(Exception):
        small.write(BODY)
    assert not small.path.exists()


def test_interrupted_publication_leaves_no_plaintext_and_no_partial_destination(tmp_path, keyed, monkeypatch):
    store = ObjectStore(tmp_path / "vault")
    tenant = str(uuid.uuid4())
    writer = store.writer(1 << 20)
    writer.write(BODY)
    staged = writer.finish()
    original = vault_io.write_object

    def crash(dir_fd, name, src, size, parts, **kw):
        src.read(1000)
        os.close(os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=dir_fd))
        raise OSError("simulated power loss during publication")

    monkeypatch.setattr(vault_io, "write_object", crash)
    with pytest.raises(OSError):
        store.commit(tenant, staged)
    monkeypatch.setattr(vault_io, "write_object", original)
    leftovers = list(store.staging.iterdir())
    assert all(not _leaks(p.read_bytes(), BODY) for p in leftovers)
    assert [p.name for p in leftovers if p.name.endswith(".enc")] == []
    assert not store.resolve(f"obj:{tenant}/{staged.sha256.hex()}", tenant).exists()


def test_staging_bytes_are_unreadable_once_the_process_loses_the_staging_key(tmp_path, keyed):
    store = ObjectStore(tmp_path / "vault")
    writer = store.writer(1 << 20)
    writer.write(BODY)
    staged = writer.finish()
    raw = staged.path.read_bytes()
    # A new cipher with the same vault master key cannot open staging: the staging key is per upload, in memory.
    with pytest.raises(vault_crypt.VaultCryptoError):
        vault_crypt.StagingSealer.open_with(os.urandom(32), raw)
    writer2 = store.writer(1 << 20)
    writer2.write(BODY)
    staged2 = writer2.finish()
    raw2 = staged2.path.read_bytes()
    assert raw.startswith(vault_crypt.STAGE_MAGIC) and raw2.startswith(vault_crypt.STAGE_MAGIC)
    assert raw2[8:] != raw[8:]   # same content, fresh key and nonce prefix per upload
    staged.path.unlink()
    staged2.path.unlink()


@pytest.mark.parametrize("path", ["http", "collector"])
def test_worker_exit_preserves_encrypted_staging_and_committed_objects(tmp_path, path):
    key = os.urandom(32)
    previous_cipher = vault_crypt.active()
    vault_crypt.configure(vault_crypt.VaultCipher(key))
    try:
        store = ObjectStore(tmp_path / "vault")
        tenant = str(uuid.uuid4())
        original = b"previously committed synthetic evidence"
        writer = store.writer(1 << 20)
        writer.write(original)
        committed = writer.finish()
        ref = store.commit(tenant, committed)

        child = subprocess.run(
            [sys.executable, "-c", """
import os
from pathlib import Path
import sys

from veritrace.storage import ObjectStore
from vt_mec06 import vault_crypt, vault_io

data = sys.stdin.buffer.read()
vault_crypt.configure(vault_crypt.VaultCipher(data[:32]))
root = Path(sys.argv[1])
if sys.argv[2] == 'http':
    writer = ObjectStore(root).writer(1 << 20)
else:
    writer = vault_io.BoundedWriter(root, ('staging',), max_bytes=1 << 20)
writer.write(data[32:])
writer.finish()
os._exit(61)
""", str(store.root), path],
            env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")},
            input=key + BODY, capture_output=True, timeout=15, check=False,
        )
        assert child.returncode == 61, child.stderr.decode(errors="replace")
        leftover, = store.staging.iterdir()
        raw = leftover.read_bytes()
        assert raw.startswith(vault_crypt.STAGE_MAGIC) and not _leaks(raw, BODY)
        with pytest.raises(vault_crypt.VaultCryptoError):
            vault_crypt.StagingSealer.open_with(key, raw)
        assert not store.resolve(f"obj:{tenant}/{hashlib.sha256(BODY).hexdigest()}", tenant).exists()
        assert store.read_verified(ref, tenant, committed.sha256, expected_size=len(original)) == original
    finally:
        vault_crypt.configure(previous_cipher)


def test_plaintext_profile_without_a_vault_key_is_unchanged(tmp_path):
    vault_crypt.configure(None)
    store = ObjectStore(tmp_path / "vault")
    tenant = str(uuid.uuid4())
    writer = store.writer(1 << 20)
    writer.write(BODY)
    staged = writer.finish()
    ref = store.commit(tenant, staged)
    assert store.resolve(ref, tenant).read_bytes() == BODY   # PD-04 open: no key, no encryption anywhere
