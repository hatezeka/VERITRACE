"""Exact-byte, tenant-scoped, content-addressed object store (M08 laboratory vault).

Original bytes are streamed to a private staging file while SHA-256 is computed
(Engine A semantics: no normalization), fsynced, atomically linked into
``objects/<tenant>/<aa>/<sha256>`` without overwrite, and read back and re-hashed before
the caller may commit metadata. Objects are never modified or deleted by the product.

Encryption at rest (F05 SC-06, CR-09): when a laboratory vault key is configured
(``VERITRACE_VAULT_KEY_FILE``), committed objects and packages are stored as location-bound AES-256-GCM
streams (``vt_mec06.vault_crypt``, policy ``LAB_ONLY_NOT_PD04``) and every read authenticates before the
digest check. Without a key the store keeps the earlier plaintext profile. PD-04 key custody, rotation and
revocation remain Track B obligations.
"""

from __future__ import annotations

import hashlib
import os
import re
import uuid
from dataclasses import dataclass
from pathlib import Path

import io
from contextlib import contextmanager

from vt_mec06 import vault_crypt, vault_io

from .errors import PayloadTooLarge, VeritraceError

_REF = re.compile(r"^obj:([0-9a-f-]{36})/([0-9a-f]{64})$")
_PKG = re.compile(r"^pkg:([0-9a-f-]{36})/([0-9a-f-]{36})\.zip$")


# Reasons from vt_mec06.vault_crypt that mean the stored bytes were altered (not a structural vault problem).
# PRB-CL-30: a plaintext object where the store requires encryption is a substitution, treated the same way.
AUTHENTICATION_FAILURES = frozenset({"AUTHENTICATION_FAILED", "TRUNCATED_SEGMENT", "TRUNCATED_HEADER",
                                     "TRAILING_BYTES", "MALFORMED_HEADER", "PLAINTEXT_WHERE_ENCRYPTION_REQUIRED"})


class StorageIntegrityError(VeritraceError):
    status, code, public_message = 500, "STORAGE_INTEGRITY", "Stored bytes failed integrity verification."


@dataclass
class Staged:
    path: Path
    sha256: bytes
    size: int
    sealed: "vault_crypt.StagingKey | None" = None  # P18: in-memory key of a sealed staging file


class StagingWriter:
    """Incremental writer for one upload; enforces the byte bound while streaming."""

    def __init__(self, store: "ObjectStore", max_bytes: int):
        self.store = store
        self.max_bytes = max_bytes
        self.path = store.staging / f"{uuid.uuid4()}.part"
        # F04-VLT-02: created exclusively with mode 0600 (no umask window, never through a symlink).
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        self._fh = os.fdopen(fd, "wb")
        # PRB-CL-24 (P18): with a vault key active, staging holds only a per-upload sealed stream.
        self._sealer = vault_crypt.StagingSealer(self._fh) if vault_crypt.active() is not None else None
        self._h = hashlib.sha256()
        self.size = 0

    def write(self, chunk: bytes) -> None:
        self.size += len(chunk)
        if self.size > self.max_bytes:
            self.abort()
            raise PayloadTooLarge(detail={"max_bytes": self.max_bytes})
        self._h.update(chunk)
        (self._sealer or self._fh).write(chunk)

    def finish(self) -> Staged:
        key = self._sealer.finish() if self._sealer is not None else None
        self._fh.flush()
        os.fsync(self._fh.fileno())
        self._fh.close()
        return Staged(self.path, self._h.digest(), self.size, key)

    def abort(self) -> None:
        if self._sealer is not None:
            self._sealer.discard()
        if not self._fh.closed:
            self._fh.close()
        self.path.unlink(missing_ok=True)


@contextmanager
def _open_plain(root: Path, path: Path):
    """Plaintext view of a vault object (decrypting laboratory-encrypted objects, authenticated)."""
    parts = path.relative_to(root).parts
    try:
        with vault_io.plaintext(_open_regular(root, path), parts) as (fh, size):
            yield fh, size
    except vault_io.VaultError as e:
        raise StorageIntegrityError(detail={"reason": e.reason}) from e


def _open_regular(root: Path, path: Path):
    """Open a regular vault object through the MEC06 directory-descriptor checks."""
    try:
        parts = path.relative_to(root).parts
        root_fd = vault_io.open_root(root)
        try:
            parent_fd = vault_io.walk_dirs(root_fd, parts[:-1])
            try:
                return vault_io.open_regular_at(parent_fd, parts[-1])
            finally:
                os.close(parent_fd)
        finally:
            os.close(root_fd)
    except vault_io.VaultMissing as e:
        raise FileNotFoundError(path.name) from e
    except vault_io.VaultError as e:
        raise StorageIntegrityError(detail={"reason": e.reason}) from e


def _hash_bounded(fh, expected_size: int) -> tuple[bytes, int]:
    h, n = hashlib.sha256(), 0
    while n <= expected_size:
        chunk = fh.read(min(1 << 20, expected_size - n + 1))
        if not chunk:
            break
        h.update(chunk)
        n += len(chunk)
    return h.digest(), n


def _read_verified_file(root: Path, path: Path, expected_sha256: bytes, expected_size: int | None) -> bytes:
    with _open_plain(root, path) as (fh, _size):
        data = fh.read() if expected_size is None else fh.read(expected_size + 1)
    if expected_size is not None and len(data) != expected_size:
        raise StorageIntegrityError(detail={"reason": "stored length differs from the record"})
    if hashlib.sha256(data).digest() != expected_sha256:
        raise StorageIntegrityError(detail={"reason": "stored digest differs from the record"})
    return data


class ObjectStore:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.staging = self.root / "staging"
        self.objects = self.root / "objects"
        self.packages = self.root / "packages"
        for d in (self.root, self.staging, self.objects, self.packages):
            d.mkdir(parents=True, exist_ok=True)
            os.chmod(d, 0o700)

    def writer(self, max_bytes: int) -> StagingWriter:
        return StagingWriter(self, max_bytes)

    def _object_path(self, tenant_id: str, sha_hex: str) -> Path:
        return self.objects / str(tenant_id) / sha_hex[:2] / sha_hex

    def commit(self, tenant_id: str, staged: Staged) -> str:
        sha_hex = staged.sha256.hex()
        dest = self._object_path(tenant_id, sha_hex)
        dest.parent.mkdir(parents=True, exist_ok=True)
        source = staged.path
        if vault_crypt.active() is not None or staged.sealed is not None:
            # SC-06: link a rendering bound to the destination path, never the staging file itself. A sealed
            # staging stream (P18) is decrypted in memory, segment by segment, and re-encrypted for the destination.
            source = staged.path.with_name(staged.path.name + ".enc")
            sdir = os.open(staged.path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                with _open_regular(self.root, staged.path) as raw:
                    plain = staged.sealed.reader(raw) if staged.sealed is not None else raw
                    vault_io.write_object(sdir, source.name, plain, staged.size, dest.relative_to(self.root).parts)
            except BaseException:
                source.unlink(missing_ok=True)  # an interrupted rendering never stays beside the staging file
                raise
            finally:
                os.close(sdir)
        try:
            os.link(source, dest)  # atomic, never overwrites
        except FileExistsError:
            pass  # identical content already stored for this tenant; verified below
        finally:
            staged.path.unlink(missing_ok=True)
            if source != staged.path:
                source.unlink(missing_ok=True)
        dir_fd = os.open(dest.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
        with _open_regular(self.root, dest) as raw:
            os.fchmod(raw.fileno(), 0o400)
        with _open_plain(self.root, dest) as (original, _size):
            digest, size = _hash_bounded(original, staged.size)
            if digest != staged.sha256 or size != staged.size:
                raise StorageIntegrityError(detail={"reason": "stored content differs from staging"})
        return f"obj:{tenant_id}/{sha_hex}"

    def resolve(self, ref: str, tenant_id: str) -> Path:
        m = _REF.match(ref)
        if not m or m.group(1) != str(tenant_id):
            raise StorageIntegrityError("storage reference outside tenant scope")
        return self._object_path(m.group(1), m.group(2))

    def read_verified(self, ref: str, tenant_id: str, expected_sha256: bytes, *, expected_size: int | None = None) -> bytes:
        return _read_verified_file(self.root, self.resolve(ref, tenant_id), expected_sha256, expected_size)

    @contextmanager
    def open_original(self, ref: str, tenant_id: str):
        """Plaintext reader of a committed original (authenticated when encrypted)."""
        with _open_plain(self.root, self.resolve(ref, tenant_id)) as (fh, _size):
            yield fh

    def verify(self, ref: str, tenant_id: str, expected_sha256: bytes, expected_size: int) -> bool:
        try:
            with self.open_original(ref, tenant_id) as fh:
                digest, size = _hash_bounded(fh, expected_size)
        except FileNotFoundError:
            return False
        except StorageIntegrityError as e:
            # SC-06: altered ciphertext is a content mismatch (False), as a digest mismatch is for plaintext.
            # Structural problems (links, special files) still raise, per F04-VLT-01.
            if (e.detail or {}).get("reason") in AUTHENTICATION_FAILURES:
                return False
            raise
        return digest == expected_sha256 and size == expected_size

    # packages ---------------------------------------------------------------
    def put_package(self, tenant_id: str, package_id: str, data: bytes) -> str:
        d = self.packages / str(tenant_id)
        d.mkdir(parents=True, exist_ok=True)
        path = d / f"{package_id}.zip"
        dfd = os.open(d, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            vault_io.write_object(dfd, path.name, io.BytesIO(data), len(data), path.relative_to(self.root).parts,
                                  final_mode=0o400)
        finally:
            os.close(dfd)
        return f"pkg:{tenant_id}/{package_id}.zip"

    def package_path(self, ref: str, tenant_id: str) -> Path:
        m = _PKG.match(ref)
        if not m or m.group(1) != str(tenant_id):
            raise StorageIntegrityError("package reference outside tenant scope")
        return self.packages / m.group(1) / f"{m.group(2)}.zip"

    def read_package_verified(self, ref: str, tenant_id: str, expected_sha256: bytes, expected_size: int) -> bytes:
        return _read_verified_file(self.root, self.package_path(ref, tenant_id), expected_sha256, expected_size)

    def sweep_staging(self, older_than_seconds: int = 3600) -> int:
        """Remove abandoned staging files only (never committed objects)."""
        import time
        removed = 0
        for p in self.staging.glob("*.part"):
            if time.time() - p.stat().st_mtime > older_than_seconds:
                p.unlink(missing_ok=True)
                removed += 1
        return removed
