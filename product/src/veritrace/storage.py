"""Exact-byte, tenant-scoped, content-addressed object store (M08 laboratory vault).

Original bytes are streamed to a private staging file while SHA-256 is computed
(Engine A semantics: no normalization), fsynced, atomically linked into
``objects/<tenant>/<aa>/<sha256>`` without overwrite, and read back and re-hashed before
the caller may commit metadata. Objects are never modified or deleted by the product.

Encryption at rest is NOT implemented in this laboratory profile (recorded limitation;
ENT-VAULT encryption and key handling remain Track B obligations).
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
import uuid
from dataclasses import dataclass
from pathlib import Path

from .errors import PayloadTooLarge, VeritraceError

_REF = re.compile(r"^obj:([0-9a-f-]{36})/([0-9a-f]{64})$")
_PKG = re.compile(r"^pkg:([0-9a-f-]{36})/([0-9a-f-]{36})\.zip$")


class StorageIntegrityError(VeritraceError):
    status, code, public_message = 500, "STORAGE_INTEGRITY", "Stored bytes failed integrity verification."


@dataclass
class Staged:
    path: Path
    sha256: bytes
    size: int


class StagingWriter:
    """Incremental writer for one upload; enforces the byte bound while streaming."""

    def __init__(self, store: "ObjectStore", max_bytes: int):
        self.store = store
        self.max_bytes = max_bytes
        self.path = store.staging / f"{uuid.uuid4()}.part"
        # F04-VLT-02: created exclusively with mode 0600 (no umask window, never through a symlink).
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        self._fh = os.fdopen(fd, "wb")
        self._h = hashlib.sha256()
        self.size = 0

    def write(self, chunk: bytes) -> None:
        self.size += len(chunk)
        if self.size > self.max_bytes:
            self.abort()
            raise PayloadTooLarge(detail={"max_bytes": self.max_bytes})
        self._h.update(chunk)
        self._fh.write(chunk)

    def finish(self) -> Staged:
        self._fh.flush()
        os.fsync(self._fh.fileno())
        self._fh.close()
        return Staged(self.path, self._h.digest(), self.size)

    def abort(self) -> None:
        if not self._fh.closed:
            self._fh.close()
        self.path.unlink(missing_ok=True)


def _open_regular(path: Path):
    """F04-VLT-01: open a vault object for reading without following a symbolic link at the final path
    component, and only if it is a regular file. A planted link or special file is an integrity failure.
    O_NONBLOCK keeps a planted FIFO from blocking the open (it has no effect on regular files) and is
    cleared once the descriptor is known to be a regular file."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError as e:
        if e.errno == getattr(os, "ELOOP", 40):
            raise StorageIntegrityError(detail={"reason": "symbolic link"}) from e
        raise
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise StorageIntegrityError(detail={"reason": "not a regular file"})
    os.set_blocking(fd, True)
    return os.fdopen(fd, "rb")


def _hash_bounded(fh, expected_size: int) -> tuple[bytes, int]:
    h, n = hashlib.sha256(), 0
    while n <= expected_size:
        chunk = fh.read(min(1 << 20, expected_size - n + 1))
        if not chunk:
            break
        h.update(chunk)
        n += len(chunk)
    return h.digest(), n


def _read_verified_file(path: Path, expected_sha256: bytes, expected_size: int | None) -> bytes:
    with _open_regular(path) as fh:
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
        try:
            os.link(staged.path, dest)  # atomic, never overwrites
        except FileExistsError:
            pass  # identical content already stored for this tenant; verified below
        staged.path.unlink(missing_ok=True)
        dir_fd = os.open(dest.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
        with _open_regular(dest) as original:
            digest, size = _hash_bounded(original, staged.size)
            if digest != staged.sha256 or size != staged.size:
                raise StorageIntegrityError(detail={"reason": "stored content differs from staging"})
            os.fchmod(original.fileno(), 0o400)
        return f"obj:{tenant_id}/{sha_hex}"

    def resolve(self, ref: str, tenant_id: str) -> Path:
        m = _REF.match(ref)
        if not m or m.group(1) != str(tenant_id):
            raise StorageIntegrityError("storage reference outside tenant scope")
        return self._object_path(m.group(1), m.group(2))

    def read_verified(self, ref: str, tenant_id: str, expected_sha256: bytes, *, expected_size: int | None = None) -> bytes:
        return _read_verified_file(self.resolve(ref, tenant_id), expected_sha256, expected_size)

    def verify(self, ref: str, tenant_id: str, expected_sha256: bytes, expected_size: int) -> bool:
        path = self.resolve(ref, tenant_id)
        try:
            with _open_regular(path) as fh:
                digest, size = _hash_bounded(fh, expected_size)
        except FileNotFoundError:
            return False
        return digest == expected_sha256 and size == expected_size

    # packages ---------------------------------------------------------------
    def put_package(self, tenant_id: str, package_id: str, data: bytes) -> str:
        d = self.packages / str(tenant_id)
        d.mkdir(parents=True, exist_ok=True)
        path = d / f"{package_id}.zip"
        with open(path, "xb") as fh:
            fh.write(data)
            fh.flush()
            os.fchmod(fh.fileno(), 0o400)
            os.fsync(fh.fileno())
        return f"pkg:{tenant_id}/{package_id}.zip"

    def package_path(self, ref: str, tenant_id: str) -> Path:
        m = _PKG.match(ref)
        if not m or m.group(1) != str(tenant_id):
            raise StorageIntegrityError("package reference outside tenant scope")
        return self.packages / m.group(1) / f"{m.group(2)}.zip"

    def read_package_verified(self, ref: str, tenant_id: str, expected_sha256: bytes, expected_size: int) -> bytes:
        return _read_verified_file(self.package_path(ref, tenant_id), expected_sha256, expected_size)

    def sweep_staging(self, older_than_seconds: int = 3600) -> int:
        """Remove abandoned staging files only (never committed objects)."""
        import time
        removed = 0
        for p in self.staging.glob("*.part"):
            if time.time() - p.stat().st_mtime > older_than_seconds:
                p.unlink(missing_ok=True)
                removed += 1
        return removed
