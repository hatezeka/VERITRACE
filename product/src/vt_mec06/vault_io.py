"""Safe filesystem primitives for the evidence vault (M08, SC-06 storage side, SC-09, SC-10).

Every path below a vault root is walked one component at a time with ``O_NOFOLLOW`` directory descriptors,
so a symbolic link planted *anywhere* below the root (not only at the final component) is refused. Reads
open only regular files (F04-VLT-01 semantics: ``O_NOFOLLOW | O_NONBLOCK`` then ``S_ISREG``), are bounded
before any byte is read, and re-check the size after reading. Writes create files exclusively with mode
0600, never through a link, enforce the byte bound while streaming, and fsync file and directory.
Publication links staging into a content-addressed name *without overwrite*; if the name already exists the
existing bytes must equal the expected digest, otherwise it is an integrity conflict and nothing changes.

Only the standard library is used. Linux/POSIX semantics are assumed (``dir_fd`` support).
"""

from __future__ import annotations

import errno
import hashlib
import os
import re
import stat
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from . import vault_crypt

_COMPONENT = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_CHUNK = 1 << 20


class VaultError(Exception):
    code = "VAULT_ERROR"

    def __init__(self, reason: str, **detail):
        super().__init__(f"{self.code}:{reason}")
        self.reason = reason
        self.detail = detail


class VaultIntegrityError(VaultError):
    """Bytes, type or path do not match what the vault expects (tamper, link, special file, digest)."""
    code = "VAULT_INTEGRITY"


class VaultBoundExceeded(VaultError):
    code = "VAULT_BOUND_EXCEEDED"


class VaultMissing(VaultError):
    code = "VAULT_MISSING"


class VaultUnavailable(VaultError):
    code = "VAULT_UNAVAILABLE"


def _check_parts(parts: tuple[str, ...]) -> None:
    if not parts:
        raise VaultIntegrityError("EMPTY_PATH")
    for p in parts:
        if p in (".", "..") or not _COMPONENT.match(p):
            raise VaultIntegrityError("UNSAFE_PATH_COMPONENT", component=p[:40])


@contextmanager
def plaintext(fh, parts: tuple[str, ...]):
    """Plaintext view of a raw object handle (SC-06): decrypts and authenticates laboratory-encrypted objects,
    passes legacy plaintext through. Yields ``(reader, plaintext_size)`` and always closes the handle."""
    try:
        reader, size = vault_crypt.open_plain(fh, parts)
    except vault_crypt.VaultCryptoError as e:
        if e.reason == "ENCRYPTION_KEY_UNAVAILABLE":
            raise VaultUnavailable(e.reason) from e
        raise VaultIntegrityError(e.reason) from e
    try:
        yield _Translating(reader), size
    finally:
        reader.close()


class _Translating:
    """Turn authentication failures raised mid-stream into ``VaultIntegrityError``."""

    def __init__(self, reader):
        self._r = reader

    def read(self, n: int = -1) -> bytes:
        try:
            return self._r.read(n)
        except vault_crypt.VaultCryptoError as e:
            raise VaultIntegrityError(e.reason) from e


def write_object(dir_fd: int, name: str, src, size: int, parts: tuple[str, ...], *, final_mode: int | None = None) -> None:
    """Create ``name`` exclusively (0600, no link) holding ``size`` bytes from ``src``: encrypted when a vault
    cipher is configured, verbatim otherwise. fsyncs the file."""
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dir_fd)
    with os.fdopen(fd, "wb") as out:
        cipher = vault_crypt.active()
        if cipher is not None:
            cipher.encrypt_stream(src, out, parts, size)
        else:
            remaining = size
            while remaining:
                chunk = src.read(min(_CHUNK, remaining))
                if not chunk:
                    raise VaultIntegrityError("SOURCE_SHORTER_THAN_DECLARED")
                out.write(chunk)
                remaining -= len(chunk)
        out.flush()
        if final_mode is not None:
            os.fchmod(out.fileno(), final_mode)
        os.fsync(out.fileno())


def open_root(root: Path) -> int:
    """Open the vault root as a directory descriptor. The root itself must not be a symbolic link."""
    try:
        st = os.lstat(root)
    except FileNotFoundError as e:
        raise VaultUnavailable("ROOT_MISSING") from e
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise VaultIntegrityError("ROOT_NOT_A_DIRECTORY")
    return os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)


def _open_dir(dir_fd: int, name: str, *, create: bool) -> int:
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        return os.open(name, flags, dir_fd=dir_fd)
    except FileNotFoundError:
        if not create:
            raise VaultMissing("DIRECTORY_MISSING", component=name)
        try:
            os.mkdir(name, 0o700, dir_fd=dir_fd)
        except FileExistsError:
            pass  # raced with another creator; reopen below with the same checks
        return os.open(name, flags, dir_fd=dir_fd)
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.ENOTDIR):
            raise VaultIntegrityError("LINK_OR_NON_DIRECTORY_IN_PATH", component=name) from e
        raise


def walk_dirs(root_fd: int, parts: tuple[str, ...], *, create: bool = False) -> int:
    """Return a directory descriptor for ``root/parts...`` refusing links at every component."""
    fd = os.dup(root_fd)
    try:
        for p in parts:
            nfd = _open_dir(fd, p, create=create)
            os.close(fd)
            fd = nfd
        return fd
    except BaseException:
        os.close(fd)
        raise


def open_regular_at(dir_fd: int, name: str):
    """F04-VLT-01 read semantics relative to a verified directory descriptor."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=dir_fd)
    except FileNotFoundError as e:
        raise VaultMissing("OBJECT_MISSING") from e
    except OSError as e:
        if e.errno == errno.ELOOP:
            raise VaultIntegrityError("SYMBOLIC_LINK") from e
        raise
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise VaultIntegrityError("NOT_A_REGULAR_FILE")
    os.set_blocking(fd, True)
    return os.fdopen(fd, "rb")


def open_regular(path: Path):
    """F04-VLT-01 contract for a single absolute path (final component only)."""
    path = Path(path)
    dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        return open_regular_at(dfd, path.name)
    finally:
        os.close(dfd)


def read_beneath(root: Path, parts: tuple[str, ...], *, max_bytes: int,
                 expected_sha256: bytes | None = None, expected_size: int | None = None) -> bytes:
    """Bounded, link-refusing read of ``root/parts``. Size is checked before and after reading."""
    data, _status = read_beneath_with_status(root, parts, max_bytes=max_bytes, expected_sha256=expected_sha256,
                                             expected_size=expected_size)
    return data


def read_beneath_with_status(root: Path, parts: tuple[str, ...], *, max_bytes: int,
                             expected_sha256: bytes | None = None,
                             expected_size: int | None = None) -> tuple[bytes, str]:
    """``read_beneath`` plus the stored object's own encryption state, taken from the header of the same
    descriptor that is read (not from the key this process holds)."""
    _check_parts(parts)
    rfd = open_root(root)
    try:
        dfd = walk_dirs(rfd, parts[:-1])
        try:
            raw = open_regular_at(dfd, parts[-1])
            try:
                head = raw.read(len(vault_crypt.MAGIC))
                raw.seek(0)
            except BaseException:
                raw.close()
                raise
            status = vault_crypt.object_status(head)
            with plaintext(raw, parts) as (fh, size):
                if size > max_bytes:
                    raise VaultBoundExceeded("OBJECT_LARGER_THAN_READ_BOUND", size=size, max_bytes=max_bytes)
                if expected_size is not None and size != expected_size:
                    raise VaultIntegrityError("SIZE_MISMATCH", expected=expected_size, observed=size)
                data = fh.read(max_bytes + 1)
        finally:
            os.close(dfd)
    finally:
        os.close(rfd)
    if len(data) > max_bytes:
        raise VaultBoundExceeded("OBJECT_GREW_DURING_READ", max_bytes=max_bytes)
    if expected_size is not None and len(data) != expected_size:
        raise VaultIntegrityError("SIZE_MISMATCH", expected=expected_size, observed=len(data))
    if expected_sha256 is not None and hashlib.sha256(data).digest() != expected_sha256:
        raise VaultIntegrityError("DIGEST_MISMATCH")
    return data, status


def hash_beneath(root: Path, parts: tuple[str, ...]) -> tuple[bytes, int]:
    digest, size, _status = inspect_beneath(root, parts)
    return digest, size


def inspect_beneath(root: Path, parts: tuple[str, ...]) -> tuple[bytes, int, str]:
    """SHA-256, plaintext size and stored encryption state of one object, read through one descriptor.

    PRB-CL-30: the state comes from the object's own header, not from the key this process holds."""
    _check_parts(parts)
    rfd = open_root(root)
    try:
        dfd = walk_dirs(rfd, parts[:-1])
        try:
            raw = open_regular_at(dfd, parts[-1])
            try:
                head = raw.read(len(vault_crypt.MAGIC))
                raw.seek(0)
            except BaseException:
                raw.close()
                raise
            with plaintext(raw, parts) as (fh, _size):
                h, n = hashlib.sha256(), 0
                while chunk := fh.read(_CHUNK):
                    h.update(chunk)
                    n += len(chunk)
                return h.digest(), n, vault_crypt.object_status(head)
        finally:
            os.close(dfd)
    finally:
        os.close(rfd)


@dataclass
class StagedObject:
    staging_parts: tuple[str, ...]
    sha256: bytes
    size: int
    sealed: "vault_crypt.StagingKey | None" = None  # P18: in-memory key of a sealed staging file


class BoundedWriter:
    """Exclusive 0600 staging file below ``root/staging_parts``; byte bound enforced while streaming."""

    def __init__(self, root: Path, staging_parts: tuple[str, ...], *, max_bytes: int, suffix: str = ".part"):
        _check_parts(staging_parts)
        self.root, self.max_bytes = Path(root), max_bytes
        self.name = f"{uuid.uuid4()}{suffix}"
        self.parts = staging_parts + (self.name,)
        rfd = open_root(self.root)
        try:
            self._dfd = walk_dirs(rfd, staging_parts, create=True)
        finally:
            os.close(rfd)
        fd = os.open(self.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                     dir_fd=self._dfd)
        self._fh = os.fdopen(fd, "wb")
        # PRB-CL-24 (P18): with a vault key active, staging holds only a per-upload sealed stream.
        self._sealer = vault_crypt.StagingSealer(self._fh) if vault_crypt.active() is not None else None
        self._h = hashlib.sha256()
        self.size = 0
        self._done = False

    def write(self, chunk: bytes) -> None:
        if self._done:
            raise VaultError("WRITER_CLOSED")
        self.size += len(chunk)
        if self.size > self.max_bytes:
            self.abort()
            raise VaultBoundExceeded("WRITE_BOUND", max_bytes=self.max_bytes)
        self._h.update(chunk)
        (self._sealer or self._fh).write(chunk)

    def finish(self) -> StagedObject:
        key = self._sealer.finish() if self._sealer is not None else None
        self._fh.flush()
        os.fsync(self._fh.fileno())
        self._fh.close()
        os.fsync(self._dfd)
        os.close(self._dfd)
        self._done = True
        return StagedObject(self.parts, self._h.digest(), self.size, key)

    def abort(self) -> None:
        if self._done:
            return
        self._done = True
        if self._sealer is not None:
            self._sealer.discard()
        if not self._fh.closed:
            self._fh.close()
        try:
            os.unlink(self.name, dir_fd=self._dfd)
        except FileNotFoundError:
            pass
        os.close(self._dfd)


def publish_immutable(root: Path, staged: StagedObject, dest_parts: tuple[str, ...]) -> str:
    """Link staging to ``dest_parts`` without overwrite, then verify by read-back.

    Returns ``"CREATED"`` or ``"ALREADY_PRESENT"`` (identical bytes). A different existing object, a link or
    a special file at the destination raises ``VaultIntegrityError`` and the destination is not modified.
    The staging file is removed only after the destination is verified.
    """
    _check_parts(dest_parts)
    rfd = open_root(root)
    try:
        sfd = walk_dirs(rfd, staged.staging_parts[:-1])
        dfd = walk_dirs(rfd, dest_parts[:-1], create=True)
    finally:
        os.close(rfd)
    try:
        src = os.stat(staged.staging_parts[-1], dir_fd=sfd, follow_symlinks=False)
        if not stat.S_ISREG(src.st_mode):
            raise VaultIntegrityError("STAGING_NOT_A_REGULAR_FILE")
        outcome = "CREATED"
        link_name = staged.staging_parts[-1]
        if vault_crypt.active() is not None or staged.sealed is not None:
            # SC-06: publish a rendering bound to the destination path; a sealed staging stream (P18) is decrypted
            # in memory and re-encrypted. The staging file is removed after the destination is verified.
            link_name = staged.staging_parts[-1] + ".enc"
            try:
                with open_regular_at(sfd, staged.staging_parts[-1]) as raw:
                    plain = staged.sealed.reader(raw) if staged.sealed is not None else raw
                    write_object(sfd, link_name, plain, staged.size, dest_parts)
            except BaseException:
                try:
                    os.unlink(link_name, dir_fd=sfd)
                except FileNotFoundError:
                    pass
                raise
        try:
            try:
                os.link(link_name, dest_parts[-1], src_dir_fd=sfd, dst_dir_fd=dfd, follow_symlinks=False)
            except FileExistsError:
                outcome = "ALREADY_PRESENT"
            os.fsync(dfd)
            raw = open_regular_at(dfd, dest_parts[-1])
            if outcome == "CREATED":
                os.fchmod(raw.fileno(), 0o400)
            with plaintext(raw, dest_parts) as (fh, _size):
                h, n = hashlib.sha256(), 0
                while chunk := fh.read(_CHUNK):
                    h.update(chunk)
                    n += len(chunk)
        finally:
            if link_name != staged.staging_parts[-1]:
                try:
                    os.unlink(link_name, dir_fd=sfd)
                except FileNotFoundError:
                    pass
        if h.digest() != staged.sha256 or n != staged.size:
            raise VaultIntegrityError("PUBLISHED_BYTES_DIFFER", outcome=outcome)
        try:
            os.unlink(staged.staging_parts[-1], dir_fd=sfd)
        except FileNotFoundError:
            pass
        os.fsync(sfd)
        return outcome
    finally:
        os.close(sfd)
        os.close(dfd)


def list_regular(root: Path, parts: tuple[str, ...], *, suffix: str = "") -> list[tuple[str, str]]:
    """List entries of a directory below the root as (name, kind) without following links.

    ``kind`` is REGULAR, SYMLINK, DIRECTORY or SPECIAL. Missing directory returns []."""
    rfd = open_root(root)
    try:
        try:
            dfd = walk_dirs(rfd, parts)
        except VaultMissing:
            return []
    finally:
        os.close(rfd)
    out = []
    try:
        for name in sorted(os.listdir(dfd)):
            if suffix and not name.endswith(suffix):
                continue
            st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            kind = ("SYMLINK" if stat.S_ISLNK(st.st_mode) else "REGULAR" if stat.S_ISREG(st.st_mode)
                    else "DIRECTORY" if stat.S_ISDIR(st.st_mode) else "SPECIAL")
            out.append((name, kind))
    finally:
        os.close(dfd)
    return out


def stat_beneath(root: Path, parts: tuple[str, ...]) -> os.stat_result:
    """``lstat`` of an entry below the root (directories walked without following links)."""
    _check_parts(parts)
    rfd = open_root(root)
    try:
        dfd = walk_dirs(rfd, parts[:-1])
    finally:
        os.close(rfd)
    try:
        return os.stat(parts[-1], dir_fd=dfd, follow_symlinks=False)
    finally:
        os.close(dfd)


def rename_beneath(root: Path, src_parts: tuple[str, ...], dst_parts: tuple[str, ...]) -> None:
    """Move a file (never a link target) between two directories below the root; refuses overwrite."""
    _check_parts(src_parts)
    _check_parts(dst_parts)
    rfd = open_root(root)
    try:
        sfd = walk_dirs(rfd, src_parts[:-1])
        dfd = walk_dirs(rfd, dst_parts[:-1], create=True)
    finally:
        os.close(rfd)
    try:
        # link + unlink gives no-overwrite semantics (os.rename would replace an existing destination).
        os.link(src_parts[-1], dst_parts[-1], src_dir_fd=sfd, dst_dir_fd=dfd, follow_symlinks=False)
        os.unlink(src_parts[-1], dir_fd=sfd)
        os.fsync(dfd)
        os.fsync(sfd)
    finally:
        os.close(sfd)
        os.close(dfd)


def unlink_beneath(root: Path, parts: tuple[str, ...]) -> None:
    """Remove one *staging* entry (regular file or planted link) without following it."""
    _check_parts(parts)
    rfd = open_root(root)
    try:
        dfd = walk_dirs(rfd, parts[:-1])
    finally:
        os.close(rfd)
    try:
        os.unlink(parts[-1], dir_fd=dfd)
        os.fsync(dfd)
    except FileNotFoundError:
        pass
    finally:
        os.close(dfd)
