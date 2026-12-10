"""Laboratory encryption at rest for vault objects (F05 SC-06, CR-09; policy ``LAB_ONLY_NOT_PD04``).

Every object written below the vault root (originals, derived artifacts, packages) is stored as a segmented
AES-256-GCM stream bound to its location. Reads decrypt and authenticate every segment before any byte is
returned to the caller, and the callers still compare SHA-256 and size against the database record.

Format ``VTVAULT1`` (all integers big-endian)::

    magic(8) | key_id(8) | nonce_prefix(8) | plaintext_size(8) | segment_size(4)            header, 36 bytes
    then ceil(size / segment_size) segments (one empty final segment for size 0), each
    AES-256-GCM(key_t, nonce = nonce_prefix || index(4), aad = header || rel_path || index(4) || final(1))

``key_t = HKDF-SHA256(master, info = "VERITRACE/VAULT/v1/" || tenant)``. ``rel_path`` is the object's path
below the root (for example ``objects/<tenant>/<aa>/<sha256>``), so a ciphertext cannot be moved to another
tenant or address, and the final flag stops truncation at a segment boundary.

**Not PD-04.** The master key is one laboratory file (mode 0600) outside the data directory. There is no key
custody, rotation, revocation or escrow; losing the file makes every object unreadable. Objects written before
encryption was enabled are read as legacy plaintext and still pass the callers' digest checks, unless the
store requires encryption (``configure(..., require_encrypted=True)``): then an object without the ``VTVAULT1``
header is refused with ``PLAINTEXT_WHERE_ENCRYPTION_REQUIRED`` (PRB-CL-30), so ciphertext cannot be replaced by
the same bytes in plaintext. The key file must be a regular file of the service user, mode 0600 or stricter,
opened without following a symbolic link (PRB-CL-30).

**Staging (P18, PRB-CL-24).** The destination of an upload is its SHA-256, known only once the last byte has
arrived, so a staging file cannot be bound to its final location. While a vault key is active, every staging
file is sealed with a per-upload random key that exists only in the writing process (``StagingSealer``,
format ``VTSTAGE1``): ``magic(8) | nonce_prefix(8)`` then records ``length(4) | AES-256-GCM(segment)`` with
``aad = magic || nonce_prefix || index(4) || final(1)``. Plaintext is held in memory for at most one segment and
never written to disk; publication decrypts the staging stream and re-encrypts it bound to the destination. If
the process stops, the staging bytes cannot be opened by anyone (the key is gone) and the sweep removes them.
"""

from __future__ import annotations

import errno
import hashlib
import io
import os
import stat
import struct
import threading
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"VTVAULT1"
HEADER = struct.Struct(">8s8s8sQI")
HEADER_SIZE = HEADER.size  # 36
SEGMENT = 1 << 20
TAG = 16
POLICY = "LAB_ONLY_NOT_PD04"
STATUS_ENCRYPTED = "LAB_AES256GCM_NOT_PD04"
STATUS_PLAINTEXT = "NOT_APPLIED_PD04_OPEN"


class VaultCryptoError(Exception):
    """Authentication failed, the header is malformed, or the key is unavailable. ``reason`` is stable."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class VaultCipher:
    def __init__(self, master_key: bytes):
        if len(master_key) != 32:
            raise ValueError("the vault master key must be 32 bytes")
        self._master = master_key
        self.key_id = hashlib.sha256(b"VERITRACE/VAULT/KEY-ID/v1" + master_key).digest()[:8]
        self._keys: dict[str, bytes] = {}
        self._lock = threading.Lock()

    @classmethod
    def from_file(cls, path: Path) -> "VaultCipher":
        """Load the laboratory master key. PRB-CL-30: the file is opened without following a symbolic link and
        checked on the open descriptor: a regular file, owned by the effective user, mode 0600 or stricter."""
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0))
        except OSError as e:
            if e.errno == errno.ELOOP:
                raise ValueError("the vault key file must not be a symbolic link") from None
            raise
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("the vault key file must be a regular file")
            if st.st_uid != os.geteuid():
                raise ValueError("the vault key file must be owned by the user running the service")
            if st.st_mode & 0o177:
                raise ValueError("the vault key file must not be readable by group or others (mode 0600)")
            with os.fdopen(os.dup(fd), "rb") as fh:
                data = fh.read(33)
        finally:
            os.close(fd)
        return cls(data)

    @staticmethod
    def create_key_file(path: Path) -> None:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(os.urandom(32))
            fh.flush()
            os.fsync(fh.fileno())

    def _key(self, tenant: str) -> AESGCM:
        with self._lock:
            k = self._keys.get(tenant)
            if k is None:
                k = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                         info=b"VERITRACE/VAULT/v1/" + tenant.encode()).derive(self._master)
                self._keys[tenant] = k
        return AESGCM(k)

    # ------------------------------------------------------------------ write
    def encrypt_stream(self, src, dst, rel_parts: tuple[str, ...], size: int) -> None:
        """Encrypt exactly ``size`` bytes from ``src`` into ``dst``."""
        tenant, rel = _tenant_of(rel_parts), "/".join(rel_parts).encode()
        header = HEADER.pack(MAGIC, self.key_id, os.urandom(8), size, SEGMENT)
        aead, prefix = self._key(tenant), header[16:24]
        dst.write(header)
        index, remaining = 0, size
        while True:
            chunk = src.read(min(SEGMENT, remaining)) if remaining else b""
            if len(chunk) != min(SEGMENT, remaining):
                raise VaultCryptoError("SOURCE_SHORTER_THAN_DECLARED")
            remaining -= len(chunk)
            final = remaining == 0
            dst.write(aead.encrypt(prefix + struct.pack(">I", index), chunk, _aad(header, rel, index, final)))
            index += 1
            if final:
                break

    def encrypt_bytes(self, data: bytes, rel_parts: tuple[str, ...]) -> bytes:
        out = io.BytesIO()
        self.encrypt_stream(io.BytesIO(data), out, rel_parts, len(data))
        return out.getvalue()

    # ------------------------------------------------------------------ read
    def reader(self, fh, rel_parts: tuple[str, ...]) -> "DecryptingReader":
        return DecryptingReader(self, fh, rel_parts)


def _aad(header: bytes, rel: bytes, index: int, final: bool) -> bytes:
    return header + rel + struct.pack(">IB", index, 1 if final else 0)


def _tenant_of(rel_parts: tuple[str, ...]) -> str:
    if len(rel_parts) < 3:
        raise VaultCryptoError("OBJECT_PATH_WITHOUT_TENANT")
    return rel_parts[1]


class DecryptingReader(io.RawIOBase):
    """Read-only, forward-only plaintext view; each segment is authenticated before it is released."""

    def __init__(self, cipher: VaultCipher, fh, rel_parts: tuple[str, ...]):
        super().__init__()
        self._fh, self._rel = fh, "/".join(rel_parts).encode()
        header = fh.read(HEADER_SIZE)
        if len(header) != HEADER_SIZE:
            raise VaultCryptoError("TRUNCATED_HEADER")
        magic, key_id, prefix, size, segment = HEADER.unpack(header)
        if magic != MAGIC or segment <= 0 or segment > 64 << 20:
            raise VaultCryptoError("MALFORMED_HEADER")
        if key_id != cipher.key_id:
            raise VaultCryptoError("ENCRYPTION_KEY_UNAVAILABLE")
        self._header, self._prefix, self._segment = header, prefix, segment
        self.plaintext_size = size
        self._aead = cipher._key(_tenant_of(rel_parts))
        self._segments = max(1, -(-size // segment))
        self._index, self._buf, self._eof = 0, b"", False

    def readable(self) -> bool:
        return True

    def _next(self) -> None:
        if self._index >= self._segments:
            if self._fh.read(1):
                raise VaultCryptoError("TRAILING_BYTES")
            self._eof = True
            return
        final = self._index == self._segments - 1
        plain_len = self._segment if not final else self.plaintext_size - self._segment * (self._segments - 1)
        ct = self._fh.read(plain_len + TAG)
        if len(ct) != plain_len + TAG:
            raise VaultCryptoError("TRUNCATED_SEGMENT")
        try:
            self._buf += self._aead.decrypt(self._prefix + struct.pack(">I", self._index), ct,
                                            _aad(self._header, self._rel, self._index, final))
        except InvalidTag as e:
            raise VaultCryptoError("AUTHENTICATION_FAILED") from e
        self._index += 1

    def read(self, n: int = -1) -> bytes:
        if n is None or n < 0:
            while not self._eof:
                self._next()
            out, self._buf = self._buf, b""
            return out
        while len(self._buf) < n and not self._eof:
            self._next()
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def readinto(self, b) -> int:
        data = self.read(len(b))
        b[:len(data)] = data
        return len(data)

    def close(self) -> None:
        try:
            self._fh.close()
        finally:
            super().close()


# ---------------------------------------------------------------------- ephemeral staging seal (P18)
STAGE_MAGIC = b"VTSTAGE1"
_LEN = struct.Struct(">I")


class StagingKey:
    """In-memory key of one sealed staging file. Never persisted."""

    __slots__ = ("_aead", "_prefix")

    def __init__(self, key: bytes, prefix: bytes):
        self._aead, self._prefix = AESGCM(key), prefix

    def reader(self, fh) -> "StagingReader":
        return StagingReader(self._aead, self._prefix, fh)


class StagingSealer:
    """Seal a staging stream of unknown length with a fresh per-upload key (see module docstring)."""

    def __init__(self, out):
        key, self._prefix = os.urandom(32), os.urandom(8)
        self._key, self._aead, self._out = StagingKey(key, self._prefix), AESGCM(key), out
        self._buf, self._index, self._closed = bytearray(), 0, False
        out.write(STAGE_MAGIC + self._prefix)

    def write(self, chunk: bytes) -> None:
        self._buf += chunk
        while len(self._buf) > SEGMENT:  # strictly greater: the final record is always emitted by finish()
            self._emit(bytes(self._buf[:SEGMENT]), False)
            del self._buf[:SEGMENT]

    def finish(self) -> StagingKey:
        self._emit(bytes(self._buf), True)
        self._buf.clear()
        self._closed = True
        return self._key

    def discard(self) -> None:
        self._buf.clear()
        self._closed = True

    def _emit(self, data: bytes, final: bool) -> None:
        ct = self._aead.encrypt(self._prefix + struct.pack(">I", self._index), data,
                                _stage_aad(self._prefix, self._index, final))
        self._out.write(_LEN.pack(len(ct)) + ct)
        self._index += 1

    @staticmethod
    def open_with(key: bytes, raw: bytes) -> bytes:
        """Decrypt a whole sealed staging file with ``key`` (diagnostics and tests)."""
        fh = io.BytesIO(raw)
        head = fh.read(16)
        if len(head) != 16 or head[:8] != STAGE_MAGIC:
            raise VaultCryptoError("MALFORMED_HEADER")
        return StagingReader(AESGCM(key), head[8:], io.BytesIO(raw)).read()


def _stage_aad(prefix: bytes, index: int, final: bool) -> bytes:
    return STAGE_MAGIC + prefix + struct.pack(">IB", index, 1 if final else 0)


class StagingReader(io.RawIOBase):
    """Forward-only plaintext view of a sealed staging file; each record is authenticated before release."""

    def __init__(self, aead: AESGCM, prefix: bytes, fh):
        super().__init__()
        head = fh.read(16)
        if len(head) != 16 or head[:8] != STAGE_MAGIC or head[8:] != prefix:
            raise VaultCryptoError("MALFORMED_HEADER")
        self._aead, self._prefix, self._fh = aead, prefix, fh
        self._index, self._buf, self._eof = 0, b"", False

    def readable(self) -> bool:
        return True

    def _next(self) -> None:
        raw = self._fh.read(_LEN.size)
        if len(raw) != _LEN.size:
            raise VaultCryptoError("TRUNCATED_SEGMENT")
        (n,) = _LEN.unpack(raw)
        if n < TAG or n > SEGMENT + TAG:
            raise VaultCryptoError("MALFORMED_HEADER")
        ct = self._fh.read(n)
        if len(ct) != n:
            raise VaultCryptoError("TRUNCATED_SEGMENT")
        nonce = self._prefix + struct.pack(">I", self._index)
        for final in (False, True):
            try:
                plain = self._aead.decrypt(nonce, ct, _stage_aad(self._prefix, self._index, final))
                break
            except InvalidTag:
                plain = None
        if plain is None:
            raise VaultCryptoError("AUTHENTICATION_FAILED")
        self._buf += plain
        self._index += 1
        if final:
            if self._fh.read(1):
                raise VaultCryptoError("TRAILING_BYTES")
            self._eof = True

    def read(self, n: int = -1) -> bytes:
        while (n is None or n < 0 or len(self._buf) < n) and not self._eof:
            self._next()
        if n is None or n < 0:
            out, self._buf = self._buf, b""
        else:
            out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def close(self) -> None:
        try:
            self._fh.close()
        finally:
            super().close()


# ---------------------------------------------------------------------- process configuration
_CIPHER: VaultCipher | None = None
_REQUIRE_ENCRYPTED = False


def configure(cipher: VaultCipher | None, *, require_encrypted: bool = False) -> None:
    """Set the process-wide vault cipher (``None`` = laboratory plaintext profile).

    ``require_encrypted`` (PRB-CL-30) refuses every stored object without the ``VTVAULT1`` header; use it only for
    a store that holds no legacy plaintext objects. It needs a cipher."""
    global _CIPHER, _REQUIRE_ENCRYPTED
    if require_encrypted and cipher is None:
        raise ValueError("requiring encrypted vault objects needs a vault key")
    _CIPHER, _REQUIRE_ENCRYPTED = cipher, bool(require_encrypted)


def encryption_required() -> bool:
    return _REQUIRE_ENCRYPTED


def active() -> VaultCipher | None:
    return _CIPHER


def status() -> str:
    """Encryption applied to objects this process writes. For a stored object use ``object_status``."""
    return STATUS_ENCRYPTED if _CIPHER is not None else STATUS_PLAINTEXT


def object_status(head: bytes) -> str:
    """Encryption state of a stored object from its first bytes (PRB-CL-30), independent of the process key."""
    return STATUS_ENCRYPTED if head[:len(MAGIC)] == MAGIC else STATUS_PLAINTEXT


def open_plain(fh, rel_parts: tuple[str, ...]):
    """Return ``(reader, plaintext_size)`` for a raw object handle: a decrypting reader when the object is
    encrypted, the handle itself for a legacy plaintext object. The handle is closed on failure."""
    try:
        head = fh.read(len(MAGIC))
        fh.seek(0)
        if head == MAGIC:
            if _CIPHER is None:
                raise VaultCryptoError("ENCRYPTION_KEY_UNAVAILABLE")
            r = _CIPHER.reader(fh, rel_parts)
            return r, r.plaintext_size
        if _REQUIRE_ENCRYPTED:
            raise VaultCryptoError("PLAINTEXT_WHERE_ENCRYPTION_REQUIRED")
        return fh, os.fstat(fh.fileno()).st_size
    except BaseException:
        fh.close()
        raise
