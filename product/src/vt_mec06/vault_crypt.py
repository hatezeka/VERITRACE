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
custody, rotation, revocation or escrow; losing the file makes every object unreadable. Staging files are
plaintext for the duration of one upload (0600, removed at commit) because the intake hashes the exact bytes
it receives. Objects written before encryption was enabled are read as legacy plaintext and still pass the
callers' digest checks.
"""

from __future__ import annotations

import hashlib
import io
import os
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
        st = os.stat(path)
        if st.st_mode & 0o077:
            raise ValueError("the vault key file must not be readable by group or others (mode 0600)")
        return cls(Path(path).read_bytes())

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


# ---------------------------------------------------------------------- process configuration
_CIPHER: VaultCipher | None = None


def configure(cipher: VaultCipher | None) -> None:
    """Set the process-wide vault cipher (``None`` = laboratory plaintext profile)."""
    global _CIPHER
    _CIPHER = cipher


def active() -> VaultCipher | None:
    return _CIPHER


def status() -> str:
    return STATUS_ENCRYPTED if _CIPHER is not None else STATUS_PLAINTEXT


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
        return fh, os.fstat(fh.fileno()).st_size
    except BaseException:
        fh.close()
        raise
