"""F04 reusable evidence-vault and archive guards (M08, SC-06 candidate, SC-09).

* ``safe_display_name``: neutralises a submitted original file name for display and headers
  (control, bidirectional and invisible characters; path separators; reserved device names).
* ``inspect_zip``: decides whether an untrusted ZIP may be read *before* any member is decompressed:
  entry count, safe relative names, duplicates (including case-folded and NFC-normalised collisions),
  symbolic-link entries, encryption, declared total size and per-entry compression ratio.
  Nothing is extracted to disk and nothing is executed.
* ``EnvelopeCipher``: an encryption-at-rest INTEGRATION CANDIDATE (AES-256-GCM, per-object data key wrapped
  by a key-encryption key, object identity bound as associated data). It deliberately has no key lifecycle:
  PD-04 (custody, rotation, revocation, escrow) is unapproved, so the KEK is injected by the caller and this
  class must not be wired into the product until that policy exists.
"""
from __future__ import annotations

import os
import re
import stat
import unicodedata
import zipfile
from dataclasses import dataclass

_BAD_CHARS = re.compile("[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff/\\\\]")
_RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}


def safe_display_name(name: str | None, *, fallback: str = "evidence.bin", limit: int = 255) -> str:
    if not name:
        return fallback
    n = _BAD_CHARS.sub("_", unicodedata.normalize("NFC", name)).strip(" .")
    if not n or n in (".", "..") or n.split(".")[0].upper() in _RESERVED:
        return fallback
    return n[:limit]


@dataclass
class ZipVerdict:
    ok: bool
    problems: list[str]
    entries: int = 0
    declared_total: int = 0


_SAFE_MEMBER = re.compile(r"^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$")


def inspect_zip(path: str, *, max_entries: int = 256, max_total: int = 256 << 20, max_ratio: float = 200.0,
                max_entry: int = 64 << 20) -> ZipVerdict:
    problems: list[str] = []
    try:
        zf = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError):
        return ZipVerdict(False, ["NOT_A_ZIP"])
    with zf:
        infos = zf.infolist()
        if len(infos) > max_entries:
            problems.append("TOO_MANY_ENTRIES")
        seen, folded = set(), set()
        total = 0
        for i in infos:
            n = i.filename
            if not _SAFE_MEMBER.match(n) or ".." in n.split("/"):
                problems.append(f"UNSAFE_NAME:{n[:60]!r}")
            if n in seen:
                problems.append(f"DUPLICATE:{n[:60]!r}")
            f = unicodedata.normalize("NFC", n).casefold()
            if f in folded and n not in seen:
                problems.append(f"CASE_OR_NORMALIZATION_COLLISION:{n[:60]!r}")
            seen.add(n)
            folded.add(f)
            if i.flag_bits & 0x1:
                problems.append(f"ENCRYPTED:{n[:60]!r}")
            mode = (i.external_attr >> 16) & 0xFFFF
            if mode and stat.S_ISLNK(mode):
                problems.append(f"SYMLINK_ENTRY:{n[:60]!r}")
            if i.file_size > max_entry:
                problems.append(f"ENTRY_TOO_LARGE:{n[:60]!r}")
            if i.compress_size and i.file_size / i.compress_size > max_ratio:
                problems.append(f"COMPRESSION_RATIO:{n[:60]!r}")
            elif i.compress_size == 0 and i.file_size > 0:
                problems.append(f"COMPRESSION_RATIO:{n[:60]!r}")
            total += i.file_size
        if total > max_total:
            problems.append("TOTAL_TOO_LARGE")
    return ZipVerdict(not problems, problems, len(infos), total)


def read_member_bounded(zf: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes:
    """Read at most the declared size + 1 byte, so a member whose real size differs is detected."""
    with zf.open(info) as fh:
        data = fh.read(info.file_size + 1)
    if len(data) != info.file_size:
        raise ValueError("SIZE_MISMATCH")
    return data


class EnvelopeCipher:
    """INTEGRATION CANDIDATE ONLY (PD-04 open). Format: b"VTE1" | wrapped_dek_nonce(12) | wrapped_dek(48) |
    nonce(12) | ciphertext+tag. AAD = b"VERITRACE/VAULT/v1" | tenant_id | sha256 of the plaintext object."""

    MAGIC = b"VTE1"
    DOMAIN = b"VERITRACE/VAULT/v1"

    def __init__(self, kek: bytes, kek_id: str):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        if len(kek) != 32:
            raise ValueError("KEK must be 32 bytes")
        self._kek, self.kek_id, self._AESGCM = AESGCM(kek), kek_id, AESGCM

    def _aad(self, tenant_id: str, sha256_hex: str) -> bytes:
        return self.DOMAIN + b"|" + tenant_id.encode() + b"|" + bytes.fromhex(sha256_hex)

    def seal(self, plaintext: bytes, *, tenant_id: str, sha256_hex: str) -> bytes:
        dek = self._AESGCM.generate_key(bit_length=256)
        n1, n2 = os.urandom(12), os.urandom(12)
        aad = self._aad(tenant_id, sha256_hex)
        wrapped = self._kek.encrypt(n1, dek, aad + b"|DEK")
        return self.MAGIC + n1 + wrapped + n2 + self._AESGCM(dek).encrypt(n2, plaintext, aad)

    def open(self, blob: bytes, *, tenant_id: str, sha256_hex: str) -> bytes:
        import hashlib
        if blob[:4] != self.MAGIC or len(blob) < 4 + 12 + 48 + 12 + 16:
            raise ValueError("MALFORMED_ENVELOPE")
        n1, wrapped, n2, ct = blob[4:16], blob[16:64], blob[64:76], blob[76:]
        aad = self._aad(tenant_id, sha256_hex)
        dek = self._kek.decrypt(n1, wrapped, aad + b"|DEK")
        pt = self._AESGCM(dek).decrypt(n2, ct, aad)
        if hashlib.sha256(pt).hexdigest() != sha256_hex:
            raise ValueError("CONTENT_DIGEST_MISMATCH")
        return pt
