"""Strict SHA-256 digest representation handling.

Canonical basis: CRYPTOGRAPHIC_VERIFICATION_SPECIFICATION.md ("Verify decoded
digest bytes with strict width checking") and CRYPTOGRAPHY_RESEARCH.md
("Digest hex is presentation only"). All comparisons are on 32 binary bytes.
"""

from __future__ import annotations

import hmac
import re

DIGEST_SIZE = 32
_HEX64 = re.compile(r"[0-9a-fA-F]{64}")


class MalformedDigest(ValueError):
    """A digest reference is not exactly 32 bytes / 64 hexadecimal characters."""


def parse_digest(value: bytes | bytearray | memoryview | str) -> bytes:
    """Return 32 binary digest bytes from bytes or a bare 64-character hex string.

    Rejected (MalformedDigest): wrong width, odd/extra characters, surrounding
    whitespace, '0x' prefixes (Registry rendering has its own parser),
    non-hex characters and any other type.
    """
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        if len(raw) != DIGEST_SIZE:
            raise MalformedDigest(f"digest must be {DIGEST_SIZE} bytes, got {len(raw)}")
        return raw
    if isinstance(value, str):
        if _HEX64.fullmatch(value) is None:
            raise MalformedDigest("digest hex must be exactly 64 hexadecimal characters")
        return bytes.fromhex(value)
    raise MalformedDigest(f"unsupported digest type {type(value).__name__}")


def digests_equal(a: bytes, b: bytes) -> bool:
    """Constant-time equality of two already-parsed digests."""
    return len(a) == len(b) == DIGEST_SIZE and hmac.compare_digest(a, b)


def to_hex(digest: bytes) -> str:
    """Lower-case hex presentation (presentation only)."""
    return parse_digest(digest).hex()
