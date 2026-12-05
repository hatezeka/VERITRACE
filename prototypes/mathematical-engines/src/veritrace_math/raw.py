"""Engine A — original evidence integrity: H_E = SHA-256(E).

Canonical basis: CRYPTOGRAPHY_RESEARCH.md "Proposed byte-level contract" and
EVIDENCE_LIFECYCLE_SPECIFICATION.md "Byte and proof contract": hash exact
acquired bytes; no newline, transcoding, whitespace or decompression
normalization. Inputs must be bytes; text is never implicitly encoded.
"""

from __future__ import annotations

import hashlib
import os
from typing import BinaryIO

from .digest import MalformedDigest, digests_equal, parse_digest
from .outcomes import CheckResult, Outcome, Reason, result, valid

DEFAULT_CHUNK = 1 << 20  # 1 MiB


class BoundExceeded(ValueError):
    """Input exceeded the caller-supplied byte bound."""


def _require_bytes(data: object) -> bytes:
    if isinstance(data, str):
        raise TypeError("raw evidence must be bytes; text is never implicitly encoded")
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError(f"raw evidence must be bytes-like, got {type(data).__name__}")
    return bytes(data)


def sha256_bytes(data: bytes | bytearray | memoryview) -> bytes:
    """Return the 32-byte SHA-256 of the exact bytes."""
    return hashlib.sha256(_require_bytes(data)).digest()


def sha256_stream(
    stream: BinaryIO, *, chunk_size: int = DEFAULT_CHUNK, max_bytes: int | None = None
) -> tuple[bytes, int]:
    """Hash a binary stream incrementally. Returns (digest, byte_count).

    Raises BoundExceeded once more than `max_bytes` bytes are read, and
    TypeError if the stream yields text.
    """
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    h = hashlib.sha256()
    total = 0
    while True:
        chunk = stream.read(chunk_size)
        if not chunk:
            break
        if isinstance(chunk, str):
            raise TypeError("stream must be opened in binary mode")
        total += len(chunk)
        if max_bytes is not None and total > max_bytes:
            raise BoundExceeded(f"input exceeds bound of {max_bytes} bytes")
        h.update(chunk)
    return h.digest(), total


def sha256_file(
    path: str | os.PathLike[str], *, chunk_size: int = DEFAULT_CHUNK, max_bytes: int | None = None
) -> tuple[bytes, int]:
    """Hash a file's exact bytes (opened 'rb'). Returns (digest, byte_count)."""
    with open(path, "rb") as fh:
        return sha256_stream(fh, chunk_size=chunk_size, max_bytes=max_bytes)


def _compare(check: str, actual: bytes, size: int, expected: object, expected_size: int | None) -> CheckResult:
    if expected is None:
        return result(check, Outcome.MISSING, Reason.MISSING_REFERENCE,
                      "no expected digest supplied; never reported VALID without a reference",
                      actual_sha256=actual.hex(), size=size)
    try:
        exp = parse_digest(expected)  # type: ignore[arg-type]
    except MalformedDigest as e:
        return result(check, Outcome.INDETERMINATE, Reason.MALFORMED_REFERENCE, str(e),
                      actual_sha256=actual.hex(), size=size)
    if expected_size is not None and expected_size != size:
        return result(check, Outcome.INVALID, Reason.SIZE_MISMATCH,
                      f"size {size} != expected {expected_size}",
                      actual_sha256=actual.hex(), expected_sha256=exp.hex(), size=size)
    if not digests_equal(actual, exp):
        return result(check, Outcome.INVALID, Reason.CONTENT_MISMATCH, "raw SHA-256 differs",
                      actual_sha256=actual.hex(), expected_sha256=exp.hex(), size=size)
    return valid(check, "raw SHA-256 matches", sha256=actual.hex(), size=size)


def verify_bytes(data: bytes, expected_sha256: object, *, expected_size: int | None = None) -> CheckResult:
    """Verify exact bytes against an expected SHA-256 (32 bytes or 64 hex)."""
    raw = _require_bytes(data)
    return _compare("raw_sha256", sha256_bytes(raw), len(raw), expected_sha256, expected_size)


def verify_file(
    path: str | os.PathLike[str],
    expected_sha256: object,
    *,
    expected_size: int | None = None,
    max_bytes: int | None = None,
) -> CheckResult:
    """Verify a file's exact bytes. Missing file -> MISSING; bound -> INDETERMINATE."""
    check = "raw_sha256_file"
    try:
        digest, size = sha256_file(path, max_bytes=max_bytes)
    except FileNotFoundError:
        return result(check, Outcome.MISSING, Reason.MISSING_EVIDENCE, "evidence file not found")
    except BoundExceeded as e:
        return result(check, Outcome.INDETERMINATE, Reason.BOUND_EXCEEDED, str(e))
    return _compare(check, digest, size, expected_sha256, expected_size)
