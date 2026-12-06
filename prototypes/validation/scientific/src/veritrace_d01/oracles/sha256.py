"""SHA-256 integrity oracle.

The digest primitive is the platform's hashlib (OpenSSL); D01 does not reimplement it.
Its independence from a system under test comes from (a) FIPS 180-2 known-answer vectors
checked before use and (b) expected digests fixed at fixture-generation time and sealed
away from the system under test.
"""
from __future__ import annotations

import hashlib

# FIPS 180-2 Appendix B examples (SHA-256) and the empty message.
FIPS_KATS: tuple[tuple[str, bytes, str], ...] = (
    ("empty", b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    ("abc", b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    ("448-bit", b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
     "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
    ("million-a", b"a" * 1_000_000, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"),
)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def expected_verdict(original_digest: str, presented: bytes) -> str:
    """Integrity only: VALID iff the presented bytes hash to the recorded original digest."""
    return "VALID" if digest(presented) == original_digest else "INVALID"


def self_check() -> list[dict]:
    out = []
    for name, msg, want in FIPS_KATS:
        got = digest(msg)
        out.append({"vector": f"FIPS180-2/{name}", "expected": want, "actual": got, "pass": got == want})
    return out
