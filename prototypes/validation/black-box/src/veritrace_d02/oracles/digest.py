"""Independent SHA-256 oracle (hashlib, FIPS 180-4) with published known-answer vectors."""
from __future__ import annotations

import hashlib

# FIPS 180-2 Appendix B / NIST CSRC example values.
KNOWN_ANSWERS = [
    (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
     "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
    (b"a" * 1_000_000, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"),
]


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def selfcheck() -> list[dict]:
    return [{"name": f"sha256-kat-{i}", "ok": sha256_hex(m) == d, "detail": f"len={len(m)}"}
            for i, (m, d) in enumerate(KNOWN_ANSWERS)]
