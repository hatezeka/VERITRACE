"""Independent expected-outcome oracle for Engine K. Shares no code with veritrace_math or veritrace_c03.

Each function recomputes one cryptographic fact directly from the canonical definitions with
hashlib, rfc8785, json and cryptography:
  * raw:       SHA-256(original bytes) equals the manifest's declared raw digest member.
  * manifest:  SHA-256(RFC 8785 JCS(manifest)) equals the claimed manifest digest.
  * signature: pure Ed25519 over ASCII("VERITRACE/MANIFEST/v1") || 0x00 || H_M.
  * inclusion: RFC 9162 section 2.1.3.2 verification with the VERITRACE leaf (0x00 || H_M).
  * chain:     C_i = SHA-256(C_(i-1) || H_Mi), C_0 = 32 zero bytes, final head vs trusted head.
  * composition of the verifier specification's disposition rule.
"""

from __future__ import annotations

import hashlib
import json

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def jcs_digest(manifest: bytes) -> bytes:
    return hashlib.sha256(rfc8785.dumps(json.loads(manifest.decode("utf-8")))).digest()


def raw_ok(evidence: bytes, manifest: bytes, field: str) -> bool:
    return hashlib.sha256(evidence).hexdigest() == json.loads(manifest.decode("utf-8"))[field]


def manifest_ok(manifest: bytes, claimed_hex: str) -> bool:
    return jcs_digest(manifest).hex() == claimed_hex.lower()


def signature_ok(public_key: bytes, manifest: bytes, sig: bytes) -> bool:
    msg = b"VERITRACE/MANIFEST/v1" + b"\x00" + jcs_digest(manifest)
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


def _node(a: bytes, b: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + a + b).digest()


def inclusion_ok(h_m: bytes, index: int, size: int, proof: list[bytes], root: bytes) -> bool:
    if not 0 <= index < size:
        return False
    fn, sn = index, size - 1
    r = hashlib.sha256(b"\x00" + h_m).digest()
    for p in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = _node(p, r)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            r = _node(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def chain_heads(manifest_digests: list[bytes]) -> list[bytes]:
    heads, c = [], bytes(32)
    for d in manifest_digests:
        c = hashlib.sha256(c + d).digest()
        heads.append(c)
    return heads


def chain_outcome(entries: list[tuple[int, bytes, bytes, bytes]], trusted_head: bytes | None,
                  trusted_length: int | None) -> str:
    """entries: (position, manifest_digest, previous_head, head)."""
    prev = bytes(32)
    for k, (pos, d, p, h) in enumerate(entries, start=1):
        if pos != k or p != prev or hashlib.sha256(p + d).digest() != h:
            return "INVALID"
        prev = h
    if trusted_head is None:
        return "MISSING"
    if trusted_length is not None and trusted_length != len(entries):
        return "INVALID"
    return "VALID" if prev == trusted_head else "INVALID"


def disposition(outcomes: dict[str, str], required: set[str]) -> str:
    req = [outcomes[n] for n in required if n in outcomes]
    if "INVALID" in req:
        return "FAILED_INVALID"
    if "UNTRUSTED" in req:
        return "FAILED_UNTRUSTED"
    applicable = [o for o in req if o != "NOT_APPLICABLE"]
    if not applicable:
        return "INDETERMINATE_NO_APPLICABLE_REQUIRED_CHECK"
    return "VERIFIED_IN_DECLARED_SCOPE" if all(o == "VALID" for o in applicable) else "UNRESOLVED"
