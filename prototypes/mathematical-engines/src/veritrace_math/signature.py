"""Engine F — Ed25519 manifest-signature primitive (mathematical check only).

Canonical basis: EVIDENCE_LIFECYCLE_SPECIFICATION.md "Byte and proof contract"
and CRYPTOGRAPHY_RESEARCH.md:

    Pure Ed25519 signs the concatenation of the ASCII domain
    `VERITRACE/MANIFEST/v1`, byte 0x00, and the 32-byte binary H_M.

Implemented: construction of that exact message and pure-Ed25519 sign/verify
through `cryptography` (OpenSSL backend). Signing exists only for synthetic,
disposable test keys.

NOT implemented, and deliberately left open (PD-04): detached envelope format,
key identifiers, key distribution, trust anchors, tenant key ownership,
rotation, revocation and historical validity. `signer_trust` therefore always
returns INDETERMINATE / CONTRACT_UNRESOLVED. A VALID signature result means
only that the signature verifies under the supplied public key bytes.

F01 correction (F01-CRY-01, docs/cloud/package-f/f01/F01_DISCREPANCY_REGISTER.json).
The `cryptography` OpenSSL backend observed by F01 (cryptography 50.0.1, OpenSSL 4.0.2)
accepts public keys whose encoding RFC 8032 section 5.1.3 says must fail to decode:
y >= p, and x = 0 with the sign bit set. With such a key an all-zero S verifies
arbitrary messages. Engine F now applies the RFC 8032 decoding rules to the public
key and to R *before* OpenSSL, and rejects S >= L explicitly (RFC 8032 5.1.7 step 1;
OpenSSL already rejected it). These are conformance rules, not key policy:
small-order and mixed-order keys that decode canonically are still decided by
OD-ED-1 / PD-04 and are NOT rejected here (see f01 `ed25519_ref` policy options).
"""

from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .digest import MalformedDigest, parse_digest
from .outcomes import CheckResult, Outcome, Reason, result, valid

MANIFEST_DOMAIN = b"VERITRACE/MANIFEST/v1"
DOMAIN_SEPARATOR = b"\x00"
PUBLIC_KEY_SIZE = 32
SIGNATURE_SIZE = 64
SEED_SIZE = 32
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493


def is_canonical_point_encoding(encoded: bytes) -> bool:
    """RFC 8032 5.1.3: y < p, and x = 0 (y = 1 or y = p - 1) must carry sign bit 0.

    A pure integer check on the 32 bytes; whether the point is on the curve is left
    to the verifier.
    """
    if not isinstance(encoded, (bytes, bytearray)) or len(encoded) != PUBLIC_KEY_SIZE:
        return False
    v = int.from_bytes(bytes(encoded), "little")
    sign, y = v >> 255, v & ((1 << 255) - 1)
    if y >= _P:
        return False
    if sign and y in (1, _P - 1):
        return False
    return True


def manifest_signing_message(manifest_digest: bytes | str) -> bytes:
    """ASCII("VERITRACE/MANIFEST/v1") || 0x00 || H_M (binary, 32 bytes) = 54 bytes."""
    return MANIFEST_DOMAIN + DOMAIN_SEPARATOR + parse_digest(manifest_digest)


def sign_manifest_digest_for_testing(seed: bytes, manifest_digest: bytes | str) -> bytes:
    """Sign with a SYNTHETIC 32-byte seed. Not a key-management API."""
    if not isinstance(seed, bytes) or len(seed) != SEED_SIZE:
        raise ValueError("seed must be 32 bytes")
    return Ed25519PrivateKey.from_private_bytes(seed).sign(manifest_signing_message(manifest_digest))


def public_key_from_seed(seed: bytes) -> bytes:
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def verify_ed25519(public_key: bytes, message: bytes, signature: bytes) -> CheckResult:
    """Generic pure-Ed25519 verification with strict length decoding first."""
    check = "ed25519_signature"
    if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != PUBLIC_KEY_SIZE:
        return result(check, Outcome.INDETERMINATE, Reason.MALFORMED_REFERENCE,
                      f"public key must be {PUBLIC_KEY_SIZE} bytes")
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != SIGNATURE_SIZE:
        return result(check, Outcome.INDETERMINATE, Reason.MALFORMED_INPUT,
                      f"signature must be {SIGNATURE_SIZE} bytes")
    if not is_canonical_point_encoding(public_key):
        return result(check, Outcome.INDETERMINATE, Reason.MALFORMED_REFERENCE,
                      "public key is not a canonical RFC 8032 point encoding")
    if not is_canonical_point_encoding(bytes(signature[:32])):
        return result(check, Outcome.INVALID, Reason.INVALID_SIGNATURE,
                      "signature R is not a canonical RFC 8032 point encoding")
    if int.from_bytes(bytes(signature[32:]), "little") >= _L:
        return result(check, Outcome.INVALID, Reason.INVALID_SIGNATURE, "signature S is not reduced modulo L")
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes(public_key))
    except ValueError as e:
        return result(check, Outcome.INDETERMINATE, Reason.MALFORMED_REFERENCE, f"public key rejected: {e}")
    try:
        key.verify(bytes(signature), bytes(message))
    except InvalidSignature:
        return result(check, Outcome.INVALID, Reason.INVALID_SIGNATURE, "signature does not verify")
    return valid(check, "signature verifies under the supplied public key; signer trust not evaluated")


def verify_manifest_signature(public_key: bytes, manifest_digest: bytes | str, signature: bytes) -> CheckResult:
    """Verify Ed25519 over the canonical VERITRACE manifest signing message."""
    try:
        message = manifest_signing_message(manifest_digest)
    except MalformedDigest as e:
        return result("ed25519_signature", Outcome.INDETERMINATE, Reason.MALFORMED_INPUT, f"manifest digest: {e}")
    return verify_ed25519(public_key, message, signature)


def signer_trust(_public_key: bytes) -> CheckResult:
    """Trust evaluation is out of scope until PD-04 closes."""
    return result("ed25519_signer_trust", Outcome.INDETERMINATE, Reason.CONTRACT_UNRESOLVED,
                  "PD-04 key distribution, trust, rotation and revocation policy unresolved")
