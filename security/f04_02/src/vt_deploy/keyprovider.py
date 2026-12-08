"""Encryption-at-rest MECHANISM for the vault (SC-06 / SC-07 candidate). PD-04 REMAINS OPEN.

This module contains no policy values. It supplies the mechanism that a PD-04 decision would parameterise:

* ``KeyState`` lifecycle and its enforcement (wrap only with ACTIVE; unwrap with ACTIVE or DECRYPT_ONLY;
  SUSPENDED, REVOKED and DESTROYED refuse both),
* purpose binding (a KEK is usable only for the purpose it was registered for),
* a per-KEK wrap budget that the caller MUST set (no default; the mechanism also enforces the 2**32 ceiling
  for random 96-bit GCM nonces under one key),
* envelope format ``VTE2`` that names the KEK and its version, so keys can rotate and old objects stay readable,
* ``rewrap``: rotate an object's KEK without re-encrypting its content.

Review of the F04 ``EnvelopeCipher`` (VTE1) that motivated VTE2 is in docs/security/F04.02/F04.02_CRYPTO_STORAGE_REVIEW.md.

Format VTE2 (all integers big-endian):
    "VTE2" | alg u8 (1 = AES-256-GCM) | len(kek_id) u16 | kek_id | kek_version u32 |
    wrap_nonce 12 | wrapped_dek 48 | data_nonce 12 | ciphertext||tag
AAD (length-prefixed fields, never ambiguous):
    DEK wrap:  "VERITRACE/VAULT/v2" "DEK"  alg kek_id kek_version tenant_id sha256(plaintext)
    content:   "VERITRACE/VAULT/v2" "DATA" alg tenant_id sha256(plaintext)
The content AAD deliberately excludes the KEK identity so ``rewrap`` leaves the content ciphertext untouched.

``InMemoryTestKeyProvider`` exists for tests only and refuses construction without an explicit acknowledgement.
"""
from __future__ import annotations

import enum
import hashlib
import os
import struct
import threading
from dataclasses import dataclass
from typing import Protocol

MAGIC = b"VTE2"
DOMAIN = b"VERITRACE/VAULT/v2"
ALG_AES256GCM = 1
GCM_RANDOM_NONCE_CEILING = 2 ** 32
PURPOSE_VAULT = "vault-object-kek"


class KeyState(str, enum.Enum):
    PENDING = "PENDING"
    ACTIVE = "ACTIVE"
    DECRYPT_ONLY = "DECRYPT_ONLY"
    SUSPENDED = "SUSPENDED"
    REVOKED = "REVOKED"
    DESTROYED = "DESTROYED"


WRAP_STATES = {KeyState.ACTIVE}
UNWRAP_STATES = {KeyState.ACTIVE, KeyState.DECRYPT_ONLY}
ALLOWED_TRANSITIONS = {
    KeyState.PENDING: {KeyState.ACTIVE, KeyState.DESTROYED},
    KeyState.ACTIVE: {KeyState.DECRYPT_ONLY, KeyState.SUSPENDED, KeyState.REVOKED},
    KeyState.DECRYPT_ONLY: {KeyState.SUSPENDED, KeyState.REVOKED, KeyState.DESTROYED},
    KeyState.SUSPENDED: {KeyState.ACTIVE, KeyState.DECRYPT_ONLY, KeyState.REVOKED},
    KeyState.REVOKED: {KeyState.DESTROYED},
    KeyState.DESTROYED: set(),
}


class KeyRefused(PermissionError):
    """A key operation was refused by state, purpose or budget. Message is safe to log."""


class EnvelopeError(ValueError):
    pass


@dataclass(frozen=True)
class KeyPolicy:
    """Values a PD-04 decision must supply. There are deliberately no defaults."""
    max_wraps_per_kek: int
    decision_reference: str

    def __post_init__(self):
        if not (0 < self.max_wraps_per_kek <= GCM_RANDOM_NONCE_CEILING):
            raise ValueError("max_wraps_per_kek must be in (0, 2**32]")
        if not self.decision_reference.strip():
            raise ValueError("decision_reference is required (the approving PD-04 record)")


@dataclass(frozen=True)
class KeyRef:
    kek_id: str
    version: int


class KeyProvider(Protocol):
    def active(self, purpose: str) -> KeyRef: ...
    def wrap(self, ref: KeyRef, purpose: str, dek: bytes, aad: bytes) -> tuple[bytes, bytes]: ...
    def unwrap(self, ref: KeyRef, purpose: str, nonce: bytes, wrapped: bytes, aad: bytes) -> bytes: ...


class InMemoryTestKeyProvider:
    """TEST ONLY. Keys live in process memory, nothing is persisted, nothing is zeroised."""

    LABEL = "TEST_ONLY_IN_MEMORY_KEY_PROVIDER"

    def __init__(self, policy: KeyPolicy, *, acknowledge_test_only: bool = False):
        if not acknowledge_test_only:
            raise KeyRefused("InMemoryTestKeyProvider is for tests only (acknowledge_test_only=True)")
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        self._AESGCM, self.policy = AESGCM, policy
        self._keys: dict[KeyRef, dict] = {}
        self._lock = threading.Lock()

    def create(self, kek_id: str, version: int, purpose: str = PURPOSE_VAULT) -> KeyRef:
        ref = KeyRef(kek_id, version)
        with self._lock:
            if ref in self._keys:
                raise KeyRefused("KEY_EXISTS")
            self._keys[ref] = {"key": self._AESGCM.generate_key(bit_length=256), "state": KeyState.PENDING,
                               "purpose": purpose, "wraps": 0}
        return ref

    def transition(self, ref: KeyRef, new: KeyState) -> None:
        with self._lock:
            k = self._keys[ref]
            if new not in ALLOWED_TRANSITIONS[k["state"]]:
                raise KeyRefused(f"TRANSITION_REFUSED {k['state'].value}->{new.value}")
            if new == KeyState.ACTIVE:
                for other, o in self._keys.items():
                    if other != ref and o["purpose"] == k["purpose"] and o["state"] == KeyState.ACTIVE:
                        raise KeyRefused("SECOND_ACTIVE_KEY_FOR_PURPOSE")
            k["state"] = new
            if new == KeyState.DESTROYED:
                k["key"] = None

    def state(self, ref: KeyRef) -> KeyState:
        return self._keys[ref]["state"]

    def active(self, purpose: str) -> KeyRef:
        act = [r for r, k in self._keys.items() if k["purpose"] == purpose and k["state"] == KeyState.ACTIVE]
        if len(act) != 1:
            raise KeyRefused("NO_ACTIVE_KEY_FOR_PURPOSE")
        return act[0]

    def _get(self, ref: KeyRef, purpose: str, allowed: set) -> dict:
        k = self._keys.get(ref)
        if k is None:
            raise KeyRefused("UNKNOWN_KEY")
        if k["purpose"] != purpose:
            raise KeyRefused("WRONG_PURPOSE")
        if k["state"] not in allowed:
            raise KeyRefused(f"KEY_STATE_{k['state'].value}")
        return k

    def wrap(self, ref: KeyRef, purpose: str, dek: bytes, aad: bytes) -> tuple[bytes, bytes]:
        with self._lock:
            k = self._get(ref, purpose, WRAP_STATES)
            if k["wraps"] >= self.policy.max_wraps_per_kek:
                raise KeyRefused("WRAP_BUDGET_EXHAUSTED")
            k["wraps"] += 1
            nonce = os.urandom(12)
            return nonce, self._AESGCM(k["key"]).encrypt(nonce, dek, aad)

    def unwrap(self, ref: KeyRef, purpose: str, nonce: bytes, wrapped: bytes, aad: bytes) -> bytes:
        k = self._get(ref, purpose, UNWRAP_STATES)
        return self._AESGCM(k["key"]).decrypt(nonce, wrapped, aad)


def _lp(*parts: bytes) -> bytes:
    return b"".join(struct.pack(">I", len(p)) + p for p in parts)


def _dek_aad(alg: int, ref: KeyRef, tenant_id: str, digest: bytes) -> bytes:
    return _lp(DOMAIN, b"DEK", bytes([alg]), ref.kek_id.encode(), struct.pack(">I", ref.version),
               tenant_id.encode(), digest)


def _data_aad(alg: int, tenant_id: str, digest: bytes) -> bytes:
    return _lp(DOMAIN, b"DATA", bytes([alg]), tenant_id.encode(), digest)


def _header(ref: KeyRef) -> bytes:
    kid = ref.kek_id.encode()
    if not 0 < len(kid) <= 255:
        raise EnvelopeError("KEK_ID_LENGTH")
    return MAGIC + bytes([ALG_AES256GCM]) + struct.pack(">H", len(kid)) + kid + struct.pack(">I", ref.version)


def parse(blob: bytes) -> tuple[KeyRef, bytes, bytes, bytes, bytes]:
    if blob[:4] != MAGIC or len(blob) < 4 + 1 + 2:
        raise EnvelopeError("MALFORMED_ENVELOPE")
    if blob[4] != ALG_AES256GCM:
        raise EnvelopeError("UNSUPPORTED_ALGORITHM")
    (klen,) = struct.unpack(">H", blob[5:7])
    off = 7 + klen
    if klen == 0 or len(blob) < off + 4 + 12 + 48 + 12 + 16:
        raise EnvelopeError("MALFORMED_ENVELOPE")
    kek_id = blob[7:off].decode("utf-8")
    (ver,) = struct.unpack(">I", blob[off:off + 4])
    off += 4
    return (KeyRef(kek_id, ver), blob[off:off + 12], blob[off + 12:off + 60], blob[off + 60:off + 72],
            blob[off + 72:])


def seal(provider: KeyProvider, plaintext: bytes, *, tenant_id: str, purpose: str = PURPOSE_VAULT) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    digest = hashlib.sha256(plaintext).digest()
    ref = provider.active(purpose)
    dek = AESGCM.generate_key(bit_length=256)
    n1, wrapped = provider.wrap(ref, purpose, dek, _dek_aad(ALG_AES256GCM, ref, tenant_id, digest))
    n2 = os.urandom(12)
    ct = AESGCM(dek).encrypt(n2, plaintext, _data_aad(ALG_AES256GCM, tenant_id, digest))
    return _header(ref) + n1 + wrapped + n2 + ct


def open_(provider: KeyProvider, blob: bytes, *, tenant_id: str, sha256_hex: str,
          purpose: str = PURPOSE_VAULT) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    ref, n1, wrapped, n2, ct = parse(blob)
    digest = bytes.fromhex(sha256_hex)
    dek = provider.unwrap(ref, purpose, n1, wrapped, _dek_aad(ALG_AES256GCM, ref, tenant_id, digest))
    pt = AESGCM(dek).decrypt(n2, ct, _data_aad(ALG_AES256GCM, tenant_id, digest))
    if hashlib.sha256(pt).digest() != digest:
        raise EnvelopeError("CONTENT_DIGEST_MISMATCH")
    return pt


def rewrap(provider: KeyProvider, blob: bytes, *, tenant_id: str, sha256_hex: str,
           purpose: str = PURPOSE_VAULT) -> bytes:
    """Re-wrap the object's DEK under the current ACTIVE KEK. Content ciphertext bytes are unchanged."""
    ref, n1, wrapped, n2, ct = parse(blob)
    digest = bytes.fromhex(sha256_hex)
    dek = provider.unwrap(ref, purpose, n1, wrapped, _dek_aad(ALG_AES256GCM, ref, tenant_id, digest))
    new = provider.active(purpose)
    m1, w2 = provider.wrap(new, purpose, dek, _dek_aad(ALG_AES256GCM, new, tenant_id, digest))
    return _header(new) + m1 + w2 + n2 + ct
