"""Ed25519 signature oracle with a separate key-trust oracle.

Signature mathematics uses the pinned ``cryptography`` library (OpenSSL); D01 does not
implement curve arithmetic. Message construction follows CRYPTOGRAPHY_RESEARCH.md:
``ASCII("VERITRACE/MANIFEST/v1") || 0x00 || H_M`` with H_M a 32-byte digest.

Signature validity and key trust are reported separately and never merged:
``signature``: VALID | INVALID | MISSING ;  ``trust``: VALID | UNTRUSTED | MISSING | INDETERMINATE.
Unresolved decisions preserved: PD-04 key lifecycle, OD-ED-1 small/mixed-order key policy,
policy-time semantics for revocation (historical vs current validity).
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

DOMAIN = b"VERITRACE/MANIFEST/v1"


def signing_message(manifest_digest: bytes, domain: bytes = DOMAIN) -> bytes:
    if len(manifest_digest) != 32:
        raise ValueError("manifest digest must be 32 bytes")
    return domain + b"\x00" + manifest_digest


def test_key(seed_label: str) -> Ed25519PrivateKey:
    """Deterministic *ephemeral test* key derived from a public label. Never use outside fixtures."""
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"D01-TEST-KEY/" + seed_label.encode()).digest())


def public_raw(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def verify_signature(public_key: bytes | None, message: bytes, signature: bytes | None) -> tuple[str, str]:
    if public_key is None:
        return "MISSING", "NO_PUBLIC_KEY"
    if signature is None:
        return "MISSING", "NO_SIGNATURE"
    if len(public_key) != 32:
        return "INVALID", "MALFORMED_PUBLIC_KEY"
    if len(signature) != 64:
        return "INVALID", "MALFORMED_SIGNATURE"
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
    except InvalidSignature:
        return "INVALID", "SIGNATURE_MISMATCH"
    except ValueError:
        return "INVALID", "MALFORMED_PUBLIC_KEY"
    return "VALID", "MATCH"


@dataclass
class TrustStore:
    """Independent trust configuration: key id -> (public key, scopes, revoked_at or None)."""

    keys: dict[str, dict] = field(default_factory=dict)

    def add(self, key_id: str, public_key: bytes, scopes: list[str], revoked_at: str | None = None) -> None:
        self.keys[key_id] = {"publicKey": public_key, "scopes": set(scopes), "revokedAt": revoked_at}

    def resolve(self, key_id: str | None, scope: str, at: str | None) -> tuple[str, str, bytes | None]:
        if key_id is None:
            return "MISSING", "NO_KEY_REFERENCE", None
        rec = self.keys.get(key_id)
        if rec is None:
            return "UNTRUSTED", "UNKNOWN_KEY", None
        if scope not in rec["scopes"]:
            return "UNTRUSTED", "OUT_OF_SCOPE", rec["publicKey"]
        if rec["revokedAt"] is not None:
            if at is None:
                return "INDETERMINATE", "REVOKED_POLICY_TIME_UNKNOWN", rec["publicKey"]
            if at >= rec["revokedAt"]:
                return "UNTRUSTED", "REVOKED", rec["publicKey"]
        return "VALID", "TRUSTED", rec["publicKey"]


def evaluate(case: dict, store: TrustStore, expected_domain: bytes = DOMAIN) -> dict:
    """Oracle verdict for a signature case.

    ``case``: keyId, presentedPublicKey (bytes|None), manifestDigest (bytes), signature (bytes|None),
    domain (bytes, as declared by the envelope), scope, at.
    The verifier fixes the domain it accepts (``expected_domain``); an envelope declaring any other
    domain is a domain-separation mismatch and is rejected before any signature check.
    """
    trust, trust_reason, trusted_key = store.resolve(case.get("keyId"), case["scope"], case.get("at"))
    public_key = case.get("presentedPublicKey")
    if public_key is None:
        public_key = trusted_key
    if case.get("domain", DOMAIN) != expected_domain:
        sig, sig_reason = "INVALID", "DOMAIN_MISMATCH"
    else:
        try:
            message = signing_message(case["manifestDigest"], expected_domain)
            sig, sig_reason = verify_signature(public_key, message, case.get("signature"))
        except ValueError:
            sig, sig_reason = "INVALID", "MALFORMED_DIGEST"
    if trusted_key is not None and public_key != trusted_key and sig == "VALID":
        # a presented key that differs from the trusted key is not the trusted origin
        trust, trust_reason = "UNTRUSTED", "PRESENTED_KEY_NOT_TRUSTED_KEY"
    accept = sig == "VALID" and trust == "VALID"
    return {"signature": sig, "signatureReason": sig_reason, "trust": trust, "trustReason": trust_reason,
            "accepted": accept}


def self_check(wycheproof: dict) -> dict:
    """Signature math against Wycheproof EdDSA vectors (no domain prefix: raw RFC 8032)."""
    counts = {"agree": 0, "disagree": 0, "policyDependent": 0, "policyDependentAccepted": 0}
    disagreements = []
    for group in wycheproof["testGroups"]:
        pk = bytes.fromhex(group["publicKey"]["pk"])
        for t in group["tests"]:
            got, _ = verify_signature(pk, bytes.fromhex(t["msg"]), bytes.fromhex(t["sig"]))
            flags = set(t.get("flags", []))
            if t["result"] == "acceptable" or flags & {"SmallOrderPublicKey", "MixedOrderPublicKey"} and t["result"] != "invalid":
                counts["policyDependent"] += 1
                counts["policyDependentAccepted"] += got == "VALID"
                continue
            want = "VALID" if t["result"] == "valid" else "INVALID"
            if got == want:
                counts["agree"] += 1
            else:
                counts["disagree"] += 1
                disagreements.append({"tcId": t["tcId"], "flags": sorted(flags), "expected": want, "actual": got})
    return {"counts": counts, "disagreements": disagreements[:20]}
