"""Independent Ed25519 + key-trust oracle (cryptography / OpenSSL) with RFC 8032 known answers.

Message convention for the fixture contract follows the published Package C engine F prototype:
"VERITRACE/MANIFEST/v1" || 0x00 || H_M. It is a prototype assumption (PD-04/OD-ED-1), not an
approved signature envelope.
"""
from __future__ import annotations

import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

DOMAIN = b"VERITRACE/MANIFEST/v1" + b"\x00"

RFC8032 = [  # RFC 8032 section 7.1 TEST 1 and TEST 2
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
]


def lab_key(seed_material: str) -> Ed25519PrivateKey:
    """Synthetic laboratory key derived from evaluator seed material. Never a production key."""
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"d02-lab-key|" + seed_material.encode()).digest())


def pub_bytes(sk: Ed25519PrivateKey) -> bytes:
    return sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def message(manifest_sha256_hex: str, domain: bytes = DOMAIN) -> bytes:
    return domain + bytes.fromhex(manifest_sha256_hex)


def verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pub) != 32 or len(sig) != 64:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


def expected(*, algorithm: str, sig: bytes | None, key_id: str | None, package_pub: bytes | None,
             trust_store: dict[str, dict], manifest_hex: str) -> dict:
    """Independent restatement of the D02 fixture rules (signature correctness separate from trust)."""
    trusted_by_bytes = {bytes.fromhex(v["pub"]): v for v in trust_store.values()}
    entry = trust_store.get(key_id) if key_id else None
    if entry is not None:
        key, src = bytes.fromhex(entry["pub"]), entry
    elif package_pub is not None:
        key, src = package_pub, trusted_by_bytes.get(package_pub)
    else:
        key, src = None, None
    if key is None:
        trust = "MISSING"
    elif src is None:
        trust = "UNTRUSTED"
    else:
        trust = "VALID" if src["status"] == "ACTIVE" else "UNTRUSTED"
    if key is None or sig is None:
        signature = "MISSING"
    elif algorithm != "ed25519":
        signature = "INDETERMINATE"
    else:
        signature = "VALID" if verify(key, message(manifest_hex), sig) else "INVALID"
    return {"signature": signature, "trust": trust}


def selfcheck() -> list[dict]:
    out = []
    for i, (sk, pk, msg, sig) in enumerate(RFC8032):
        k = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(sk))
        out.append({"name": f"rfc8032-test{i + 1}-pubkey", "ok": pub_bytes(k).hex() == pk})
        out.append({"name": f"rfc8032-test{i + 1}-sign", "ok": k.sign(bytes.fromhex(msg)).hex() == sig})
        out.append({"name": f"rfc8032-test{i + 1}-verify", "ok": verify(bytes.fromhex(pk), bytes.fromhex(msg), bytes.fromhex(sig))})
        bad = bytearray(bytes.fromhex(sig))
        bad[0] ^= 1
        out.append({"name": f"rfc8032-test{i + 1}-reject-modified", "ok": not verify(bytes.fromhex(pk), bytes.fromhex(msg), bytes(bad))})
    return out
