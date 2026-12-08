"""Laboratory signing keys (explicitly scoped; does NOT satisfy PD-04).

One Ed25519 key per purpose (MANIFEST, CHECKPOINT, PACKAGE), each a 32-byte seed in
``<data_dir>/keys/lab-<purpose>.ed25519`` (mode 0600), generated locally, never
committed, never logged, and never exported except as public keys. Production key
custody, rotation, revocation and trust distribution remain open under PD-04.

Signing messages are domain separated:
* MANIFEST:   b"VERITRACE/MANIFEST/v1" 0x00 H_M           (canonical, Engine F)
* CHECKPOINT: b"VERITRACE-LAB/CHECKPOINT/v0" 0x00 SHA-256(JCS(checkpoint))  (lab-local, P17 open)
* PACKAGE:    b"VERITRACE-LAB/PACKAGE/v0" 0x00 SHA-256(inventory bytes)    (lab-local, P24 open)
"""

from __future__ import annotations

import hashlib
import os
import secrets
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from veritrace_math import signature as engine_f
from veritrace_math.outcomes import Outcome

PURPOSES = ("MANIFEST", "CHECKPOINT", "PACKAGE")
CHECKPOINT_DOMAIN = b"VERITRACE-LAB/CHECKPOINT/v0"
PACKAGE_DOMAIN = b"VERITRACE-LAB/PACKAGE/v0"
POLICY = "LAB_ONLY_NOT_PD04"


def domain_message(domain: bytes, payload: bytes) -> bytes:
    return domain + b"\x00" + hashlib.sha256(payload).digest()


@dataclass(frozen=True)
class LabKey:
    purpose: str
    key_id: str
    public_key: bytes
    _private: Ed25519PrivateKey

    def sign(self, message: bytes) -> bytes:
        return self._private.sign(message)


class KeyNotProvisioned(RuntimeError):
    pass


def _path(data_dir: Path, purpose: str) -> Path:
    return Path(data_dir) / "keys" / f"lab-{purpose.lower()}.ed25519"


def init_keys(data_dir: Path) -> list[str]:
    created = []
    kdir = Path(data_dir) / "keys"
    kdir.mkdir(parents=True, exist_ok=True)
    os.chmod(kdir, 0o700)
    for purpose in PURPOSES:
        p = _path(data_dir, purpose)
        if p.exists():
            continue
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(secrets.token_bytes(32))
        created.append(purpose)
    return created


def load_key(data_dir: Path, purpose: str) -> LabKey:
    p = _path(data_dir, purpose)
    if not p.exists():
        raise KeyNotProvisioned(f"laboratory {purpose} key not provisioned")
    if p.stat().st_mode & 0o077:
        raise KeyNotProvisioned(f"laboratory {purpose} key file permissions are too broad")
    seed = p.read_bytes()
    if len(seed) != 32:
        raise KeyNotProvisioned("malformed key file")
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    key_id = f"lab-{purpose.lower()}-ed25519:{hashlib.sha256(pub).hexdigest()[:24]}"
    return LabKey(purpose, key_id, pub, priv)


class Keyring:
    def __init__(self, data_dir: Path):
        self.data_dir = Path(data_dir)

    def get(self, purpose: str) -> LabKey:
        return load_key(self.data_dir, purpose)

    def available(self) -> bool:
        try:
            for p in PURPOSES:
                load_key(self.data_dir, p)
            return True
        except KeyNotProvisioned:
            return False

    def sign_manifest(self, manifest_sha256: bytes) -> tuple[str, bytes]:
        key = self.get("MANIFEST")
        sig = key.sign(engine_f.manifest_signing_message(manifest_sha256))
        check = engine_f.verify_manifest_signature(key.public_key, manifest_sha256, sig)
        if check.outcome is not Outcome.VALID:  # defensive self-verification through Engine F
            raise RuntimeError("manifest signature self-verification failed")
        return key.key_id, sig

    def sign_domain(self, purpose: str, domain: bytes, payload: bytes) -> tuple[str, bytes]:
        key = self.get(purpose)
        return key.key_id, key.sign(domain_message(domain, payload))

    def require_registered(self, t, purpose: str) -> None:
        """MEC05: before a laboratory signing operation, the signing key must be registered in vt.keyref with the
        same public key and purpose and be ACTIVE (closes the MEC04.01 producer key-state finding). PD-04 policy
        (validity periods, trusted signing time) is not decided here."""
        key = self.get(purpose)
        row = t.one("SELECT state, purpose, public_key FROM vt.keyref WHERE key_id = $1", key.key_id)
        if row is None or row["state"] != "ACTIVE" or row["purpose"] != purpose or \
                bytes(row["public_key"]) != key.public_key:
            raise KeyNotProvisioned(f"laboratory {purpose} key is not registered ACTIVE for this purpose in vt.keyref")

    def register(self, t) -> None:
        """Record public keys in ENT-KEYREF (idempotent)."""
        for purpose in PURPOSES:
            key = self.get(purpose)
            t.run("INSERT INTO vt.keyref (key_id, algorithm, public_key, purpose, policy) "
                  "VALUES ($1, 'Ed25519', $2, $3, $4) ON CONFLICT (key_id) DO NOTHING",
                  key.key_id, key.public_key, purpose, POLICY)

    def public_trust_entries(self) -> list[dict]:
        return [{"key_id": self.get(p).key_id, "purpose": p, "algorithm": "Ed25519",
                 "public_key_hex": self.get(p).public_key.hex(), "policy": POLICY} for p in PURPOSES]
