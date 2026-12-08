"""Evaluator-side package forging for black-box verifier scenarios.

Starts from a genuine package produced by the candidate and rewrites selected members. When a member changes,
the inventory entry can be re-sealed and the inventory re-signed with an *evaluator-controlled* package key;
the evaluator then supplies its own trust configuration (the verifier's trust is independent by design, so
an evaluator may legitimately decide which package key it trusts). Manifest and checkpoint keys stay the
producer's unless a scenario substitutes evaluator keys deliberately.

Message formats used here:
* manifest: ``ASCII("VERITRACE/MANIFEST/v1") || 0x00 || H_M`` (CRYPTOGRAPHY_RESEARCH.md; D01 oracle).
* package inventory: ``ASCII("VERITRACE-LAB/PACKAGE/v0") || 0x00 || SHA-256(inventory bytes)`` - a laboratory
  format pending P24; it is documented only in the producer's verifier, which is a threat to validity
  (recorded in the black-box report).
"""
from __future__ import annotations

import copy
import hashlib
import io
import json
import zipfile
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

PKG_DOMAIN = b"VERITRACE-LAB/PACKAGE/v0"
MANIFEST_DOMAIN = b"VERITRACE/MANIFEST/v1"
INVENTORY = "veritrace-package.json"
INVENTORY_SIG = "veritrace-package.sig.json"


@dataclass
class EvalKey:
    key_id: str
    sk: Ed25519PrivateKey

    @property
    def pub_hex(self) -> str:
        return self.sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()

    def sign(self, domain: bytes, digest32: bytes) -> str:
        return self.sk.sign(domain + b"\x00" + digest32).hex()


def new_key(gen, purpose: str) -> EvalKey:
    seed = gen.blob(32)
    return EvalKey(f"f05-eval-{purpose.lower()}-ed25519:{gen.token()[:24]}", Ed25519PrivateKey.from_private_bytes(seed))


def read(pkg: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(pkg)) as z:
        return {i.filename: z.read(i.filename) for i in z.infolist()}


def write(members: dict[str, bytes], extra_raw: list[tuple[str, bytes]] | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name in sorted(members):
            zi = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(zi, members[name])
        for name, data in extra_raw or []:
            z.writestr(name, data)
    return buf.getvalue()


def reseal(members: dict[str, bytes], pkg_key: EvalKey | None) -> dict[str, bytes]:
    """Update inventory sha/size for every member, then (optionally) re-sign the inventory with pkg_key."""
    inv = json.loads(members[INVENTORY])
    for comp in inv.get("components", []):
        p = comp["path"]
        if p in members:
            comp["sha256"] = hashlib.sha256(members[p]).hexdigest()
            comp["size"] = len(members[p])
    from veritrace_d01.oracles import jcs as _jcs  # the verifier requires RFC 8785 canonical inventory bytes
    inv_bytes = _jcs.serialize(inv).encode()
    out = dict(members)
    out[INVENTORY] = inv_bytes
    if pkg_key is not None:
        sig = {"algorithm": "Ed25519", "domain": PKG_DOMAIN.decode(), "key_id": pkg_key.key_id,
               "signature_hex": pkg_key.sign(PKG_DOMAIN, hashlib.sha256(inv_bytes).digest())}
        out[INVENTORY_SIG] = json.dumps(sig, indent=2).encode()
    return out


def evaluator_trust(producer_trust: dict, pkg_key: EvalKey, *, extra_keys: list[dict] | None = None) -> dict:
    """Producer trust with the PACKAGE key replaced by the evaluator's package key (same tenant scope)."""
    t = copy.deepcopy(producer_trust)
    scope = t["tenant_scope"]["tenant_id"]
    t["signing_keys"] = [k for k in t["signing_keys"] if k["purpose"] != "PACKAGE"]
    t["signing_keys"].append({"key_id": pkg_key.key_id, "purpose": "PACKAGE", "algorithm": "Ed25519",
                              "public_key_hex": pkg_key.pub_hex, "policy": "F05_EVALUATOR_FIXTURE",
                              "tenant_scope": [scope], "key_state": "ACTIVE"})
    for k in extra_keys or []:
        t["signing_keys"].append(k)
    return t


def key_entry(k: EvalKey, purpose: str, scope: list[str] | None, state: str = "ACTIVE") -> dict:
    e = {"key_id": k.key_id, "purpose": purpose, "algorithm": "Ed25519", "public_key_hex": k.pub_hex,
         "policy": "F05_EVALUATOR_FIXTURE", "key_state": state}
    if scope is not None:
        e["tenant_scope"] = scope
    return e
