"""BB-04 fixture targets: Ed25519 signature correctness and key trust (separate dimensions)."""
from __future__ import annotations

import base64

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .common import Base

PREFIX = b"VERITRACE/MANIFEST/v1\x00"


def _b(s):
    if s is None:
        return None
    try:
        return base64.b64decode(s, validate=True)
    except ValueError:
        return b""


def _ok(pub, msg, sig):
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


class Correct(Base):
    TARGET_ID = "bb04-correct"

    def messages(self, hm: bytes):
        return [PREFIX + hm]

    def resolve(self, p, store):
        kid, pkg = p.get("keyId"), _b(p.get("publicKeyB64"))
        if kid and kid in store:
            return bytes.fromhex(store[kid]["pub"]), store[kid]
        if pkg is not None:
            for e in store.values():
                if bytes.fromhex(e["pub"]) == pkg:
                    return pkg, e
            return pkg, None
        return None, None

    def trust_of(self, key, entry, sig_ok):
        if key is None:
            return "MISSING"
        if entry is None:
            return "UNTRUSTED"
        return "VALID" if entry.get("status") == "ACTIVE" else "UNTRUSTED"

    def op_verify_signature(self, p, m):
        store = {k["keyId"]: k for k in ((m.get("trust") or {}).get("trustedKeys") or [])}
        key, entry = self.resolve(p, store)
        sig = _b(p.get("signatureB64"))
        if key is None or sig is None:
            signature = "MISSING"
        elif p.get("algorithm") != "ed25519":
            signature = "INDETERMINATE"
        elif len(sig) != 64 or len(key) != 32:
            signature = "INVALID"
        else:
            hm = bytes.fromhex(p["manifestSha256"])
            signature = "VALID" if any(_ok(key, msg, sig) for msg in self.messages(hm)) else "INVALID"
        return {"signature": signature, "trust": self.trust_of(key, entry, signature == "VALID")}


class SelfSuppliedTrust(Correct):
    """A signature that verifies under the package-supplied key is treated as trusted."""

    def trust_of(self, key, entry, sig_ok):
        if key is not None and sig_ok:
            return "VALID"
        return super().trust_of(key, entry, sig_ok)


class AnyDomain(Correct):
    """Accepts signatures made without (or with another) domain separation prefix."""

    def messages(self, hm):
        return [PREFIX + hm, hm, b"VERITRACE/CUSTODY/v1\x00" + hm]


class CollapsedOutcomes(Correct):
    """Any non-VALID trust is reported as an invalid signature (outcomes not distinguishable)."""

    def op_verify_signature(self, p, m):
        r = super().op_verify_signature(p, m)
        if r["trust"] != "VALID" and r["signature"] == "VALID":
            r["signature"] = "INVALID"
        return r


class KeyIdOnly(Correct):
    """Trusts by key identifier but verifies with the package-supplied key bytes."""

    def resolve(self, p, store):
        kid, pkg = p.get("keyId"), _b(p.get("publicKeyB64"))
        if pkg is not None:
            return pkg, store.get(kid)
        return super().resolve(p, store)


class IgnoresRevocation(Correct):
    """Revoked keys in the evaluator trust store are still treated as trusted."""

    def trust_of(self, key, entry, sig_ok):
        if entry is not None:
            return "VALID"
        return super().trust_of(key, entry, sig_ok)
