"""SC-07 fixture: signed-statement verifier with a test-only key registry (Ed25519 via cryptography)."""
import hashlib
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

LABEL = "D03_CONTROLLED_SYNTHETIC_FIXTURE_NOT_PRODUCT_BEHAVIOUR"
KID_RE = re.compile(r"^d03-test-[a-z0-9-]{1,40}$")


def message(purpose, digest, signed_at):
    return f"D03-TEST/{purpose}/v1\x00{digest}\x00{signed_at}".encode()


class Verifier:
    def __init__(self, variant, fx):
        self.v = variant
        self.reg = fx["registry"]

    def verify(self, st, artifact_hex, expected_purpose):
        kid = st.get("kid", "")
        if not isinstance(kid, str) or not KID_RE.match(kid):
            return {"verdict": "INVALID", "reason": "KEY_REFERENCE"}
        entry = self.reg.get(kid)
        if entry is None:
            return {"verdict": "INVALID", "reason": "KEY_MISSING"}
        if not entry["trusted"] and self.v != "accept_untrusted":
            return {"verdict": "INVALID", "reason": "KEY_UNTRUSTED"}
        if entry["purpose"] != expected_purpose and self.v != "ignore_purpose":
            return {"verdict": "INVALID", "reason": "PURPOSE"}
        if self.v != "ignore_binding" and hashlib.sha256(bytes.fromhex(artifact_hex)).hexdigest() != st["digest"]:
            return {"verdict": "INVALID", "reason": "BINDING"}
        purpose = st["purpose"] if self.v == "ignore_purpose" else expected_purpose
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(entry["pub"])).verify(
                bytes.fromhex(st["sig"]), message(purpose, st["digest"], st["signed_at"]))
        except (InvalidSignature, ValueError):
            return {"verdict": "INVALID", "reason": "SIGNATURE"}
        rev = entry.get("revoked_at")
        if rev is not None and self.v != "ignore_revocation":
            if not st.get("time_attested"):
                return {"verdict": "INDETERMINATE", "reason": "REVOKED_TIME_UNATTESTED"}
            if st["signed_at"] >= rev:
                return {"verdict": "INVALID", "reason": "REVOKED"}
        return {"verdict": "VALID"}

    def handle(self, op, a):
        if op == "verify":
            return self.verify(a["statement"], a["artifact_hex"], a["purpose"])
        raise ValueError(op)


def make(variant, fixture):
    return Verifier(variant, fixture)
