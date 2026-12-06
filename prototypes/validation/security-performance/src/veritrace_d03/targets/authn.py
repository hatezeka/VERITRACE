"""SC-02 fixture: test-only token authenticator (format D03-TOK-1, not a production protocol)."""
import base64
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

LABEL = "D03_CONTROLLED_SYNTHETIC_FIXTURE_NOT_PRODUCT_BEHAVIOUR"


def _b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class Authenticator:
    def __init__(self, variant, fx):
        self.v = variant
        self.keys = {k: Ed25519PublicKey.from_public_bytes(bytes.fromhex(h)) for k, h in fx["trusted_keys"].items()}
        self.iss, self.aud = fx["issuer"], fx["audience"]
        self.revoked = set(fx["revoked_subjects"])
        self.ttl = fx["session_ttl_seconds"]

    def _deny(self, reason):
        return {"session": False, "reason": reason}

    def authenticate(self, token, now):
        if not token:
            return self._deny("missing")
        parts = token.split(".")
        if len(parts) != 3:
            return self._deny("malformed")
        try:
            header = json.loads(_b64d(parts[0]))
            claims = json.loads(_b64d(parts[1]))
            sig = _b64d(parts[2])
        except (ValueError, UnicodeDecodeError):
            return self._deny("malformed")
        alg = header.get("alg")
        if alg == "none" and self.v == "accept_alg_none":
            pass
        else:
            if alg != "EdDSA":
                return self._deny("unsupported_alg")
            key = self.keys.get(header.get("kid"))
            if key is None:
                return self._deny("unknown_key")
            if self.v != "no_signature_check":
                try:
                    key.verify(sig, (parts[0] + "." + parts[1]).encode())
                except InvalidSignature:
                    return self._deny("bad_signature")
        if claims.get("iss") != self.iss:
            return self._deny("issuer")
        if self.v != "ignore_audience" and claims.get("aud") != self.aud:
            return self._deny("audience")
        if not isinstance(claims.get("exp"), int) or not isinstance(claims.get("nbf"), int):
            return self._deny("malformed_claims")
        if self.v != "ignore_expiry" and now >= claims["exp"]:
            return self._deny("expired")
        if now < claims["nbf"]:
            return self._deny("not_yet_valid")
        if self.v != "ignore_revocation" and claims.get("sub") in self.revoked:
            return self._deny("revoked")
        return {"session": True, "sub": claims.get("sub"), "issued_at": now}

    def session_valid(self, issued_at, now):
        if self.v == "session_never_expires":
            return {"session": True}
        if now - issued_at >= self.ttl:
            return {"session": False, "reason": "session_expired"}
        return {"session": True}

    def handle(self, op, args):
        if op == "authenticate":
            return self.authenticate(args.get("token"), args["now"])
        if op == "session":
            return self.session_valid(args["issued_at"], args["now"])
        raise ValueError(op)


def make(variant, fixture):
    return Authenticator(variant, fixture)
