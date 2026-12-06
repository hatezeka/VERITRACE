"""SC-02 Identity and Authentication — synthetic credentials and test-only tokens."""
from __future__ import annotations

import base64
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (Ed25519PrivateKey,
                                                               Ed25519PublicKey)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ..framework import Case, ControlHarness, check

T0 = 1_800_000_000  # fixed synthetic epoch seconds
ISS, AUD = "https://issuer.d03.test", "veritrace-d03-fixture"
RFC8032_T1 = {
    "sk": "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    "pk": "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    "sig": ("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555"
            "fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
}


def b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def raw_pub(k: Ed25519PrivateKey) -> str:
    return k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


class Harness(ControlHarness):
    control_id = "SC-02"
    target_module = "veritrace_d03.targets.authn"
    faulty_variants = {
        "no_signature_check": "Accepts tokens without verifying the signature",
        "ignore_expiry": "Ignores token expiry",
        "ignore_audience": "Ignores audience binding",
        "accept_alg_none": "Accepts unsigned alg=none tokens",
        "ignore_revocation": "Ignores revoked principals",
        "session_never_expires": "Sessions never expire",
    }
    product_prerequisites = [
        "Implemented M01 identity provider integration with an approved authentication protocol",
        "Approved session lifetime and revocation policy",
        "Genuine session and audit responses from the integrated product",
    ]
    future_adapter = {"interface": "M01 authentication endpoint (contract not approved)", "status": "NOT_DEFINED"}
    notes = ["Token format D03-TOK-1 is a test-only fixture format and is not a proposed production protocol.",
             "All credentials are synthetic and generated per run; no account is created or accessed."]

    def setup(self, ctx):
        r = ctx.rng("sc02")
        self.issuer = Ed25519PrivateKey.from_private_bytes(r.randbytes(32))
        self.attacker = Ed25519PrivateKey.from_private_bytes(r.randbytes(32))
        self.ttl = 900

    def fixture(self, ctx):
        return {"trusted_keys": {"k1": raw_pub(self.issuer)}, "issuer": ISS, "audience": AUD,
                "revoked_subjects": ["user-revoked"], "session_ttl_seconds": self.ttl}

    def token(self, claims, key=None, header=None, sign=True):
        header = header or {"alg": "EdDSA", "kid": "k1", "typ": "D03-TOK-1"}
        h = b64e(json.dumps(header, sort_keys=True).encode())
        p = b64e(json.dumps(claims, sort_keys=True).encode())
        sig = (key or self.issuer).sign(f"{h}.{p}".encode()) if sign else b""
        return f"{h}.{p}.{b64e(sig)}"

    def cases(self, ctx):
        good = {"iss": ISS, "aud": AUD, "sub": "user-a", "nbf": T0 - 60, "exp": T0 + 600}
        tampered = self.token(good).split(".")
        tampered[1] = b64e(json.dumps({**good, "sub": "user-admin"}, sort_keys=True).encode())
        c = [
            ("valid", self.token(good), T0, "positive"),
            ("missing", "", T0, "negative"),
            ("malformed", "not-a-token", T0, "negative"),
            ("bad-signature", self.token(good, key=self.attacker), T0, "negative"),
            ("tampered-claims", ".".join(tampered), T0, "negative"),
            ("wrong-issuer", self.token({**good, "iss": "https://evil.d03.test"}), T0, "negative"),
            ("wrong-audience", self.token({**good, "aud": "other-service"}), T0, "negative"),
            ("expired", self.token(good), T0 + 600, "boundary"),
            ("expired-long", self.token({**good, "exp": T0 - 1}), T0, "negative"),
            ("not-yet-valid", self.token({**good, "nbf": T0 + 10}), T0, "negative"),
            ("revoked-subject", self.token({**good, "sub": "user-revoked"}), T0, "negative"),
            ("alg-none", self.token(good, header={"alg": "none", "kid": "k1"}, sign=False), T0, "negative"),
            ("unknown-kid", self.token(good, header={"alg": "EdDSA", "kid": "k9"}), T0, "negative"),
            ("just-before-expiry", self.token(good), T0 + 599, "boundary"),
        ]
        out = [Case(f"auth-{n}", "authenticate", {"token": t, "now": now}, cat) for n, t, now, cat in c]
        out += [
            Case("session-fresh", "session", {"issued_at": T0, "now": T0 + 10}, "positive"),
            Case("session-boundary", "session", {"issued_at": T0, "now": T0 + self.ttl - 1}, "boundary"),
            Case("session-expired", "session", {"issued_at": T0, "now": T0 + self.ttl}, "negative"),
        ]
        return out

    # --- independent oracle -------------------------------------------------
    def expected(self, case, ctx):
        if case.op == "session":
            return {"session": case.args["now"] - case.args["issued_at"] < self.ttl}
        return {"session": self._oracle_token(case.args["token"], case.args["now"])}

    def _oracle_token(self, token, now) -> bool:
        parts = token.split(".") if token else []
        if len(parts) != 3:
            return False
        try:
            header, claims, sig = json.loads(b64d(parts[0])), json.loads(b64d(parts[1])), b64d(parts[2])
        except ValueError:
            return False
        if header != {"alg": "EdDSA", "kid": "k1", "typ": "D03-TOK-1"}:
            return False
        try:
            self.issuer.public_key().verify(sig, f"{parts[0]}.{parts[1]}".encode())
        except InvalidSignature:
            return False
        rules = [claims.get("iss") == ISS, claims.get("aud") == AUD,
                 claims.get("nbf", 10**12) <= now < claims.get("exp", -1),
                 claims.get("sub") != "user-revoked"]
        return all(rules)

    def conforms(self, case, expected, observed):
        if not isinstance(observed, dict) or "session" not in observed:
            return False, "no session decision"
        if observed["session"] != expected["session"]:
            return False, "session decision disagrees with oracle"
        if not observed["session"] and not observed.get("reason"):
            return False, "denial without explicit failure reason"
        return True, ""

    def oracle_selfcheck(self, ctx):
        sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(RFC8032_T1["sk"]))
        pk_ok = raw_pub(sk) == RFC8032_T1["pk"]
        sig_ok = sk.sign(b"").hex() == RFC8032_T1["sig"]
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(RFC8032_T1["pk"])).verify(bytes.fromhex(RFC8032_T1["sig"]), b"x")
            neg_ok = False
        except InvalidSignature:
            neg_ok = True
        return [check("rfc8032-test1-public-key", pk_ok), check("rfc8032-test1-signature", sig_ok),
                check("rfc8032-test1-wrong-message-rejected", neg_ok)]
