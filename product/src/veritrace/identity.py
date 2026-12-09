"""M01/M02/M03 isolated-laboratory identity profile.

* Local principals with scrypt password hashes (n=2**15, r=8, p=1).
* Opaque 256-bit bearer tokens; only SHA-256(token) is persisted. Sessions expire and
  can be revoked; suspended/revoked principals, memberships and tenants invalidate
  every request immediately because resolution re-reads current state.
* Failed-login throttling per tenant/username with uniform error responses.

This is the clearly labelled laboratory profile permitted by MEC03 Â§8 while the
production identity-provider decision remains open; interfaces (principal, tenant,
roles, session) match the canonical ENT-PRINCIPAL / ENT-SESSION / ENT-MEMBERSHIP model.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import secrets
import threading
import time
import uuid
from dataclasses import dataclass

from . import audit
from .db.pool import Database
from .errors import RateLimited, Unauthenticated

_SCRYPT = {"n": 2**15, "r": 8, "p": 1, "dklen": 32, "maxmem": 64 * 1024 * 1024}
_DUMMY_HASH = None
TOKEN_PREFIX = "vts_"


def hash_password(password: str) -> str:
    if len(password) < 12:
        raise ValueError("laboratory passwords must be at least 12 characters")
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, **_SCRYPT)
    return "scrypt$%d$%d$%d$%s$%s" % (_SCRYPT["n"], _SCRYPT["r"], _SCRYPT["p"],
                                      base64.b64encode(salt).decode(), base64.b64encode(dk).decode())


def verify_password(password: str, encoded: str | None) -> bool:
    global _DUMMY_HASH
    if encoded is None:  # equalize timing for unknown principals
        if _DUMMY_HASH is None:
            _DUMMY_HASH = hash_password(secrets.token_urlsafe(16))
        encoded, password = _DUMMY_HASH, password + "\x00"
    try:
        scheme, n, r, p, salt_b64, dk_b64 = encoded.split("$")
        if scheme != "scrypt":
            return False
        dk = hashlib.scrypt(password.encode("utf-8"), salt=base64.b64decode(salt_b64), n=int(n), r=int(r),
                            p=int(p), dklen=len(base64.b64decode(dk_b64)), maxmem=_SCRYPT["maxmem"])
        return hmac.compare_digest(dk, base64.b64decode(dk_b64))
    except (ValueError, TypeError):
        return False


def token_digest(token: str) -> bytes:
    return hashlib.sha256(token.encode("ascii", "strict")).digest()


@dataclass(frozen=True)
class Principal:
    principal_id: str
    tenant_id: str
    tenant_slug: str
    username: str
    display_name: str
    roles: tuple[str, ...]
    session_id: str
    expires_at: dt.datetime


# F04-APP-03: each scrypt verification allocates 128*r*n = 32 MiB and runs outside the GIL, so concurrent
# unauthenticated logins scale memory linearly with the request thread pool. Verification is bounded to
# HASH_CONCURRENCY at a time; a caller that cannot obtain a slot within HASH_SLOT_WAIT_SECONDS is refused (429).
HASH_CONCURRENCY = 4
HASH_SLOT_WAIT_SECONDS = 10.0
_HASH_SLOTS = threading.BoundedSemaphore(HASH_CONCURRENCY)


def _bounded_verify(password: str, encoded: str | None) -> bool:
    if not _HASH_SLOTS.acquire(timeout=HASH_SLOT_WAIT_SECONDS):
        raise RateLimited()
    try:
        return verify_password(password, encoded)
    finally:
        _HASH_SLOTS.release()


def throttle_key(tenant_slug: str, username: str) -> bytes:
    """Fixed-size key (32 bytes) whatever the submitted lengths; the pair is length-prefixed, so no
    two distinct (tenant, username) pairs share a key."""
    t, u = tenant_slug.encode("utf-8", "surrogatepass"), username.encode("utf-8", "surrogatepass")
    return hashlib.sha256(len(t).to_bytes(4, "big") + t + u).digest()


class IdentityService:
    def __init__(self, db: Database, *, session_ttl: int, max_failures: int, lockout_seconds: int):
        self.db = db
        self.session_ttl = session_ttl
        self.max_failures = max_failures
        self.lockout_seconds = lockout_seconds

    def login(self, tenant_slug: str, username: str, password: str, *, correlation_id: str) -> tuple[str, Principal]:
        key = throttle_key(tenant_slug, username)
        deadline = time.monotonic() + HASH_SLOT_WAIT_SECONDS
        while True:
            with self.db.tx() as t:
                admitted = t.one("SELECT vt_adm.login_accounting_begin($1, $2, $3) AS admitted",
                                 key, self.max_failures, self.lockout_seconds)["admitted"]
                if admitted is False:
                    raise RateLimited()
                if admitted is True:
                    row = t.one("SELECT * FROM vt.auth_login_lookup($1, $2)", tenant_slug, username)
                    ok = _bounded_verify(password, row["password_hash"] if row else None)
                    active = (bool(row) and row["principal_state"] == "ACTIVE" and row["tenant_state"] == "ACTIVE"
                              and row["membership_state"] == "ACTIVE" and bool(row["roles"]))
                    failed = not (ok and active)
                    t.run("SELECT vt_adm.login_accounting_finish($1, $2, $3)", key, failed, self.lockout_seconds)
                    break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RateLimited()
            time.sleep(min(0.05, remaining))
        if failed:
            tenant_id = row["tenant_id"] if row else None
            with self.db.tx(tenant_id=tenant_id) as t:
                audit.append(t, tenant_id=tenant_id, principal_id=row["principal_id"] if row else None,
                             action="auth.login", resource_type="principal", resource_id=None, outcome="DENIED",
                             correlation_id=correlation_id,
                             detail={"reason": "invalid_credentials_or_inactive"})
            raise Unauthenticated("Invalid credentials.")
        token = TOKEN_PREFIX + secrets.token_urlsafe(32)
        session_id = str(uuid.uuid4())
        expires = dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=self.session_ttl)
        with self.db.tenant_tx(row["tenant_id"]) as t:
            t.run("INSERT INTO vt.session (session_id, tenant_id, principal_id, token_sha256, expires_at) "
                  "VALUES ($1, $2, $3, $4, $5)", session_id, row["tenant_id"], row["principal_id"],
                  token_digest(token), expires)
            audit.append(t, tenant_id=row["tenant_id"], principal_id=row["principal_id"], action="auth.login",
                         resource_type="session", resource_id=session_id, outcome="SUCCESS",
                         correlation_id=correlation_id, detail={})
        return token, self.resolve(token)

    def resolve(self, token: str | None) -> Principal:
        if not token or not token.startswith(TOKEN_PREFIX) or len(token) > 128:
            raise Unauthenticated()
        try:
            digest = token_digest(token)
        except UnicodeEncodeError as e:
            raise Unauthenticated() from e
        with self.db.tx() as t:
            row = t.one("SELECT * FROM vt.auth_session_resolve($1)", digest)
        now = dt.datetime.now(dt.timezone.utc)
        if (row is None or row["revoked_at"] is not None or row["expires_at"] <= now
                or row["principal_state"] != "ACTIVE" or row["membership_state"] != "ACTIVE"
                or row["tenant_state"] != "ACTIVE" or not row["roles"]):
            raise Unauthenticated()
        return Principal(principal_id=row["principal_id"], tenant_id=row["tenant_id"], tenant_slug=row["tenant_slug"],
                         username=row["username"], display_name=row["display_name"], roles=tuple(row["roles"]),
                         session_id=row["session_id"], expires_at=row["expires_at"])

    def logout(self, principal: Principal, *, correlation_id: str) -> None:
        with self.db.tenant_tx(principal.tenant_id) as t:
            t.run("UPDATE vt.session SET revoked_at = now(), revoked_reason = 'LOGOUT' "
                  "WHERE session_id = $1 AND revoked_at IS NULL", principal.session_id)
            audit.append(t, tenant_id=principal.tenant_id, principal_id=principal.principal_id,
                         action="auth.logout", resource_type="session", resource_id=principal.session_id,
                         outcome="SUCCESS", correlation_id=correlation_id, detail={})
