"""M01/M02/M03 isolated-laboratory identity profile.

* Local principals with scrypt password hashes (n=2**15, r=8, p=1).
* Opaque 256-bit bearer tokens; only SHA-256(token) is persisted. Sessions expire and
  can be revoked; suspended/revoked principals, memberships and tenants invalidate
  every request immediately because resolution re-reads current state.
* Failed-login throttling per tenant/username with uniform error responses.

This is the clearly labelled laboratory profile permitted by MEC03 §8 while the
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
from collections import OrderedDict, deque
from dataclasses import dataclass, field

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


@dataclass
class _Throttle:
    """Failed-login limiter (F04-APP-01, F04-APP-02).

    * ``acquire`` counts the attempt as in flight *before* the password is checked, under the same lock
      that reads the failure count. N concurrent attempts can no longer all pass a check that only
      counted completed failures (baseline: 20 of 20 concurrent guesses were evaluated with a limit of 5).
    * State is bounded: expired windows are pruned and at most ``max_keys`` keys are kept. Eviction
      removes the least recently failed key. ``max_keys`` is sized above the number of keys the bounded
      verification rate can create within one window, so a live key is not evicted in practice; the
      remaining limitation is recorded in the F04 report.
    """

    max_keys: int = 65536
    failures: "OrderedDict[bytes, deque[float]]" = field(default_factory=OrderedDict)
    inflight: dict[bytes, int] = field(default_factory=dict)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def _recent(self, key: bytes, now: float, window: float) -> deque | None:
        q = self.failures.get(key)
        if q is None:
            return None
        while q and now - q[0] >= window:
            q.popleft()
        if not q:
            del self.failures[key]
            return None
        return q

    def acquire(self, key: bytes, limit: int, window: float) -> None:
        now = time.monotonic()
        with self.lock:
            q = self._recent(key, now, window)
            if (len(q) if q else 0) + self.inflight.get(key, 0) >= limit:
                raise RateLimited()
            self.inflight[key] = self.inflight.get(key, 0) + 1

    def release(self, key: bytes, *, failed: bool, limit: int, window: float) -> None:
        now = time.monotonic()
        with self.lock:
            n = self.inflight.get(key, 0) - 1
            if n > 0:
                self.inflight[key] = n
            else:
                self.inflight.pop(key, None)
            if not failed:
                self.failures.pop(key, None)
                return
            q = self._recent(key, now, window)
            if q is None:
                q = self.failures[key] = deque(maxlen=max(limit, 1))
            q.append(now)
            self.failures.move_to_end(key)
            while len(self.failures) > self.max_keys:
                self.failures.popitem(last=False)

    def tracked_keys(self) -> int:
        with self.lock:
            return len(self.failures)


class IdentityService:
    def __init__(self, db: Database, *, session_ttl: int, max_failures: int, lockout_seconds: int):
        self.db = db
        self.session_ttl = session_ttl
        self.max_failures = max_failures
        self.lockout_seconds = lockout_seconds
        self._throttle = _Throttle()

    def login(self, tenant_slug: str, username: str, password: str, *, correlation_id: str) -> tuple[str, Principal]:
        key = throttle_key(tenant_slug, username)
        self._throttle.acquire(key, self.max_failures, self.lockout_seconds)
        failed = True
        try:
            with self.db.tx() as t:
                row = t.one("SELECT * FROM vt.auth_login_lookup($1, $2)", tenant_slug, username)
            ok = _bounded_verify(password, row["password_hash"] if row else None)
            active = bool(row) and row["principal_state"] == "ACTIVE" and row["tenant_state"] == "ACTIVE" \
                and row["membership_state"] == "ACTIVE" and bool(row["roles"])
            failed = not (ok and active)
        except BaseException:
            failed = False  # an overload refusal or dependency fault is not evidence of a wrong password
            raise
        finally:
            self._throttle.release(key, failed=failed, limit=self.max_failures, window=self.lockout_seconds)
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
