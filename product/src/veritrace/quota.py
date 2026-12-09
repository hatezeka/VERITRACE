"""General API request quota (SC-10, P35/P37): a bounded token bucket per caller.

The caller key is SHA-256 of the bearer token when one is presented, otherwise the client address, so
anonymous floods and one session's floods are limited separately from everyone else. Login keeps its own
per-identity accounting; health endpoints are not limited. The shared admission database stores a bounded
number of caller buckets and retires a bucket once it has fully refilled.

Laboratory defaults (``api_quota_per_minute``, ``api_quota_burst``) are not an approved service level; CR-11
still has to set the quota, latency envelope and RPO/RTO that BB-18, EXP-12 and SC-10 are judged against.
"""

from __future__ import annotations

import hashlib

from vt_admission.client import AdmissionUnavailable

from .errors import DependencyUnavailable


class ApiQuota:
    def __init__(self, db, admission, per_minute: int, burst: int, *, max_keys: int = 10_000):
        self.db = db
        self.admission = admission
        self.per_minute = per_minute
        self.burst = burst
        self.max_keys = max_keys

    @staticmethod
    def key(authorization: str | None, client: str | None) -> bytes:
        auth = authorization or ""
        if auth[:7].lower() == "bearer " and auth[7:].strip():
            return hashlib.sha256(b"bearer:" + auth[7:].strip().encode()).digest()
        return hashlib.sha256(b"client:" + (client or "-").encode()).digest()

    def take(self, key: bytes) -> float:
        """Consume one request. Returns 0.0 when allowed, else the seconds until one token is available."""
        try:
            with self.db.tx() as tx:
                return self.admission.take_request(tx, key, per_minute=self.per_minute, burst=self.burst,
                                                   max_keys=self.max_keys)
        except AdmissionUnavailable as error:
            raise DependencyUnavailable(detail={"dependency": "shared_api_quota", "reason": error.code}) from error
