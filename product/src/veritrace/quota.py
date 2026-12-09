"""General API request quota (SC-10, P35/P37): a bounded token bucket per caller.

The caller key is SHA-256 of the bearer token when one is presented, otherwise the client address, so
anonymous floods and one session's floods are limited separately from everyone else. Login keeps its own
per-identity throttle (``identity._Throttle``); health endpoints are not limited. The bucket table is bounded
(least recently used keys are dropped first) so the limiter itself cannot be used to exhaust memory.

Laboratory defaults (``api_quota_per_minute``, ``api_quota_burst``) are not an approved service level; CR-11
still has to set the quota, latency envelope and RPO/RTO that BB-18, EXP-12 and SC-10 are judged against.
"""

from __future__ import annotations

import hashlib
import threading
import time
from collections import OrderedDict


class ApiQuota:
    def __init__(self, per_minute: int, burst: int, *, max_keys: int = 10_000, clock=time.monotonic):
        self.rate = per_minute / 60.0
        self.burst = float(burst)
        self.max_keys = max_keys
        self.clock = clock
        self._buckets: OrderedDict[bytes, tuple[float, float]] = OrderedDict()
        self._lock = threading.Lock()

    @staticmethod
    def key(authorization: str | None, client: str | None) -> bytes:
        auth = authorization or ""
        if auth[:7].lower() == "bearer " and auth[7:].strip():
            return hashlib.sha256(b"bearer:" + auth[7:].strip().encode()).digest()
        return hashlib.sha256(b"client:" + (client or "-").encode()).digest()

    def take(self, key: bytes) -> float:
        """Consume one request. Returns 0.0 when allowed, else the seconds until one token is available."""
        now = self.clock()
        with self._lock:
            tokens, last = self._buckets.pop(key, (self.burst, now))
            tokens = min(self.burst, tokens + (now - last) * self.rate)
            if tokens >= 1.0:
                tokens -= 1.0
                wait = 0.0
            else:
                wait = (1.0 - tokens) / self.rate if self.rate > 0 else 60.0
            self._buckets[key] = (tokens, now)
            while len(self._buckets) > self.max_keys:
                self._buckets.popitem(last=False)
        return wait

    def __len__(self) -> int:
        return len(self._buckets)
