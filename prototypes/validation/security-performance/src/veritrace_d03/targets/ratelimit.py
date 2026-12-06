"""SC-10 fixture: per-(tenant, actor) token bucket with injected clock and write log."""
LABEL = "D03_CONTROLLED_SYNTHETIC_FIXTURE_NOT_PRODUCT_BEHAVIOUR"


class Limiter:
    def __init__(self, variant, fx):
        self.v = variant
        self.cap = fx["capacity"]
        self.rate = fx["refill_per_second"]
        self.max_body = fx["max_body_bytes"]
        self.buckets = {}
        self.writes = 0

    def _bucket(self, key, now):
        if self.v == "global_bucket":
            key = "global"
        tokens, last = self.buckets.get(key, (float(self.cap), now))
        if self.v != "no_refill":
            tokens = min(self.cap, tokens + (now - last) * self.rate)
        return key, tokens

    def request(self, tenant, actor, now, body_len):
        if body_len > self.max_body:
            return {"status": 413, "write": False}
        if self.v == "write_before_check":
            self.writes += 1
        key, tokens = self._bucket((tenant, actor), now)
        if self.v == "no_limit" or tokens >= 1.0:
            self.buckets[key] = (tokens - 1.0, now)
            if self.v != "write_before_check":
                self.writes += 1
            return {"status": 200, "write": True}
        self.buckets[key] = (tokens, now)
        return {"status": 429, "write": False, "retry_after": round((1.0 - tokens) / self.rate, 6)}

    def handle(self, op, a):
        if op == "sequence":
            self.buckets, self.writes = {}, 0  # each case is an independent trace
            out = [self.request(t, ac, now, bl)["status"] for t, ac, now, bl in a["requests"]]
            return {"statuses": out, "writes": self.writes}
        raise ValueError(op)


def make(variant, fixture):
    return Limiter(variant, fixture)
