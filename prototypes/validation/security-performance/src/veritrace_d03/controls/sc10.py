"""SC-10 Rate Limiting — deterministic token-bucket fixture with an exact rational oracle.

The capacity and refill values are LABORATORY FIXTURE VALUES, not production thresholds
(no canonical quota exists; NFR-03/04/06 are THRESHOLD_PENDING_VALIDATION).
"""
from __future__ import annotations

from fractions import Fraction

from ..framework import Case, ControlHarness, check

LAB = {"capacity": 5, "refill_per_second": 1, "max_body_bytes": 4096}


def oracle(requests, cap=LAB["capacity"], rate=LAB["refill_per_second"], max_body=LAB["max_body_bytes"]):
    state: dict = {}
    statuses, writes = [], 0
    for tenant, actor, now, body in requests:
        now = Fraction(now).limit_denominator(10**6)
        if body > max_body:
            statuses.append(413)
            continue
        tok, last = state.get((tenant, actor), (Fraction(cap), now))
        tok = min(Fraction(cap), tok + (now - last) * rate)
        if tok >= 1:
            state[(tenant, actor)] = (tok - 1, now)
            statuses.append(200)
            writes += 1
        else:
            state[(tenant, actor)] = (tok, now)
            statuses.append(429)
    return {"statuses": statuses, "writes": writes}


class Harness(ControlHarness):
    control_id = "SC-10"
    target_module = "veritrace_d03.targets.ratelimit"
    faulty_variants = {
        "no_limit": "Rate limit ignored",
        "global_bucket": "Single bucket shared across tenants and actors",
        "no_refill": "Never recovers after the permitted interval",
        "write_before_check": "Performs the write before the limit decision",
    }
    product_prerequisites = [
        "Approved per-scope quotas for M06/M24 (none defined canonically; NFR thresholds pending)",
        "Controlled isolated traffic against the integrated ingress with backpressure audit evidence",
    ]
    future_adapter = {"interface": "M06 ingress / M24 gateway (contract not approved)", "status": "NOT_DEFINED"}
    notes = ["Injected clock: no real traffic generated. Lab values capacity=5, refill=1/s are not production thresholds."]

    def fixture(self, ctx):
        return dict(LAB)

    def cases(self, ctx):
        t, a = "org-alpha", "collector-1"
        burst_at = lambda n, now=0.0, tn=t, ac=a: [[tn, ac, now, 10]] * n
        r = ctx.rng("sc10")
        rnd = sorted([[r.choice(["org-alpha", "org-bravo"]), r.choice(["c1", "c2"]), round(r.uniform(0, 10), 3), r.choice([10, 10, 5000])]
                      for _ in range(120)], key=lambda x: x[2])
        return [
            Case("below-limit", "sequence", {"requests": burst_at(3)}, "positive"),
            Case("at-boundary", "sequence", {"requests": burst_at(5)}, "boundary"),
            Case("above-limit", "sequence", {"requests": burst_at(8)}, "negative"),
            Case("recovery-after-interval", "sequence", {"requests": burst_at(6) + burst_at(2, 2.0)}, "boundary"),
            Case("tenant-separation", "sequence", {"requests": burst_at(6) + burst_at(3, 0.0, "org-bravo")}, "negative"),
            Case("actor-separation", "sequence", {"requests": burst_at(6) + burst_at(3, 0.0, t, "collector-2")}, "negative"),
            Case("oversize-bounded-parse", "sequence", {"requests": [[t, a, 0.0, 10**6]]}, "negative"),
            Case("randomized-trace", "sequence", {"requests": rnd}, "boundary"),
        ]

    def expected(self, case, ctx):
        return oracle(case.args["requests"])

    def oracle_selfcheck(self, ctx):
        # Hand-calculated: 8 requests at t=0 with capacity 5 -> 5x200, 3x429, 5 writes.
        h1 = oracle([["t", "a", 0, 1]] * 8) == {"statuses": [200] * 5 + [429] * 3, "writes": 5}
        # 6 at t=0 then 2 at t=2: tokens after first 5 = 0, 6th 429; +2 tokens at t=2 -> 2x200.
        h2 = oracle([["t", "a", 0, 1]] * 6 + [["t", "a", 2, 1]] * 2)["statuses"] == [200] * 5 + [429, 200, 200]
        return [check("hand-calculated-burst", h1), check("hand-calculated-recovery", h2)]
