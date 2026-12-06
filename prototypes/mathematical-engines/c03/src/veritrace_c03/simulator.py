"""Offline batching simulator for fixed-size, fixed-time and adaptive (EDF bounded) policies.

Everything here is SIMULATED. Traces are synthetic and seeded. Service (confirmation) times come
from a caller-supplied synthetic distribution, not from Compellio or any chain. "Anchoring
operations" are simulated writer dispatches; "cost" is computed only from caller-supplied
parameters in arbitrary units. No genuine Registry price, receipt or anchoring is represented.

Canonical comparison design (ADAPTIVE_MERKLE_BATCHING_MODEL.md): paired traces, measured service
distributions, anchors per event, CPU cost, backlog, p50/p95/max delay, misses and proof sizes.
"""

from __future__ import annotations

import math
import random
from collections import deque
from dataclasses import dataclass
from typing import Callable, Sequence

from .batching import AdaptiveDeadlinePolicy, BatchItem, BatchScheduler, Limits, Policy, SealedBatch, validate_batch
from .common import ValidationError, require_int, require_positive_number

SIMULATION_LABEL = "SIMULATED: synthetic traces, synthetic service times, caller-supplied cost units"


# ------------------------------------------------------------------- service model


@dataclass(frozen=True)
class ServiceModel:
    """Synthetic confirmation time: base + Exp(mean=jitter_mean), rounded to integer time units."""

    base: int
    jitter_mean: float

    def __post_init__(self) -> None:
        require_int(self.base, "base", minimum=0)
        require_positive_number(self.jitter_mean, "jitter_mean", allow_zero=True)

    def sample(self, rng: random.Random) -> int:
        return self.base + (round(rng.expovariate(1.0 / self.jitter_mean)) if self.jitter_mean > 0 else 0)

    def empirical_bound(self, quantile: float, samples: int, seed: int) -> int:
        """Nearest-rank quantile of an independent calibration sample (a justified bound s_B for the run)."""
        if not 0 < quantile <= 1:
            raise ValidationError("quantile must lie in (0, 1]")
        rng = random.Random(seed)
        xs = sorted(self.sample(rng) for _ in range(samples))
        return xs[max(1, math.ceil(quantile * samples)) - 1]


@dataclass(frozen=True)
class CostParams:
    """Caller-supplied simulated cost weights (arbitrary units). NOT a genuine Compellio price."""

    anchor_cost: float
    latency_weight: float  # lambda, per time unit of item completion latency
    cpu_weight: float  # mu, per CPU second of Merkle + proof computation

    def __post_init__(self) -> None:
        for n in ("anchor_cost", "latency_weight", "cpu_weight"):
            require_positive_number(getattr(self, n), n, allow_zero=True)


# ------------------------------------------------------------------------- traces


def _digest(seed: int, i: int) -> bytes:
    import hashlib
    return hashlib.sha256(f"c03-sim/{seed}/{i}".encode()).digest()


def make_trace(pattern: str, n: int, seed: int, *, deadline: int, urgent_deadline: int | None = None,
               urgent_fraction: float = 0.0, scopes: int = 1, tenant: str = "tenant-sim") -> list[BatchItem]:
    """Seeded synthetic arrival trace. Times in milliseconds. Patterns are documented in the report."""
    require_int(n, "n", minimum=1)
    rng = random.Random(seed)
    t = 0.0
    items: list[BatchItem] = []
    for i in range(n):
        if pattern == "steady":
            gap = rng.expovariate(1 / 20.0)  # ~50 items/s
        elif pattern == "sparse":
            gap = rng.expovariate(1 / 2000.0)  # ~0.5 items/s
        elif pattern == "bursty":
            # bursts of ~200 items at ~1 ms, separated by ~5 s quiet periods
            gap = rng.expovariate(1 / 1.0) if (i % 200) else rng.expovariate(1 / 5000.0)
        elif pattern == "rate_change":
            third = n // 3
            mean = 100.0 if i < third else (5.0 if i < 2 * third else 100.0)
            gap = rng.expovariate(1 / mean)
        else:
            raise ValidationError(f"unknown pattern {pattern!r}")
        t += gap
        urgent = urgent_deadline is not None and rng.random() < urgent_fraction
        sc = f"stream-{rng.randrange(scopes)}" if scopes > 1 else "stream-0"
        items.append(BatchItem(tenant, f"ev-{seed}-{i}", _digest(seed, i), int(t),
                               urgent_deadline if urgent else deadline, stream=sc, epoch="epoch-1",
                               priority=1 if urgent else 0))
    return items


# --------------------------------------------------------------------- simulation


class SerialWriter:
    """One dispatch at a time across the guarded boundary (canonical non-overlapping writes)."""

    def __init__(self, service: ServiceModel, bound: int, rng: random.Random) -> None:
        self.service, self.bound, self.rng = service, bound, rng
        self.outbox: deque[SealedBatch] = deque()
        self.inflight: tuple[SealedBatch, int, int] | None = None  # (batch, start, actual end)
        self.dispatches: list[tuple[SealedBatch, int, int]] = []

    def estimate_start(self, now: int) -> int:
        """Controller's estimate using only the planned bound (it does not know actual service times)."""
        t = now
        if self.inflight is not None:
            t = max(now, self.inflight[1] + self.bound)
        return t + len(self.outbox) * self.bound

    def next_event(self) -> int | None:
        return None if self.inflight is None else self.inflight[2]

    def advance(self, now: int) -> list[tuple[SealedBatch, int, int]]:
        done = []
        while True:
            if self.inflight is not None and self.inflight[2] <= now:
                done.append(self.inflight)
                self.dispatches.append(self.inflight)
                start_next = self.inflight[2]
                self.inflight = None
            else:
                start_next = now
            if self.inflight is None and self.outbox:
                b = self.outbox.popleft()
                start = max(start_next, b.sealed_at)
                self.inflight = (b, start, start + self.service.sample(self.rng))
                continue
            return done


def _percentile(xs: Sequence[float], q: float) -> float | None:
    if not xs:
        return None
    s = sorted(xs)
    return s[max(1, math.ceil(q * len(s))) - 1]


def simulate(trace: Sequence[BatchItem], policy: Policy, limits: Limits, service: ServiceModel, *,
             service_bound: int, cost: CostParams, seed: int, final: str = "SEAL_PARTIAL",
             validate: bool = False) -> dict:
    """Run one policy over one trace. Deterministic for a given seed."""
    rng = random.Random(seed)
    writer = SerialWriter(service, service_bound, rng)
    sched = BatchScheduler(policy=policy, limits=limits, service_bound=service_bound,
                           writer_estimate=writer.estimate_start, simulated=True)
    order = sorted(range(len(trace)), key=lambda i: (trace[i].arrival, i))
    i = 0
    now = trace[order[0]].arrival if trace else 0
    refused = infeasible = 0
    max_backlog = 0
    confirmations: dict[str, tuple[int, int]] = {}

    def handle(done: list) -> None:
        for b, start, end in done:
            sched.record_simulated_confirmation(b.batch_id, end)
            confirmations[b.batch_id] = (start, end)

    while i < len(order):
        handle(writer.advance(now))
        while i < len(order) and trace[order[i]].arrival <= now:
            r = sched.admit(trace[order[i]], now)
            refused += r.status.value == "REFUSED_BACKPRESSURE"
            infeasible += r.status.value == "ACCEPTED_DEADLINE_INFEASIBLE"
            i += 1
        max_backlog = max(max_backlog, sched.backlog())
        writer.outbox.extend(sched.step(now))
        handle(writer.advance(now))
        nxt = [x for x in (trace[order[i]].arrival if i < len(order) else None, writer.next_event(),
                           sched.next_wakeup(now)) if x is not None]
        nxt_t = min(nxt) if nxt else now + 1
        now = max(now + 1, nxt_t) if nxt_t <= now else nxt_t
    end_t = now
    # Arrivals are exhausted: let the policy act until it stops sealing, then apply the final policy.
    for _ in range(1_000_000):
        handle(writer.advance(end_t))
        writer.outbox.extend(sched.step(end_t))
        w = sched.next_wakeup(end_t)
        if w is None or sched.backlog() == 0:
            break
        end_t = max(end_t + 1, w)
    writer.outbox.extend(sched.close(end_t, final=final))
    while writer.inflight is not None or writer.outbox:
        handle(writer.advance(writer.next_event() if writer.inflight is not None else end_t))

    batches = [b for b in sched.batches.values()]
    waits, comps, misses = [], [], 0
    for b in batches:
        start, end = confirmations[b.batch_id]
        for m in b.members:
            waits.append(start - m.arrival)
            comps.append(end - m.arrival)
            misses += end > m.absolute_deadline
    cpu = sum(b.merkle_seconds + b.proof_seconds for b in batches)
    sizes = [b.tree_size for b in batches]
    cons = sched.conservation()
    invalid_batches = 0
    if validate:
        invalid_batches = sum(1 for b in batches if not all(c.is_valid for c in validate_batch(b)))
    total_latency = float(sum(comps))
    return {
        "label": SIMULATION_LABEL, "policy": policy.describe(), "maxBatch": limits.max_batch,
        "items": len(trace), "accepted": cons.accepted, "refusedBackpressure": refused,
        "admittedDeadlineInfeasible": infeasible, "batches": len(batches),
        "simulatedAnchoringOperations": len(batches),
        "meanBatchSize": (sum(sizes) / len(sizes)) if sizes else 0.0,
        "utilization": (sum(sizes) / (len(sizes) * limits.max_batch)) if sizes else 0.0,
        "waitMs": {"mean": (sum(waits) / len(waits)) if waits else None, "p50": _percentile(waits, 0.5),
                   "p95": _percentile(waits, 0.95), "max": max(waits) if waits else None},
        "completionMs": {"mean": (total_latency / len(comps)) if comps else None, "p50": _percentile(comps, 0.5),
                         "p95": _percentile(comps, 0.95), "p99": _percentile(comps, 0.99),
                         "max": max(comps) if comps else None},
        "deadlineMisses": misses, "maxBacklog": max_backlog,
        "merkleSeconds": sum(b.merkle_seconds for b in batches),
        "proofSeconds": sum(b.proof_seconds for b in batches),
        "proofNodesMean": (sum(len(p) for b in batches for p in b.proofs) / max(1, len(comps))),
        "simulatedCost": {"label": "SIMULATED (caller-supplied weights, arbitrary units)",
                          "anchor": cost.anchor_cost * len(batches), "latency": cost.latency_weight * total_latency,
                          "cpu": cost.cpu_weight * cpu,
                          "total": cost.anchor_cost * len(batches) + cost.latency_weight * total_latency
                          + cost.cpu_weight * cpu},
        "conserved": cons.conserved, "invalidBatches": invalid_batches, "anchoredStates": sum(
            1 for b in batches if b.state.value == "ANCHORED"),
        "serviceBound": service_bound, "seed": seed,
    }


def adaptive_from_cost(cost: CostParams, service_bound: int, guard: int) -> AdaptiveDeadlinePolicy:
    return AdaptiveDeadlinePolicy(service_bound, cost.anchor_cost, cost.latency_weight, guard)


def sweep(trace_fn: Callable[[], list[BatchItem]], policies: Sequence[Policy], limits: Limits,
          service: ServiceModel, service_bound: int, cost: CostParams, seed: int) -> list[dict]:
    trace = trace_fn()
    return [simulate(trace, p, limits, service, service_bound=service_bound, cost=cost, seed=seed) for p in policies]
