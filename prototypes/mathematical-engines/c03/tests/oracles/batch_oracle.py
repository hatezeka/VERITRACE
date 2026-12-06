"""Brute-force batch-formation oracles. Share no code with veritrace_c03.batching.

The oracle advances an integer clock ONE UNIT AT A TIME (the scheduler under test jumps between
events with `next_wakeup`), with an always-free writer, and applies the written policy rules:
  * fixed-size: seal the first `size` pending items (admission order) whenever that many are pending.
  * fixed-time: seal (up to cap, FIFO) when cap reached or now >= oldest pending arrival + period.
  * adaptive:   seal (up to cap, earliest absolute deadline first, ties by admission) when the cap is
                reached, or min deadline <= now + s + guard, or lambda * sum(now - a_i) >= anchor_cost
                (lambda > 0). Leaves keep admission order.
Items: (id, arrival, relative_deadline or None) in admission order (arrival non-decreasing).
Returns [(seal_time, [ids in leaf order], trigger_kind)] plus the final partial batches at `end`.
"""

from __future__ import annotations

import math

INF = math.inf


def _abs(item) -> float:
    return INF if item[2] is None else item[1] + item[2]


def run(items, *, policy: str, cap: int, size: int = 0, period: int = 0, service: int = 0, guard: int = 0,
        lam: float = 0.0, anchor: float = 0.0, horizon: int | None = None):
    order = {it[0]: k for k, it in enumerate(items)}
    pending: list = []
    out = []
    t0 = items[0][1] if items else 0
    last = max((it[1] for it in items), default=0)
    if horizon is None:
        finite = [_abs(x) for x in items if x[2] is not None]
        horizon = last + 1 + {"fixed-size": 0, "fixed-time": period}.get(policy, 0)
        if policy == "adaptive":
            horizon = max([horizon] + [int(d) for d in finite])
            if lam > 0:
                horizon = max(horizon, last + int(math.ceil(anchor / lam)) + 1)
    i = 0
    for t in range(t0, horizon + 1):
        while i < len(items) and items[i][1] <= t:
            pending.append(items[i])
            i += 1
        while pending:
            if policy == "fixed-size":
                if len(pending) < min(size, cap):
                    break
                chosen = pending[:min(size, cap)]
            elif policy == "fixed-time":
                if not (len(pending) >= cap or t >= pending[0][1] + period):
                    break
                chosen = pending[:cap]
            elif policy == "adaptive":
                fire = len(pending) >= cap or min(_abs(x) for x in pending) <= t + service + guard
                if not fire and lam > 0:
                    fire = lam * sum(t - x[1] for x in pending) >= anchor
                if not fire:
                    break
                chosen = sorted(pending, key=lambda x: (_abs(x), order[x[0]]))[:cap]
            else:
                raise ValueError(policy)
            ids = {x[0] for x in chosen}
            pending = [x for x in pending if x[0] not in ids]
            out.append((t, sorted(ids, key=order.__getitem__), "POLICY"))
        if i >= len(items) and not pending:
            break
    final = []
    limit = min(size, cap) if policy == "fixed-size" else cap
    while pending:
        chosen = (sorted(pending, key=lambda x: (_abs(x), order[x[0]])) if policy == "adaptive" else pending)[:limit]
        ids = {x[0] for x in chosen}
        pending = [x for x in pending if x[0] not in ids]
        final.append(sorted(ids, key=order.__getitem__))
    return out, final
