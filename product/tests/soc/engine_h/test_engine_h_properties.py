"""Seeded ports of the upstream Engine H Hypothesis properties (no Hypothesis in this workspace).

* ``test_health_over_matches_instant_by_instant_oracle``: upstream test_gaps.py property, same oracle,
  inputs drawn from the same domains with ``random.Random`` (fixed seeds) instead of Hypothesis.
* ``check``/``run_engine``/``per_sequence``: copied verbatim from upstream test_sequence_oracle.py and run
  against the vendored independent oracle (tests/oracles/sequence_oracle.py, byte-identical).
"""
from __future__ import annotations

import random
from fractions import Fraction

import pytest
from helpers import KEY, SCOPE, contiguous_detector, h, obs
from engine_h_sequence_oracle import compress, replay

from veritrace_c02.gaps import FixedGracePolicy, GapState, Health, Heartbeat, HeartbeatMonitor, HeartbeatPolicy

G = GapState
NAME = {G.PENDING: "PENDING", G.CONFIRMED_OBSERVABLE: "CONFIRMED", G.DELAYED_RESOLVED: "RESOLVED"}


def _covered_everywhere(times, allowance, t0, t1):
    x2 = 2 * t0
    while x2 <= 2 * t1:
        x = Fraction(x2, 2)
        if not any(h_ <= x <= h_ + allowance for h_ in times):
            return False
        x2 += 1
    return True


@pytest.mark.parametrize("seed", range(6))
def test_health_over_matches_instant_by_instant_oracle(seed):
    rng = random.Random(0x50C0 + seed)
    for _ in range(250):
        times = [rng.randint(0, 60) for _ in range(rng.randint(0, 12))]
        allowance, t0, width, interleave = rng.randint(1, 8), rng.randint(0, 70), rng.randint(0, 20), rng.random() < .5
        mon = HeartbeatMonitor(KEY, HeartbeatPolicy(allowance, 0, 0))
        t1 = t0 + width
        for n, t in enumerate(times):
            mon.record(Heartbeat(KEY, "ep-1", t, f"h{n}", True), None)
            if interleave:
                mon.health_over(t0, t1)
        got = mon.health_over(t0, t1)
        if not any(t <= t0 for t in times):
            assert got.health is Health.UNKNOWN
        else:
            assert (got.health is Health.HEALTHY) == _covered_everywhere(times, allowance, t0, t1)
            for s, e in got.silent_periods:
                assert t0 <= s <= e <= t1
                mid = Fraction(s + e, 2)
                assert not any(h_ <= mid <= h_ + allowance for h_ in times)


# ---- verbatim from upstream test_sequence_oracle.py ------------------------------------------------
def run_engine(events, start, window):
    end = max(e[-1] if e[0] == "obs" else e[1] for e in events)
    d = contiguous_detector(SCOPE, start=start, heartbeat=(5, 0, 0), hb_until=0)
    for t in range(5, end + 6, 5):
        d.record_heartbeat(Heartbeat(KEY, SCOPE.epoch, t, f"hb-{t}", True))
    grace = {KEY: FixedGracePolicy(window, "fixed").decide()}
    for i, ev in enumerate(events):
        if ev[0] == "eval":
            d.evaluate(ev[1], grace, clock_qualified={KEY: True})
        else:
            _, k, digest, ident, t = ev
            d.observe(obs(SCOPE, k, t, evidence=ident, digest=digest, oid=f"o{i}"))
    return d


def per_sequence(d) -> dict[int, str]:
    out = {}
    for g in d.gaps(SCOPE):
        for k in range(g.lo, g.hi + 1):
            out[k] = NAME.get(g.state, g.state.value)
    return out


def check(events, start, window):
    o = replay(events, start, window)
    d = run_engine(events, start, window)
    st_ = d.stats(SCOPE)
    assert d.accepted_digests(SCOPE) == o.accepted
    assert st_.get("duplicates", 0) == o.duplicates and st_.get("conflicts", 0) == o.conflicts
    missing = {k for a, b, _ in d.missing_intervals(SCOPE) for k in range(a, b + 1)}
    assert missing == o.missing()
    assert [(a, b) for a, b in compress(missing)] == compress(o.missing())
    resolved = {k for g in d.gaps(SCOPE) if g.state is G.DELAYED_RESOLVED for k in range(g.lo, g.hi + 1)}
    assert resolved == o.resolved()
    hwm = d.high_water_mark(SCOPE)
    if o.accepted or o.state:
        base = start if start is not None else min(o.accepted)
        expect = base - 1
        while expect + 1 in o.accepted:
            expect += 1
        assert hwm == expect
    if o.conflicts:
        return
    assert (st_.get("premature_confirmations", 0) > 0) == (o.premature > 0)
    if o.premature:
        return
    assert per_sequence(d) == o.state
    assert st_.get("out_of_order", 0) + st_.get("late", 0) == o.arrivals_into_pending
# ---- end verbatim -----------------------------------------------------------------------------------


def _timeline(rng, max_seq=25, max_len=40, clean=False):
    events, t = [], 0
    for _ in range(rng.randint(1, max_len)):
        t += rng.randint(0, 3)
        if rng.randint(0, 5) == 0:
            events.append(("eval", t))
            continue
        k = rng.randint(0, max_seq)
        variant = rng.randint(2, 9) if clean else rng.randint(0, 9)
        digest = h(("c", k)) if variant else h(("other", k, t))
        ident = f"ev-{k}" if variant != 1 else f"ev-{rng.randint(0, max_seq)}"
        events.append(("obs", k, digest, ident, t))
    events.append(("eval", t + rng.randint(0, 15)))
    return events


@pytest.mark.parametrize("clean", [False, True])
@pytest.mark.parametrize("seed", range(4))
def test_engine_matches_independent_oracle(seed, clean):
    rng = random.Random((0xC02 << 8) + seed + (1000 if clean else 0))
    for _ in range(150):
        check(_timeline(rng, clean=clean), rng.choice([0, 3, None]), rng.randint(1, 40 if clean else 12))
