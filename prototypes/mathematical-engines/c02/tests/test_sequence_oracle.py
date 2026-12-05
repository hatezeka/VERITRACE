"""Engine H versus the independent per-sequence set oracle (tests/oracles/sequence_oracle.py).

Random timelines of observations (with reordering, drops, duplicates, conflicts and identity reuse) and
evaluations under one authenticated epoch, healthy heartbeats, a qualified clock and a fixed window.
Where the engine deliberately does more than the oracle models (pausing gaps on a conflict; re-basing
siblings after a premature confirmation) only the state-independent quantities are compared.
"""

from __future__ import annotations

import random

from hypothesis import given
from hypothesis import strategies as st
from helpers import KEY, SCOPE, contiguous_detector, h, obs
from oracles.sequence_oracle import compress, replay

from veritrace_c02.gaps import FixedGracePolicy, GapState, Heartbeat

G = GapState
NAME = {G.PENDING: "PENDING", G.CONFIRMED_OBSERVABLE: "CONFIRMED", G.DELAYED_RESOLVED: "RESOLVED"}


@st.composite
def timelines(draw, max_seq: int = 25, max_len: int = 40, clean: bool = False):
    events, t = [], 0
    for _ in range(draw(st.integers(1, max_len))):
        t += draw(st.integers(0, 3))
        if draw(st.integers(0, 5)) == 0:
            events.append(("eval", t))
            continue
        k = draw(st.integers(0, max_seq))
        variant = draw(st.integers(2, 9)) if clean else draw(st.integers(0, 9))
        digest = h(("c", k)) if variant else h(("other", k, t))
        ident = f"ev-{k}" if variant != 1 else f"ev-{draw(st.integers(0, max_seq))}"
        events.append(("obs", k, digest, ident, t))
    events.append(("eval", t + draw(st.integers(0, 15))))
    return events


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


@given(timelines(), st.sampled_from([0, 3, None]), st.integers(1, 12))
def test_engine_matches_oracle(events, start, window):
    check(events, start, window)


@given(timelines(clean=True), st.sampled_from([0, 3, None]), st.integers(1, 40))
def test_engine_matches_oracle_without_conflicts(events, start, window):
    # Biased towards the full per-sequence state comparison (no conflicts by construction).
    check(events, start, window)


def check(events, start, window):
    o = replay(events, start, window)
    d = run_engine(events, start, window)
    st_ = d.stats(SCOPE)
    # State-independent quantities: always equal.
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
    # Without conflicts the engine never pauses gaps; the first premature confirmation is the same event.
    assert (st_.get("premature_confirmations", 0) > 0) == (o.premature > 0)
    if o.premature:
        return
    assert per_sequence(d) == o.state
    assert st_.get("out_of_order", 0) + st_.get("late", 0) == o.arrivals_into_pending


def test_seeded_long_random_timeline_against_oracle():
    rng = random.Random(0xC02_5EED)
    events, t = [], 0
    for _ in range(3000):
        t += rng.randrange(3)
        if rng.random() < 0.05:
            events.append(("eval", t))
        else:
            k = rng.randrange(600)
            events.append(("obs", k, h(("c", k)), f"ev-{k}", t))
    events.append(("eval", t + 100))
    o = replay(events, 0, 40)
    d = run_engine(events, 0, 40)
    assert d.accepted_digests(SCOPE) == o.accepted
    assert {k for a, b, _ in d.missing_intervals(SCOPE) for k in range(a, b + 1)} == o.missing()
    assert d.stats(SCOPE)["duplicates"] == o.duplicates
    if o.premature == 0:
        assert per_sequence(d) == o.state
