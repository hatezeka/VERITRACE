"""SM-06 conformance: an independently transcribed table and a stateful (rule-based) model check.

The table below is typed by hand from docs/research/MISSING_EVIDENCE_DETECTION_MODEL.md (SM-06) and is
compared with the engine's ALLOWED_TRANSITIONS; it is not imported from the engine.
"""

from __future__ import annotations

import itertools

import pytest
from hypothesis import settings
from hypothesis import strategies as st
from hypothesis.stateful import RuleBasedStateMachine, initialize, invariant, precondition, rule
from helpers import KEY, SCOPE, contiguous_detector, h, obs

from veritrace_c02.gaps import (ALLOWED_TRANSITIONS, DIRECTIVE_STATE_MAP, OPEN_STATES, TERMINAL_STATES,
                                EpochRecord, FixedGracePolicy, GapRecord, GapState, Heartbeat, InvalidTransition,
                                Scope, TrustedCheckpoint, transition)

G = GapState

# SM-06, transcribed by hand: "from" state -> allowed "to" states.
SPEC_SM06 = {
    "PENDING": {"DELAYED_RESOLVED", "CONFIRMED_OBSERVABLE", "UNKNOWN", "REOPENED"},
    "CONFIRMED_OBSERVABLE": {"UNKNOWN", "REOPENED"},
    "UNKNOWN": {"PENDING", "DELAYED_RESOLVED", "CLOSED_SCOPE"},
    "REOPENED": {"PENDING", "DELAYED_RESOLVED", "CLOSED_SCOPE"},
    "DELAYED_RESOLVED": set(),
    "CLOSED_SCOPE": set(),
}


def test_engine_table_equals_hand_transcription():
    assert {s.value for s in GapState} == set(SPEC_SM06)
    assert {f.value: {t.value for t in ALLOWED_TRANSITIONS.get(f, ())} for f in GapState} == SPEC_SM06
    assert {s.value for s in TERMINAL_STATES} == {f for f, ts in SPEC_SM06.items() if not ts}
    assert {s.value for s in OPEN_STATES} == {f for f, ts in SPEC_SM06.items() if ts}


@pytest.mark.parametrize("frm,to", list(itertools.product(GapState, GapState)))
def test_every_pair_is_allowed_exactly_when_the_spec_allows_it(frm, to):
    g = GapRecord("g", SCOPE, 1, 1, frm, 0, 0, "o")
    if to.value in SPEC_SM06[frm.value]:
        t = transition(g, to, 5, "TEST")
        assert (t.frm, t.to, g.state) == (frm, to, to) and g.history[-1] is t
    else:
        with pytest.raises(InvalidTransition):
            transition(g, to, 5, "TEST")
        assert g.state is frm and g.history == []


def test_directive_state_names_map_onto_canonical_names():
    # Source disagreement logged in the report: directive PENDING/RESOLVED/CONFIRMED vs SM-06 names.
    assert DIRECTIVE_STATE_MAP == {"PENDING": G.PENDING, "RESOLVED": G.DELAYED_RESOLVED,
                                   "CONFIRMED": G.CONFIRMED_OBSERVABLE}


def _allowed(frm: GapState | None, to: GapState) -> bool:
    if frm is None:
        return to is G.PENDING  # creation
    if frm is to:
        return True  # annotations (SPLIT, COARSE_EXTENDED, LATE_ARRIVAL_AFTER_CLOSED_SCOPE) are not transitions
    return to.value in SPEC_SM06[frm.value]


W = 6
FIX = {KEY: FixedGracePolicy(W, "fixed-6").decide()}


class Sm06Machine(RuleBasedStateMachine):
    """Random interleavings of arrivals, evaluations, silences, conflicts, checkpoints, closes and resets."""

    def __init__(self) -> None:
        super().__init__()
        self.now = 0
        self.hb = 0
        self.scope = SCOPE
        self.terminal: dict[str, GapState] = {}

    @initialize(start=st.sampled_from([0, 2, None]), cap=st.sampled_from([3, 1000]))
    def setup(self, start, cap):
        self.d = contiguous_detector(SCOPE, start=start, cap=cap, heartbeat=(5, 0, 0), hb_until=0)
        self.start = start

    def _tick(self, dt: int, heartbeats: bool) -> None:
        end = self.now + dt
        if heartbeats:
            for t in range(self.now, end + 1):
                if t % 5 == 0 and t > self.hb:
                    self.d.record_heartbeat(Heartbeat(KEY, self.scope.epoch, t, f"hb-{self.scope.epoch}-{t}", True))
                    self.hb = t
        self.now = end

    @rule(k=st.integers(0, 40), dt=st.integers(0, 4))
    def arrive(self, k, dt):
        self._tick(dt, True)
        self.d.observe(obs(self.scope, k, self.now))

    @rule(k=st.integers(0, 40))
    def conflicting_copy(self, k):
        self.d.observe(obs(self.scope, k, self.now, digest=h(("other", k)), oid=f"x-{k}-{self.now}"))

    @rule(dt=st.integers(1, 12), healthy=st.booleans(), clock=st.booleans())
    def evaluate(self, dt, healthy, clock):
        self._tick(dt, healthy)
        self.d.evaluate(self.now, FIX, clock_qualified={KEY: clock})

    @rule(last=st.integers(0, 45), trusted=st.booleans())
    def checkpoint(self, last, trusted):
        self.d.apply_checkpoint(TrustedCheckpoint(self.scope, last, f"cp-{self.now}-{last}", trusted, self.now))

    @rule(data=st.data())
    def close_or_revise(self, data):
        cands = [g for g in self.d.gaps(self.scope, include_terminal=False) if g.state in (G.UNKNOWN, G.REOPENED)]
        if not cands:
            return
        g = data.draw(st.sampled_from(cands))
        if g.coarse:
            with pytest.raises(InvalidTransition):
                self.d.revise_basis(g.gap_id, "auditor", "adjudication-1", self.now)
        if data.draw(st.booleans()) or g.coarse:
            t = self.d.close_scope(g.gap_id, "auditor", "unobservable", self.now)
            assert t.to is G.CLOSED_SCOPE
        else:
            t = self.d.revise_basis(g.gap_id, "auditor", "adjudication-1", self.now)
            assert t.to is G.PENDING

    @rule(data=st.data())
    def illegal_actions_are_refused(self, data):
        cands = [g for g in self.d.gaps(self.scope, include_terminal=False) if g.state in (G.PENDING,
                                                                                          G.CONFIRMED_OBSERVABLE)]
        if not cands:
            return
        g = data.draw(st.sampled_from(cands))
        with pytest.raises(InvalidTransition):
            self.d.close_scope(g.gap_id, "auditor", "not allowed from this state", self.now)

    @precondition(lambda self: self.scope.epoch == "ep-1")
    @rule()
    def authenticated_reset(self):
        new = Scope(SCOPE.tenant, SCOPE.source, SCOPE.stream, "ep-2")
        self.d.register_epoch(EpochRecord(new, True, 0, "restart-proof"))
        old = self.scope
        self.d.observe(obs(new, 0, self.now))
        open_old = [g for g in self.d.gaps(old, include_terminal=False) if not g.coarse]
        assert all(g.state in (G.UNKNOWN, G.REOPENED) for g in open_old)
        self.old = old
        self.scope = new

    @invariant()
    def records_respect_sm06_and_terminal_states_are_final(self):
        for scope in self.d.scopes():
            for g in self.d.history_records(scope):
                prev = None
                for t in g.history:
                    assert t.frm is prev, (g.gap_id, t)  # an unbroken chain from creation
                    assert _allowed(t.frm, t.to), (g.gap_id, t)
                    prev = t.to
                assert prev is g.state
                if g.state in TERMINAL_STATES:
                    assert self.terminal.setdefault(g.gap_id, g.state) is g.state
                elif g.gap_id in self.terminal:
                    raise AssertionError(f"terminal record {g.gap_id} left its terminal state")

    @invariant()
    def intervals_partition_the_expected_range(self):
        for scope in self.d.scopes():
            acc = set(self.d.accepted_digests(scope))
            recs = [g for g in self.d.gaps(scope) if g.state is not G.DELAYED_RESOLVED]
            fine = sorted((g.lo, g.hi) for g in recs if not g.coarse)
            for (a1, b1), (a2, _) in zip(fine, fine[1:]):
                assert b1 < a2  # disjoint and sorted
            closed_late = {k for g in recs if g.state is G.CLOSED_SCOPE and not g.coarse for t in g.history
                           if t.reason == "LATE_ARRIVAL_AFTER_CLOSED_SCOPE" for k in [dict(t.basis)["sequence"]]}
            covered = {k for a, b in fine for k in range(a, b + 1)}
            # an accepted sequence is never missing, except inside a terminal closed scope, where it is annotated
            assert covered & acc == closed_late
            missing = {k for a, b, _ in self.d.missing_intervals(scope) for k in range(a, b + 1)}
            assert not missing & acc and missing == covered - closed_late
            coarse = {k for g in recs if g.coarse for k in range(g.lo, g.hi + 1)}
            if not acc and not recs:
                continue
            ep = self.d.epoch_record(scope)
            ends = [max(acc)] if acc else []
            ends += [g.hi for g in recs]
            lo = ep.start_sequence if ep.start_sequence is not None else min(acc | {g.lo for g in recs})
            for k in range(lo, max(ends) + 1):  # every expected position is accounted for
                assert k in acc or k in covered or k in coarse, (scope, k)
            # high-water mark: every position up to it is accepted
            hwm = self.d.high_water_mark(scope)
            assert hwm is None or all(k in acc for k in range(lo, hwm + 1))


Sm06Machine.TestCase.settings = settings(max_examples=150, stateful_step_count=40, deadline=None,
                                         derandomize=True, database=None)
TestSm06Machine = Sm06Machine.TestCase
