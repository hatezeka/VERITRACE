"""Engine H unit, boundary, negative and adversarial tests (expectations written from the canonical spec)."""

from __future__ import annotations

import tracemalloc
from fractions import Fraction

import pytest
from helpers import KEY, SCOPE, contiguous_detector, h, obs

from veritrace_c02.common import MAX_SEQUENCE, ValidationError
from veritrace_c02.gaps import (ACCEPTED, AdaptiveGracePolicy, Arrival, DelaySample, EpochRecord, FixedGracePolicy,
                                GapState, Health, Heartbeat, HeartbeatOutcome, HeartbeatPolicy, InvalidTransition,
                                MissingEvidenceDetector, Observation, Scope, SequenceSemantics, StreamKey,
                                StreamProfile, TrustedCheckpoint)

G = GapState
FIX = {KEY: FixedGracePolicy(10, "fixed-10").decide()}
CLOCK = {KEY: True}


def run(d: MissingEvidenceDetector, seqs, scope: Scope = SCOPE, t0: int = 0):
    return [d.observe(obs(scope, s, t0 + i)).arrival for i, s in enumerate(seqs)]


class TestSequences:
    def test_empty_stream(self):
        d = contiguous_detector(SCOPE)
        assert d.missing_intervals(SCOPE) == () and d.high_water_mark(SCOPE) is None
        assert d.gaps(SCOPE) == () and d.stats(SCOPE) == {} and d.evaluate(100, FIX, clock_qualified=CLOCK) == []

    def test_first_observation_with_and_without_known_start(self):
        d = contiguous_detector(SCOPE, start=0)
        assert d.observe(obs(SCOPE, 0)).arrival is Arrival.ACCEPTED_FIRST
        d = contiguous_detector(SCOPE, start=0)
        r = d.observe(obs(SCOPE, 5))
        assert r.arrival is Arrival.ACCEPTED_GAP_OPENED and d.missing_intervals(SCOPE) == ((0, 4, G.PENDING),)
        d = contiguous_detector(SCOPE, start=None)
        assert d.observe(obs(SCOPE, 5)).arrival is Arrival.ACCEPTED_FIRST
        assert d.missing_intervals(SCOPE) == ()  # nothing below an unknown start is inferred

    def test_contiguous_sequence(self):
        d = contiguous_detector(SCOPE)
        arr = run(d, range(100))
        assert arr[0] is Arrival.ACCEPTED_FIRST and set(arr[1:]) == {Arrival.ACCEPTED_IN_ORDER}
        assert d.missing_intervals(SCOPE) == () and d.high_water_mark(SCOPE) == 99

    def test_multiple_disjoint_gaps(self):
        d = contiguous_detector(SCOPE)
        run(d, [0, 3, 4, 9, 20])
        assert [(a, b) for a, b, _ in d.missing_intervals(SCOPE)] == [(1, 2), (5, 8), (10, 19)]
        assert d.high_water_mark(SCOPE) == 0

    def test_large_missing_range_is_one_record(self):
        d = contiguous_detector(SCOPE)
        tracemalloc.start()
        d.observe(obs(SCOPE, 0))
        d.observe(obs(SCOPE, 10**18))
        d.observe(obs(SCOPE, 5 * 10**17))
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        gaps = d.missing_intervals(SCOPE)
        assert gaps == ((1, 5 * 10**17 - 1, G.PENDING), (5 * 10**17 + 1, 10**18 - 1, G.PENDING))
        assert peak < 200_000  # constant-size records, never one object per missing number
        assert sum(b - a + 1 for a, b, _ in gaps) == 10**18 - 2

    def test_reverse_arrival_order(self):
        d = contiguous_detector(SCOPE)
        arr = run(d, range(10, -1, -1))
        assert arr[0] is Arrival.ACCEPTED_GAP_OPENED
        assert set(arr[1:]) == {Arrival.ACCEPTED_OUT_OF_ORDER}
        assert d.missing_intervals(SCOPE) == () and d.high_water_mark(SCOPE) == 10
        assert len([g for g in d.gaps(SCOPE) if g.state is G.DELAYED_RESOLVED]) == 10
        assert d.stats(SCOPE)["out_of_order"] == 10

    def test_reverse_order_with_unknown_start(self):
        d = contiguous_detector(SCOPE, start=None)
        arr = run(d, [10, 7, 9, 8])
        assert arr == [Arrival.ACCEPTED_FIRST, Arrival.ACCEPTED_BELOW_FIRST_OBSERVED,
                       Arrival.ACCEPTED_OUT_OF_ORDER, Arrival.ACCEPTED_OUT_OF_ORDER]
        assert d.missing_intervals(SCOPE) == () and d.high_water_mark(SCOPE) == 10
        d.observe(obs(SCOPE, 6, 9))  # adjacent below: no hole
        assert d.missing_intervals(SCOPE) == ()

    def test_exact_duplicate_is_not_a_new_record_or_recovery(self):
        d = contiguous_detector(SCOPE)
        run(d, [0, 2])
        o = obs(SCOPE, 2, 5)
        assert d.observe(o).arrival is Arrival.DUPLICATE
        assert d.accepted_count(SCOPE) == 2 and d.missing_intervals(SCOPE) == ((1, 1, G.PENDING),)
        assert d.stats(SCOPE)["duplicates"] == 1

    def test_same_sequence_conflicting_content(self):
        d = contiguous_detector(SCOPE)
        run(d, [0, 3])
        r = d.observe(obs(SCOPE, 3, 9, digest=h("tampered")))
        assert r.arrival is Arrival.CONFLICT_SEQUENCE
        assert d.accepted_digests(SCOPE)[3] == h((str(SCOPE), 3))  # original retained
        assert d.missing_intervals(SCOPE) == ((1, 2, G.UNKNOWN),)  # conflict pauses confirmation
        (c,) = d.conflicts
        assert c.original[1] != c.competing[1]

    def test_same_identity_with_conflicting_hash_and_replay_into_gap(self):
        d = contiguous_detector(SCOPE)
        d.observe(obs(SCOPE, 0, 0, evidence="ev-x"))
        d.observe(obs(SCOPE, 3, 1))
        replay = d.observe(obs(SCOPE, 1, 2, evidence="ev-x"))  # replay of an existing identity into the hole
        assert replay.arrival is Arrival.CONFLICT_IDENTITY
        assert (1, 2, G.UNKNOWN) in d.missing_intervals(SCOPE)  # not counted as recovery
        other_hash = d.observe(obs(SCOPE, 2, 3, evidence="ev-x", digest=h("y")))
        assert other_hash.arrival is Arrival.CONFLICT_IDENTITY and len(d.conflicts) == 2

    def test_same_sequence_same_digest_other_identity_is_conflict(self):
        d = contiguous_detector(SCOPE)
        d.observe(obs(SCOPE, 0, 0, evidence="a", digest=h(1)))
        assert d.observe(obs(SCOPE, 0, 1, evidence="b", digest=h(1))).arrival is Arrival.CONFLICT_SEQUENCE

    @pytest.mark.parametrize("bad", [-1, True, 1.0, "1", None, MAX_SEQUENCE + 1])
    def test_invalid_sequence_values(self, bad):
        d = contiguous_detector(SCOPE)
        r = d.observe(obs(SCOPE, bad))
        assert r.arrival is Arrival.REJECTED_INVALID and d.accepted_count(SCOPE) == 0

    @pytest.mark.parametrize("field,value", [("digest", b"x"), ("digest", "zz"), ("receipt_time", 1.5),
                                             ("evidence_id", ""), ("observation_id", "a\x00"),
                                             ("event_interval", (1, 2))])
    def test_invalid_observation_fields(self, field, value):
        import dataclasses
        d = contiguous_detector(SCOPE)
        assert d.observe(dataclasses.replace(obs(SCOPE, 0), **{field: value})).arrival is Arrival.REJECTED_INVALID
        assert d.observe("not an observation").arrival is Arrival.REJECTED_INVALID

    def test_boundary_values(self):
        d = contiguous_detector(SCOPE)
        run(d, [0, MAX_SEQUENCE])
        assert d.missing_intervals(SCOPE) == ((1, MAX_SEQUENCE - 1, G.PENDING),)
        d.observe(obs(SCOPE, 1, 9))
        d.observe(obs(SCOPE, MAX_SEQUENCE - 1, 9))
        assert d.missing_intervals(SCOPE) == ((2, MAX_SEQUENCE - 2, G.PENDING),)
        d = contiguous_detector(SCOPE, start=MAX_SEQUENCE)
        assert d.observe(obs(SCOPE, MAX_SEQUENCE)).arrival is Arrival.ACCEPTED_FIRST
        assert d.observe(obs(SCOPE, 0)).arrival is Arrival.REJECTED_BEFORE_EPOCH_START

    def test_before_epoch_start_rejected(self):
        d = contiguous_detector(SCOPE, start=100)
        assert d.observe(obs(SCOPE, 99)).arrival is Arrival.REJECTED_BEFORE_EPOCH_START
        assert d.observe(obs(SCOPE, 100)).arrival is Arrival.ACCEPTED_FIRST

    def test_unknown_stream_and_unsequenced_streams(self):
        d = MissingEvidenceDetector(max_open_gaps_per_epoch=10)
        assert d.observe(obs(SCOPE, 0)).arrival is Arrival.UNKNOWN_STREAM and d.held()
        d.register_profile(StreamProfile(KEY, SequenceSemantics.UNSEQUENCED, "pv"))
        assert d.observe(obs(SCOPE, 3)).arrival is Arrival.REJECTED_INVALID
        assert d.observe(obs(SCOPE, None, evidence="u1")).arrival is Arrival.ACCEPTED_UNSEQUENCED
        assert d.observe(obs(SCOPE, None, evidence="u1")).arrival is Arrival.DUPLICATE
        assert d.observe(obs(SCOPE, None, evidence="u1", digest=h(9))).arrival is Arrival.CONFLICT_IDENTITY
        assert d.observe(obs(SCOPE, None, evidence="u5")).arrival is Arrival.ACCEPTED_UNSEQUENCED
        assert d.missing_intervals(SCOPE) == () and d.scopes() == ()  # no sequence gap can exist
        d.register_heartbeat_policy(KEY, HeartbeatPolicy(10, 0, 0))
        d.record_heartbeat(Heartbeat(KEY, "ep-1", 0, "hb0", True))
        assert d.evaluate(10_000, FIX, clock_qualified=CLOCK) == []  # silence alone never confirms anything
        assert d.stream_health(KEY, 10_000) is Health.SILENT
        sequenced = Scope("tenant-a", "src-1", "other", "ep-1")
        d.register_profile(StreamProfile(sequenced.key, SequenceSemantics.CONTIGUOUS, "pv"))
        d.register_epoch(EpochRecord(sequenced, True, 0, "ref"))
        d.observe(obs(sequenced, 0, evidence="u5"))
        assert d.observe(obs(sequenced, 1, evidence="u1")).arrival is Arrival.CONFLICT_IDENTITY

    def test_profile_and_epoch_registration_guards(self):
        d = contiguous_detector(SCOPE)
        with pytest.raises(ValidationError):
            d.register_profile(StreamProfile(KEY, SequenceSemantics.UNSEQUENCED, "pv-2"))
        d.register_profile(StreamProfile(KEY, SequenceSemantics.CONTIGUOUS, "pv-test"))  # identical: idempotent
        with pytest.raises(ValidationError):
            d.register_epoch(EpochRecord(SCOPE, True, 5, "other-ref"))  # epoch ID reuse
        with pytest.raises(ValidationError):
            d.register_epoch("x")
        with pytest.raises(ValidationError):
            EpochRecord(SCOPE, True, 0, None)  # authenticated epochs need their evidence reference
        with pytest.raises(ValidationError):
            EpochRecord(SCOPE, "yes", 0, "r")
        with pytest.raises(ValidationError):
            d.register_heartbeat_policy(KEY, HeartbeatPolicy(5, 0, 0))
        with pytest.raises(ValidationError):
            StreamProfile(KEY, "CONTIGUOUS", "pv")
        with pytest.raises(ValidationError):
            MissingEvidenceDetector(max_open_gaps_per_epoch=0)
        with pytest.raises(ValidationError):
            Scope("t", "s", "", "e")


class TestIsolation:
    def test_streams_sources_tenants_and_epochs_are_isolated(self):
        scopes = [Scope("tenant-a", "src-1", "s1", "e1"), Scope("tenant-a", "src-1", "s2", "e1"),
                  Scope("tenant-a", "src-2", "s1", "e1"), Scope("tenant-b", "src-1", "s1", "e1")]
        d = MissingEvidenceDetector(max_open_gaps_per_epoch=100)
        for sc in scopes:
            d.register_profile(StreamProfile(sc.key, SequenceSemantics.CONTIGUOUS, "pv"))
            d.register_epoch(EpochRecord(sc, True, 0, "r"))
        plan = {scopes[0]: [0, 1, 3], scopes[1]: [0, 1, 2, 3], scopes[2]: [2], scopes[3]: [0, 5]}
        for sc, seqs in plan.items():
            for s in seqs:
                assert d.observe(obs(sc, s)).arrival in ACCEPTED
        assert [x[:2] for x in d.missing_intervals(scopes[0])] == [(2, 2)]
        assert d.missing_intervals(scopes[1]) == ()
        assert [x[:2] for x in d.missing_intervals(scopes[2])] == [(0, 1)]
        assert [x[:2] for x in d.missing_intervals(scopes[3])] == [(1, 4)]
        # identical evidence identifiers in different tenants never collide
        a, b = Scope("tenant-a", "x", "y", "e1"), Scope("tenant-b", "x", "y", "e1")
        for sc in (a, b):
            d.register_profile(StreamProfile(sc.key, SequenceSemantics.CONTIGUOUS, "pv"))
            d.register_epoch(EpochRecord(sc, True, 0, "r"))
            assert d.observe(obs(sc, 0, evidence="same-id")).arrival is Arrival.ACCEPTED_FIRST

    def test_authenticated_epoch_reset(self):
        d = contiguous_detector(SCOPE, hb_until=1000)
        run(d, [0, 1, 4])
        e2 = Scope(*SCOPE.key.__dict__.values(), "ep-2")
        d.register_epoch(EpochRecord(e2, True, 0, "authenticated-restart"))
        r = d.observe(obs(e2, 0, 50))
        assert r.arrival is Arrival.ACCEPTED_FIRST and r.epoch_transition == "AUTHENTICATED_RESET"
        assert d.active_epoch(KEY) == "ep-2"
        assert d.missing_intervals(SCOPE) == ((2, 3, G.UNKNOWN),)  # never merged across epochs
        assert d.missing_intervals(e2) == ()
        late = d.observe(obs(SCOPE, 2, 60))  # same-epoch late arrival into the ended epoch
        assert late.arrival is Arrival.ACCEPTED_LATE_UNKNOWN
        d.observe(obs(SCOPE, 9, 61))
        d.evaluate(1000, FIX, clock_qualified=CLOCK)
        assert all(s is not G.CONFIRMED_OBSERVABLE for *_, s in d.missing_intervals(SCOPE))
        gid = next(g.gap_id for g in d.gaps(SCOPE) if g.state is G.UNKNOWN)
        with pytest.raises(InvalidTransition):
            d.revise_basis(gid, "custodian", "ref", 1001)  # crossing epochs without proof

    def test_unauthenticated_epoch_change_is_held_and_pauses(self):
        d = contiguous_detector(SCOPE)
        run(d, [0, 3])
        rogue = Scope(*SCOPE.key.__dict__.values(), "ep-rogue")
        r = d.observe(obs(rogue, 0, 5))
        assert r.arrival is Arrival.UNKNOWN_EPOCH and r.epoch_transition == "UNAUTHENTICATED"
        assert d.missing_intervals(SCOPE) == ((1, 2, G.UNKNOWN),)
        assert d.active_epoch(KEY) == "ep-1" and d.held()[-1][1] is Arrival.UNKNOWN_EPOCH
        d.register_epoch(EpochRecord(Scope(*SCOPE.key.__dict__.values(), "ep-unauth"), False))
        assert d.observe(obs(Scope(*SCOPE.key.__dict__.values(), "ep-unauth"), 0)).arrival is Arrival.UNKNOWN_EPOCH
        fresh = contiguous_detector(SCOPE, authenticated=False)
        assert fresh.observe(obs(SCOPE, 0)).arrival is Arrival.UNKNOWN_EPOCH and fresh.scopes() == ()


class TestCheckpoints:
    def test_trusted_checkpoint_opens_tail_interval(self):
        d = contiguous_detector(SCOPE)
        run(d, [0, 1])
        r = d.apply_checkpoint(TrustedCheckpoint(SCOPE, 5, "cp-1", True, 10))
        assert r.arrival is Arrival.ACCEPTED_GAP_OPENED
        assert d.missing_intervals(SCOPE) == ((2, 5, G.PENDING),)
        d.observe(obs(SCOPE, 8, 11))
        assert [x[:2] for x in d.missing_intervals(SCOPE)] == [(2, 5), (6, 7)]
        d.observe(obs(SCOPE, 3, 12))
        assert [x[:2] for x in d.missing_intervals(SCOPE)] == [(2, 2), (4, 5), (6, 7)]
        assert d.checkpoints(SCOPE)[0].reference_id == "cp-1"

    def test_untrusted_stale_or_unscoped_checkpoints_have_no_effect(self):
        d = contiguous_detector(SCOPE)
        run(d, [0, 1, 2])
        assert d.apply_checkpoint(TrustedCheckpoint(SCOPE, 9, "u", False, 1)).arrival is Arrival.REJECTED_INVALID
        assert d.apply_checkpoint(TrustedCheckpoint(SCOPE, 1, "old", True, 1)).gaps_opened == ()
        assert d.apply_checkpoint(TrustedCheckpoint(SCOPE, -3, "bad", True, 1)).arrival is Arrival.REJECTED_INVALID
        assert d.apply_checkpoint(TrustedCheckpoint(SCOPE, 9, "bad", True, 1, b"short")).arrival is Arrival.REJECTED_INVALID
        other = Scope(*SCOPE.key.__dict__.values(), "ep-9")
        assert d.apply_checkpoint(TrustedCheckpoint(other, 9, "x", True, 1)).arrival is Arrival.UNKNOWN_EPOCH
        assert d.missing_intervals(SCOPE) == ()
        nostart = contiguous_detector(SCOPE, start=None)
        assert nostart.apply_checkpoint(TrustedCheckpoint(SCOPE, 9, "x", True, 1)).arrival is Arrival.UNKNOWN_EPOCH
        empty = contiguous_detector(SCOPE)
        empty.apply_checkpoint(TrustedCheckpoint(SCOPE, 3, "x", True, 1))
        assert empty.missing_intervals(SCOPE) == ((0, 3, G.PENDING),)


class TestHeartbeat:
    def test_heartbeat_outcomes(self):
        d = contiguous_detector(SCOPE, heartbeat=(10, 2, 1), hb_until=0)
        d.observe(obs(SCOPE, 0))
        assert d.record_heartbeat(Heartbeat(KEY, "ep-1", 10, "a", False)) is HeartbeatOutcome.IGNORED_UNAUTHENTICATED
        assert d.record_heartbeat(Heartbeat(KEY, "ep-1", 10, "b", True)) is HeartbeatOutcome.ACCEPTED
        assert d.record_heartbeat(Heartbeat(KEY, "ep-1", 10, "b", True)) is HeartbeatOutcome.DUPLICATE
        assert d.record_heartbeat(Heartbeat(KEY, "ep-x", 20, "c", True)) is HeartbeatOutcome.EPOCH_MISMATCH
        assert d.record_heartbeat(Heartbeat(KEY, "ep-1", 5, "d", True)) is HeartbeatOutcome.TIME_REGRESSION
        with pytest.raises(ValidationError):
            d.record_heartbeat(Heartbeat(StreamKey("t", "s", "nohb"), "e", 0, "z", True))

    def test_health_windows(self):
        d = contiguous_detector(SCOPE, heartbeat=(10, 2, 1), hb_until=50)  # beats at 0..50, allowance 13
        mon = d._monitors[KEY]
        assert d.stream_health(KEY, 63) is Health.HEALTHY and d.stream_health(KEY, 64) is Health.SILENT
        assert mon.health_over(5, 60).health is Health.HEALTHY
        a = mon.health_over(5, 100)
        assert a.health is Health.SILENT and a.silent_periods == ((63, 100),)
        assert mon.health_over(-5, 10).health is Health.UNKNOWN
        d.record_heartbeat(Heartbeat(KEY, "ep-1", 90, "late", True))
        assert mon.health_over(0, 95).silent_periods == ((63, 90),)
        assert d.stream_health(StreamKey("t", "s", "x"), 1) is Health.UNKNOWN
        with pytest.raises(ValidationError):
            HeartbeatPolicy(0, 0, 0)

    def test_collector_silence_never_creates_or_confirms_a_gap(self):
        d = contiguous_detector(SCOPE, heartbeat=(10, 0, 0), hb_until=20)
        run(d, [0, 1, 2])
        assert d.evaluate(1_000, FIX, clock_qualified=CLOCK) == []
        assert d.missing_intervals(SCOPE) == ()  # silence is a health signal only
        d.observe(obs(SCOPE, 5, 25))
        d.evaluate(1_000, FIX, clock_qualified=CLOCK)
        (g,) = d.gaps(SCOPE)
        assert g.state is G.UNKNOWN and g.unknown_cause == "COLLECTOR_SILENT"


class TestGracePolicies:
    def test_adaptive_formula(self):
        p = AdaptiveGracePolicy(w_min=5, w_max=100, quantile=Fraction(9, 10), clock_margin=3, policy_id="p")
        hist = [DelaySample(x) for x in range(1, 11)]  # rank ceil(0.9*10)=9 -> 9
        assert p.decide(hist).window == 12 and p.decide(hist).quantile_value == 9
        assert p.decide([DelaySample(0)]).window == 5  # W_min clamp
        assert p.decide([DelaySample(500)]).window == 100  # W_max clamp
        cens = [DelaySample(1)] * 5 + [DelaySample(2, censored=True)] * 5
        dec = p.decide(cens)
        assert dec.window == 100 and dec.censored == 5 and "censored" in dec.note
        assert p.decide([]).window is None
        assert AdaptiveGracePolicy(0, 10, 0.5, 0, "p").decide([DelaySample(4), DelaySample(6)]).window == 4
        # Nearest rank r = ceil(q*n), hand-computed: n=5, q=1/2 -> r=3 -> 3rd smallest of {1,2,7,8,9} = 7.
        five = [DelaySample(d) for d in (9, 1, 8, 2, 7)]
        assert AdaptiveGracePolicy(0, 100, Fraction(1, 2), 0, "p").decide(five).window == 7
        # n=10, q=95/100 -> r=ceil(9.5)=10 -> the maximum, 10 (a floor-based rank would give 9).
        ten = [DelaySample(d) for d in range(1, 11)]
        assert AdaptiveGracePolicy(0, 100, Fraction(95, 100), 0, "p").decide(ten).window == 10
        assert AdaptiveGracePolicy(0, 10, 1, 0, "p").decide([DelaySample(4), DelaySample(6)]).window == 6

    @pytest.mark.parametrize("kw", [dict(w_min=10, w_max=5), dict(quantile=0), dict(quantile=1.5),
                                    dict(quantile=True), dict(quantile=float("nan")), dict(quantile="0.9"),
                                    dict(clock_margin=-1), dict(policy_id="")])
    def test_policy_validation(self, kw):
        args = dict(w_min=1, w_max=10, quantile=0.9, clock_margin=0, policy_id="p") | kw
        with pytest.raises(ValidationError):
            AdaptiveGracePolicy(**args)
        with pytest.raises(ValidationError):
            FixedGracePolicy(-1, "p")
        with pytest.raises(ValidationError):
            DelaySample(-1)

    def test_fixed_comparator(self):
        d = FixedGracePolicy(7, "f").decide([DelaySample(1, True)])
        assert (d.window, d.method, d.censored) == (7, "fixed", 1)


class TestEvaluation:
    def make(self, **kw):
        d = contiguous_detector(SCOPE, hb_until=kw.pop("hb_until", 500), **kw)
        run(d, [0, 3])  # gap [1,2] first seen at t=1
        return d

    def test_pending_until_deadline_then_confirmed(self):
        d = self.make()
        assert d.evaluate(10, FIX, clock_qualified=CLOCK) == []  # 10 < 1 + 10
        (gid, t), = d.evaluate(11, FIX, clock_qualified=CLOCK)
        assert (t.frm, t.to) == (G.PENDING, G.CONFIRMED_OBSERVABLE)
        basis = dict(t.basis)
        assert basis["grace_window"] == 10 and basis["policy"] == "fixed-10" and basis["interval"] == (1, 2)
        assert d.evaluate(12, FIX, clock_qualified=CLOCK) == []

    def test_conditions_that_block_confirmation(self):
        assert self.make().evaluate(100, {}, clock_qualified=CLOCK) == []  # no grace decision: held
        nohist = {KEY: AdaptiveGracePolicy(1, 5, 0.9, 0, "a").decide([])}
        assert self.make().evaluate(100, nohist, clock_qualified=CLOCK) == []
        (_, t), = self.make().evaluate(100, FIX, clock_qualified={KEY: False})
        assert (t.to, t.reason) == (G.UNKNOWN, "CLOCK_UNQUALIFIED")
        (_, t), = self.make().evaluate(100, FIX, clock_qualified={})
        assert t.reason == "CLOCK_UNQUALIFIED"
        (_, t), = self.make(heartbeat=None).evaluate(100, FIX, clock_qualified=CLOCK)
        assert t.reason == "HEALTH_UNKNOWN"
        (_, t), = self.make(hb_until=0).evaluate(100, FIX, clock_qualified=CLOCK)
        assert t.reason == "COLLECTOR_SILENT"

    def test_health_restored_returns_to_pending_with_revised_basis(self):
        d = self.make(hb_until=0)
        d.evaluate(100, FIX, clock_qualified=CLOCK)
        for t in range(100, 300, 10):
            d.record_heartbeat(Heartbeat(KEY, "ep-1", t, f"r{t}", True))
        (_, t), = d.evaluate(150, FIX, clock_qualified=CLOCK)
        assert (t.frm, t.to, t.reason) == (G.UNKNOWN, G.PENDING, "REVISED_BASIS_HEALTH_RESTORED")
        assert d.evaluate(159, FIX, clock_qualified=CLOCK) == []  # new basis 150 + 10
        (_, t), = d.evaluate(160, FIX, clock_qualified=CLOCK)
        assert t.to is G.CONFIRMED_OBSERVABLE

    def test_late_arrival_reopens_confirmed_gap_and_counts_premature_confirmation(self):
        d = self.make()
        d.observe(obs(SCOPE, 8, 2))  # second gap [4,7]
        d.evaluate(50, FIX, clock_qualified=CLOCK)
        r = d.observe(obs(SCOPE, 5, 60))
        assert r.arrival is Arrival.ACCEPTED_LATE_REOPENED
        states = {(g.lo, g.hi): g.state for g in d.gaps(SCOPE)}
        assert states[(5, 5)] is G.DELAYED_RESOLVED
        assert states[(4, 4)] is G.REOPENED and states[(6, 7)] is G.REOPENED
        assert states[(1, 2)] is G.CONFIRMED_OBSERVABLE  # a separate interval record is unaffected
        resolved = next(g for g in d.gaps(SCOPE) if g.lo == 5)
        assert resolved.premature_confirmation and [x.to for x in resolved.history][-2:] == [G.REOPENED,
                                                                                             G.DELAYED_RESOLVED]
        assert d.stats(SCOPE)["premature_confirmations"] == 1
        out = d.evaluate(61, FIX, clock_qualified=CLOCK)
        assert {t.reason for _, t in out} == {"REVISED_BASIS_AFTER_REOPEN"}
        assert {t.to for _, t in d.evaluate(71, FIX, clock_qualified=CLOCK)} == {G.CONFIRMED_OBSERVABLE}
        assert any(g.parent for g in d.history_records(SCOPE))
        assert len(d.history_records(SCOPE)) > len(d.gaps(SCOPE))

    def test_late_after_deadline_without_confirmation(self):
        d = self.make(hb_until=0)
        d.evaluate(5, FIX, clock_qualified=CLOCK)  # records the grace decision, before the deadline
        assert d.observe(obs(SCOPE, 1, 30)).arrival is Arrival.ACCEPTED_LATE_AFTER_DEADLINE
        d.evaluate(100, FIX, clock_qualified=CLOCK)  # silent: gap [2,2] -> UNKNOWN
        assert d.observe(obs(SCOPE, 2, 101)).arrival is Arrival.ACCEPTED_LATE_UNKNOWN
        assert d.missing_intervals(SCOPE) == ()

    def test_close_scope_and_late_arrival_after_closure(self):
        d = self.make(hb_until=0)
        d.evaluate(100, FIX, clock_qualified=CLOCK)
        (g,) = d.gaps(SCOPE)
        t = d.close_scope(g.gap_id, "custodian", "source decommissioned", 101)
        assert t.to is G.CLOSED_SCOPE and d.missing_intervals(SCOPE) == ((1, 2, G.CLOSED_SCOPE),)
        assert d.high_water_mark(SCOPE) == 0
        assert d.observe(obs(SCOPE, 2, 102)).arrival is Arrival.ACCEPTED_LATE_CLOSED_SCOPE
        closed = next(x for x in d.gaps(SCOPE) if x.state is G.CLOSED_SCOPE)
        assert closed.history[-1].reason == "LATE_ARRIVAL_AFTER_CLOSED_SCOPE"  # appended reconsideration
        with pytest.raises(KeyError):
            d.close_scope("nope", "c", "r", 1)

    def test_revise_basis_after_conflict(self):
        d = self.make()
        d.observe(obs(SCOPE, 0, 5, digest=h("conflict")))
        (g,) = d.gaps(SCOPE)
        assert g.state is G.UNKNOWN and g.unknown_cause == "CONFLICT_OBSERVED"
        assert d.evaluate(100, FIX, clock_qualified=CLOCK) == []  # conflict cause needs adjudication
        t = d.revise_basis(g.gap_id, "custodian", "adjudication-17", 100)
        assert t.to is G.PENDING
        (_, t), = d.evaluate(110, FIX, clock_qualified=CLOCK)
        assert t.to is G.CONFIRMED_OBSERVABLE
        with pytest.raises(InvalidTransition):
            d.revise_basis(g.gap_id, "custodian", "again", 111)  # CONFIRMED -> PENDING is not in SM-06
        with pytest.raises(InvalidTransition):
            d.close_scope(g.gap_id, "custodian", "x", 112)  # CONFIRMED -> CLOSED_SCOPE is not in SM-06

    def test_capacity_bound_keeps_dropped_scope_visible(self):
        d = contiguous_detector(SCOPE, cap=3, hb_until=0)
        run(d, [0, 2, 4, 6, 8, 10, 12])
        gaps = d.gaps(SCOPE)
        coarse = [g for g in gaps if g.coarse]
        assert len(coarse) == 1 and coarse[0].state is G.UNKNOWN and coarse[0].unknown_cause == "CAPACITY_EXCEEDED"
        assert (coarse[0].lo, coarse[0].hi) == (7, 11)  # holes beyond the cap stay covered, never dropped
        assert d.observe(obs(SCOPE, 9, 50)).arrival is Arrival.ACCEPTED_IN_COARSE_RANGE
        assert [x[:2] for x in d.missing_intervals(SCOPE)] == [(1, 1), (3, 3), (5, 5)]
        d.evaluate(1_000, FIX, clock_qualified=CLOCK)
        assert next(g for g in d.gaps(SCOPE) if g.coarse).state is G.UNKNOWN


# ---------------------------------------------------------------- heartbeat coverage vs brute force

from hypothesis import given  # noqa: E402
from hypothesis import strategies as st  # noqa: E402


def _covered_everywhere(times: list[int], allowance: int, t0: int, t1: int) -> bool:
    # Independent oracle: with integer inputs every uncovered stretch is an open interval with integer
    # endpoints, so checking every multiple of 1/2 in [t0, t1] is exact.
    x2 = 2 * t0
    while x2 <= 2 * t1:
        x = Fraction(x2, 2)
        if not any(h <= x <= h + allowance for h in times):
            return False
        x2 += 1
    return True


@given(st.lists(st.integers(0, 60), max_size=12), st.integers(1, 8), st.integers(0, 70), st.integers(0, 20),
       st.booleans())
def test_health_over_matches_instant_by_instant_oracle(times, allowance, t0, width, interleave):
    from veritrace_c02.gaps import HeartbeatMonitor
    mon = HeartbeatMonitor(KEY, HeartbeatPolicy(allowance, 0, 0))
    t1 = t0 + width
    for n, t in enumerate(times):
        mon.record(Heartbeat(KEY, "ep-1", t, f"h{n}", True), None)
        if interleave:
            mon.health_over(t0, t1)  # queries between insertions must see the rebuilt index
    got = mon.health_over(t0, t1)
    if not any(t <= t0 for t in times):
        assert got.health is Health.UNKNOWN
    else:
        assert (got.health is Health.HEALTHY) == _covered_everywhere(times, allowance, t0, t1)
        for s, e in got.silent_periods:  # reported periods lie in the window and really are uncovered
            assert t0 <= s <= e <= t1
            mid = Fraction(s + e, 2)
            assert not any(h <= mid <= h + allowance for h in times)
