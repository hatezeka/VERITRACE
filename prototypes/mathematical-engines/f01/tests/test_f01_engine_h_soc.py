"""Engine H preparation for SOC event intake (F01). PD-08 grace stays an explicit EXPERIMENTAL input."""

from __future__ import annotations

import hashlib
import random

import pytest
from conftest import SEED

from veritrace_c02.gaps import Arrival, GapState, Heartbeat, HeartbeatPolicy, MissingEvidenceDetector, Scope, StreamKey
from veritrace_c03 import trust
from veritrace_f01 import h_soc as H

KEY = StreamKey("tenant-a", "edr-1", "process-events")
SCOPE = Scope("tenant-a", "edr-1", "process-events", "ep-1")


def env(seq, *, t=1000, tenant="tenant-a", digest=None, evid=None):
    return {"tenant": tenant, "source": "edr-1", "stream": "process-events", "epoch": "ep-1", "sequence": seq,
            "evidence_id": evid or f"ev-{seq}", "evidence_sha256": digest or hashlib.sha256(b"%d" % seq).hexdigest(),
            "received_at_ms": t}


def intake(start=0):
    s = H.SocIntake(max_open_gaps_per_epoch=10_000)
    s.register_stream(KEY, profile_version="pv-1", epoch="ep-1", start_sequence=start, epoch_basis_ref="auth-1",
                      authenticated=True)
    return s


def test_gap_opens_and_replay_is_duplicate_and_digest_change_is_conflict():
    s = intake()
    assert s.ingest(env(0), authenticated_tenant="tenant-a").arrival is Arrival.ACCEPTED_FIRST
    r = s.ingest(env(3), authenticated_tenant="tenant-a")
    assert r.arrival is Arrival.ACCEPTED_GAP_OPENED and r.gaps_opened
    assert s.ingest(env(3), authenticated_tenant="tenant-a").arrival is Arrival.DUPLICATE  # replayed envelope
    assert [(g.lo, g.hi, g.state) for g in s.detector.gaps(SCOPE)] == [(1, 2, GapState.PENDING)]
    c = s.ingest(env(3, digest="00" * 32), authenticated_tenant="tenant-a").arrival
    assert c is Arrival.CONFLICT_SEQUENCE
    # Engine H rule: a conflicting observation pauses open gaps (CONFLICT_OBSERVED) - completeness becomes UNKNOWN
    assert [(g.lo, g.hi, g.state) for g in s.detector.gaps(SCOPE)] == [(1, 2, GapState.UNKNOWN)]
    assert len(s.detector.conflicts) == 1


def test_foreign_tenant_envelope_is_refused_not_rescoped():
    s = intake()
    with pytest.raises(H.EnvelopeRefused):
        s.ingest(env(0, tenant="tenant-b"), authenticated_tenant="tenant-a")


@pytest.mark.parametrize("field,value", [("sequence", -1), ("sequence", True), ("sequence", 1.0),
                                         ("received_at_ms", -5), ("evidence_sha256", "xyz"),
                                         ("evidence_sha256", "AB" * 31)])
def test_malformed_envelopes_refused_before_engine_h(field, value):
    e = env(1)
    e[field] = value
    with pytest.raises(H.EnvelopeRefused):
        H.to_observation(e, authenticated_tenant="tenant-a")


def test_observation_id_is_replay_stable_and_identity_sensitive():
    a = H.observation_id(env(5))
    assert a == H.observation_id(dict(reversed(list(env(5).items()))))
    assert a != H.observation_id(env(5, t=1001)) and a != H.observation_id(env(6))


def test_without_grace_input_nothing_is_confirmed_or_alertable():
    s = intake()
    s.ingest(env(0), authenticated_tenant="tenant-a")
    s.ingest(env(4), authenticated_tenant="tenant-a")
    calls = []
    real = s.detector.evaluate
    s.detector.evaluate = lambda *a, **k: calls.append(1) or real(*a, **k)
    assert s.evaluate(10**9, None, clock_qualified={KEY: True}) == []
    assert calls == []  # contract: no grace input -> Engine H evaluate is never invoked (no implicit default)
    assert s.alertable(SCOPE) == []
    assert all(g.state is GapState.PENDING for g in s.detector.gaps(SCOPE))


def test_experimental_grace_confirms_only_with_heartbeat_coverage():
    s = intake()
    s.detector.register_heartbeat_policy(KEY, HeartbeatPolicy(10, 0, 0))
    s.ingest(env(0, t=0), authenticated_tenant="tenant-a")
    s.ingest(env(3, t=5), authenticated_tenant="tenant-a")
    grace = H.GraceInput({KEY: 20}, "exp-fixed-20")
    s.evaluate(100, grace, clock_qualified={KEY: True})
    assert s.alertable(SCOPE) == []  # no heartbeats: past the deadline the gap is UNKNOWN, not confirmed
    s2 = intake()
    s2.detector.register_heartbeat_policy(KEY, HeartbeatPolicy(10, 0, 0))
    for t in range(0, 101, 10):
        s2.detector.record_heartbeat(Heartbeat(KEY, "ep-1", t, f"hb-{t}", True))
    s2.ingest(env(0, t=0), authenticated_tenant="tenant-a")
    s2.ingest(env(3, t=5), authenticated_tenant="tenant-a")
    s2.evaluate(100, grace, clock_qualified={KEY: True})
    assert [a["range"] for a in s2.alertable(SCOPE)] == [[1, 2]]


def test_property_intervals_partition_and_late_fill_never_loses_evidence():
    rnd = random.Random(SEED + 60)
    for _ in range(200):
        s = intake()
        seqs = rnd.sample(range(0, 40), rnd.randint(1, 30))
        for k, q in enumerate(seqs):
            s.ingest(env(q, t=k), authenticated_tenant="tenant-a")
        seen = set(seqs)
        hi = max(seqs)
        missing = {q for g in s.detector.gaps(SCOPE, include_terminal=False) for q in range(g.lo, g.hi + 1)}
        assert missing == set(range(0, hi + 1)) - seen
        assert not missing & seen


def test_completeness_feed_to_engine_i_is_produced_by_the_existing_adapter():
    s = intake()
    s.ingest(env(0), authenticated_tenant="tenant-a")
    s.ingest(env(2), authenticated_tenant="tenant-a")
    from veritrace_c02.gaps import StreamProfile, SequenceSemantics
    ev = trust.completeness_from_detector(s.detector, SCOPE, StreamProfile(KEY, SequenceSemantics.CONTIGUOUS, "pv-1"),
                                          None)
    assert isinstance(ev, trust.CompletenessEvidence)
    assert trust.evaluate_completeness(ev).state is not trust.State.VERIFIED  # an open gap is never VERIFIED
