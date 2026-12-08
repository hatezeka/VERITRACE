"""Sequence, epoch and replay-boundary classification (pure)."""
from __future__ import annotations

from vt_mec06 import sequence as S

D1, D2 = b"\x01" * 32, b"\x02" * 32


def view(semantics="CONTIGUOUS", hb="DECLARED_INTERVAL", epochs=None, by_seq=None, by_acq=None, hw=None):
    epochs = epochs or {1: S.EpochView(1, "ACTIVE", 0)}
    return S.StreamView(semantics, hb, epochs, by_seq or {}, by_acq or {}, hw)


def c(v, seq, acq="acq.000001", dig=D1, epoch=1, kind="DATA"):
    return S.classify_data(v, epoch_no=epoch, sequence=seq, acquisition_id=acq, digest=dig, kind=kind)


def test_contiguous_next_gap_late_fill_duplicate_conflict():
    assert c(view(), 0).classification == "NEXT"
    d = c(view(hw=4), 9)
    assert (d.outcome, d.classification, d.gap) == ("ADMIT", "GAP", (5, 8))
    assert c(view(hw=9), 6).classification == "LATE_FILL"
    assert c(view(hw=None), 3).gap == (0, 2)                 # first delivery after a missed start
    assert c(view(by_seq={5: D1}, hw=9), 5, acq="acq.other1").outcome == "DUPLICATE"
    assert c(view(by_seq={5: D1}, hw=9), 5, dig=D2).classification == "DIGEST_CONFLICT"
    assert c(view(by_acq={"acq.000001": (5, D1)}, hw=9), 5).outcome == "DUPLICATE"
    assert c(view(by_acq={"acq.000001": (5, D1)}, hw=9), 6).classification == "ACQUISITION_ID_REUSE"
    assert c(view(epochs={1: S.EpochView(1, "ACTIVE", 100)}), 99).classification == "BEFORE_EPOCH_START"


def test_gap_record_bound():
    d = c(view(hw=0), S.LAB_BOUNDS["gap_record_max_span"] + 10)
    assert d.classification == "GAP_UNBOUNDED" and d.outcome == "ADMIT"


def test_monotonic_and_unsupported_never_invent_sequence():
    assert c(view("MONOTONIC", hw=10), 50).classification == "NEXT"
    assert c(view("MONOTONIC", hw=10), 50).gap is None       # no contiguity assumed
    assert c(view("MONOTONIC", hw=10), 3).classification == "REORDERED"
    assert c(view("UNSUPPORTED"), None).classification == "UNSUPPORTED_SEQUENCE"
    assert c(view("UNSUPPORTED"), 4).classification == "SEQUENCE_NOT_IN_PROFILE"
    assert c(view("CONTIGUOUS"), None).classification == "SEQUENCE_REQUIRED"
    assert c(view("UNSUPPORTED", by_acq={"acq.000001": (None, D2)}), None).classification == "DIGEST_CONFLICT"


def test_epoch_boundaries_and_holds():
    ended = {1: S.EpochView(1, "ENDED", 0), 2: S.EpochView(2, "ACTIVE", 0)}
    d = c(view(epochs=ended), 5, epoch=1)
    assert (d.outcome, d.classification, d.policy_decision) == ("HOLD", "LATE_PRIOR_EPOCH", "PD-03")
    assert c(view(epochs=ended, by_seq={5: D1}), 5, epoch=1).outcome == "DUPLICATE"   # replay to closed epoch
    assert c(view(epochs=ended), 0, epoch=3).classification == "EPOCH_NOT_AUTHORIZED"
    assert c(view(), 0, epoch=7).classification == "EPOCH_NOT_AUTHORIZED"
    pend = {1: S.EpochView(1, "ACTIVE", 0), 2: S.EpochView(2, "PENDING_AUTHORIZATION", 0)}
    assert c(view(epochs=pend), 0, epoch=2).outcome == "HOLD"
    assert c(view(epochs={1: S.EpochView(1, "REJECTED", 0), 2: S.EpochView(2, "ACTIVE", 0)}), 0,
             epoch=1).outcome == "REJECT"


def test_heartbeat():
    assert c(view(hb="NONE"), None, kind="HEARTBEAT").classification == "HEARTBEAT_NOT_IN_PROFILE"
    assert c(view(), None, kind="HEARTBEAT").classification == "HEARTBEAT"


def test_restart_rules():
    v = view(hw=10)
    r = S.evaluate_restart(v, prior_epoch_no=1, prior_last_sequence=14, new_epoch_no=2)
    assert r.outcome == "PENDING_AUTHORIZATION" and r.coverage_note == {"kind": "CLAIMED_NOT_DELIVERED", "from": 11,
                                                                         "to": 14}
    assert S.evaluate_restart(v, prior_epoch_no=1, prior_last_sequence=10, new_epoch_no=2).coverage_note is None
    assert S.evaluate_restart(v, prior_epoch_no=1, prior_last_sequence=3, new_epoch_no=2).reason == \
        "PRIOR_LAST_SEQUENCE_BELOW_ACCEPTED"
    assert S.evaluate_restart(v, prior_epoch_no=1, prior_last_sequence=None, new_epoch_no=1).reason == "EPOCH_REUSE"
    two = view(epochs={1: S.EpochView(1, "ENDED", 0), 2: S.EpochView(2, "ACTIVE", 0)})
    assert S.evaluate_restart(two, prior_epoch_no=2, prior_last_sequence=None, new_epoch_no=2).reason == "EPOCH_REUSE"
    assert S.evaluate_restart(two, prior_epoch_no=1, prior_last_sequence=None, new_epoch_no=3).reason == \
        "PRIOR_EPOCH_MISMATCH"
    assert S.evaluate_restart(two, prior_epoch_no=2, prior_last_sequence=None, new_epoch_no=3).coverage_note == \
        {"kind": "PRIOR_LAST_SEQUENCE_UNKNOWN"}
    pend = view(epochs={1: S.EpochView(1, "ACTIVE", 0), 2: S.EpochView(2, "PENDING_AUTHORIZATION", 0)})
    assert S.evaluate_restart(pend, prior_epoch_no=1, prior_last_sequence=None, new_epoch_no=3).reason == \
        "RESTART_ALREADY_PENDING"
