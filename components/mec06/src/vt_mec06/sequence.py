"""Source sequence, epoch and replay-boundary classification (M05 CAP-05-02, ENT-EPOCH, ENT-OBSERVATION).

Pure functions: they take what the store already holds for one (tenant, source, stream) and return a typed
decision. Persistence and locking are the caller's job (``store.CollectorStore`` serializes per stream).

Rules taken from the canonical contracts:

* Preserve exact capture; never invent timestamps or a contiguous sequence for an unsupported source (M05).
* Same replay identity and digest returns the existing state; different bytes are a conflict that never
  replaces the original (SM-01, US-M06-002).
* An epoch change needs authenticated restart evidence with its prior/new relation; epoch numbers are never
  reused; a rejected restart leaves the prior epoch untouched and asserts no clean reset (US-M05-003).
* A jump in a CONTIGUOUS stream is *recorded* as an observed missing range. Nothing is synthesized for it.

What PD-03 has not decided is held, not guessed: late delivery into an ENDED epoch and collector-asserted
restarts both stop at HOLD / PENDING_AUTHORIZATION.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .policy import LAB_BOUNDS, PD03

ADMIT, DUPLICATE, CONFLICT, HOLD, REJECT = "ADMIT", "DUPLICATE", "CONFLICT", "HOLD", "REJECT"


@dataclass(frozen=True)
class EpochView:
    epoch_no: int
    state: str                       # ACTIVE / PENDING_AUTHORIZATION / ENDED / DISPUTED / REJECTED
    start_sequence: int | None       # first expected sequence for CONTIGUOUS streams
    last_sequence_claimed: int | None = None


@dataclass(frozen=True)
class StreamView:
    semantics: str                                   # CONTIGUOUS / MONOTONIC / UNSUPPORTED
    heartbeat_mode: str                              # NONE / DECLARED_INTERVAL
    epochs: dict[int, EpochView]
    accepted_by_seq: dict[int, bytes] = field(default_factory=dict)        # in the submission's epoch
    accepted_by_acq: dict[str, tuple[int | None, bytes]] = field(default_factory=dict)
    high_water: int | None = None                    # max accepted sequence in the submission's epoch

    @property
    def active_epoch(self) -> EpochView | None:
        act = [e for e in self.epochs.values() if e.state == "ACTIVE"]
        return max(act, key=lambda e: e.epoch_no) if act else None


@dataclass(frozen=True)
class Decision:
    outcome: str
    classification: str
    reason: str | None = None
    gap: tuple[int, int] | None = None               # inclusive missing range observed by this submission
    policy_decision: str | None = None

    def as_dict(self) -> dict:
        return {"outcome": self.outcome, "classification": self.classification, "reason": self.reason,
                "gap": list(self.gap) if self.gap else None, "policy_decision": self.policy_decision}


def _dedup(view: StreamView, sequence: int | None, acquisition_id: str, digest: bytes) -> Decision | None:
    prior_acq = view.accepted_by_acq.get(acquisition_id)
    if prior_acq is not None:
        if prior_acq[0] != sequence:
            return Decision(CONFLICT, "ACQUISITION_ID_REUSE", "ACQUISITION_ID_BOUND_TO_OTHER_SEQUENCE")
        return Decision(DUPLICATE, "DUPLICATE") if prior_acq[1] == digest else \
            Decision(CONFLICT, "DIGEST_CONFLICT", "REPLAY_DIGEST_CONFLICT")
    if sequence is not None and sequence in view.accepted_by_seq:
        # The replay identity of a sequenced stream is (stream, epoch, sequence): same digest is the same
        # delivery under another acquisition label; different bytes are a conflict.
        if view.accepted_by_seq[sequence] == digest:
            return Decision(DUPLICATE, "DUPLICATE")
        return Decision(CONFLICT, "DIGEST_CONFLICT", "REPLAY_DIGEST_CONFLICT")
    return None


def classify_data(view: StreamView, *, epoch_no: int, sequence: int | None, acquisition_id: str,
                  digest: bytes, kind: str = "DATA") -> Decision:
    """Classify one DATA or HEARTBEAT submission against the stored stream state."""
    if kind == "HEARTBEAT" and view.heartbeat_mode == "NONE":
        return Decision(REJECT, "HEARTBEAT_NOT_IN_PROFILE", "HEARTBEAT_NOT_IN_PROFILE")
    ep = view.epochs.get(epoch_no)
    if ep is None:
        active = view.active_epoch
        if active is not None and epoch_no > active.epoch_no:
            return Decision(REJECT, "EPOCH_NOT_AUTHORIZED", "EPOCH_REQUIRES_AUTHENTICATED_RESTART")
        return Decision(REJECT, "EPOCH_UNKNOWN", "EPOCH_UNKNOWN")
    if ep.state in ("REJECTED", "DISPUTED"):
        return Decision(REJECT, "EPOCH_NOT_USABLE", f"EPOCH_{ep.state}")
    if ep.state == "PENDING_AUTHORIZATION":
        return Decision(HOLD, "EPOCH_PENDING_AUTHORIZATION", "EPOCH_PENDING_AUTHORIZATION", policy_decision=PD03)

    # Sequence presence must match the profile (no invented sequence for unsupported sources).
    if view.semantics == "UNSUPPORTED" and sequence is not None:
        return Decision(REJECT, "SEQUENCE_NOT_IN_PROFILE", "SEQUENCE_NOT_SUPPORTED_BY_PROFILE")
    if view.semantics != "UNSUPPORTED" and sequence is None and kind == "DATA":
        return Decision(REJECT, "SEQUENCE_REQUIRED", "SEQUENCE_REQUIRED_BY_PROFILE")

    prior = _dedup(view, sequence, acquisition_id, digest)
    if prior is not None:
        return prior

    if ep.state == "ENDED":
        # Late delivery of something never accepted in a closed epoch: PD-03 has not decided admission.
        return Decision(HOLD, "LATE_PRIOR_EPOCH", "PRIOR_EPOCH_LATE_DELIVERY_UNDECIDED", policy_decision=PD03)

    if kind == "HEARTBEAT":
        return Decision(ADMIT, "HEARTBEAT")
    if view.semantics == "UNSUPPORTED":
        return Decision(ADMIT, "UNSUPPORTED_SEQUENCE")
    hw = view.high_water
    if view.semantics == "MONOTONIC":
        if hw is None or sequence > hw:
            return Decision(ADMIT, "NEXT")
        return Decision(ADMIT, "REORDERED")
    # CONTIGUOUS
    start = ep.start_sequence if ep.start_sequence is not None else 0
    if sequence < start:
        return Decision(REJECT, "BEFORE_EPOCH_START", "SEQUENCE_BEFORE_EPOCH_START")
    expected = start if hw is None else hw + 1
    if sequence == expected:
        return Decision(ADMIT, "NEXT")
    if sequence > expected:
        lo, hi = expected, sequence - 1
        if hi - lo + 1 > LAB_BOUNDS["gap_record_max_span"]:
            return Decision(ADMIT, "GAP_UNBOUNDED", "GAP_SPAN_EXCEEDS_RECORD_BOUND", gap=(lo, hi))
        return Decision(ADMIT, "GAP", gap=(lo, hi))
    return Decision(ADMIT, "LATE_FILL")


@dataclass(frozen=True)
class RestartDecision:
    outcome: str                      # PENDING_AUTHORIZATION / REJECT
    reason: str | None
    coverage_note: dict | None = None
    policy_decision: str | None = None


def evaluate_restart(view: StreamView, *, prior_epoch_no: int | None, prior_last_sequence: int | None,
                     new_epoch_no: int) -> RestartDecision:
    """Authenticated restart evidence (already signature-verified) proposing ``new_epoch_no``.

    A valid proposal becomes PENDING_AUTHORIZATION: PD-03 has not approved collector-asserted resets, so a
    separate principal must authorize it. The prior epoch keeps its state until that decision."""
    if new_epoch_no in view.epochs or (view.epochs and new_epoch_no <= max(view.epochs)):
        return RestartDecision(REJECT, "EPOCH_REUSE")
    active = view.active_epoch
    if active is None:
        return RestartDecision(REJECT, "NO_ACTIVE_EPOCH")
    if prior_epoch_no != active.epoch_no:
        return RestartDecision(REJECT, "PRIOR_EPOCH_MISMATCH")
    if any(e.state == "PENDING_AUTHORIZATION" for e in view.epochs.values()):
        return RestartDecision(REJECT, "RESTART_ALREADY_PENDING")
    note = None
    hw = view.high_water
    if prior_last_sequence is not None and view.semantics != "UNSUPPORTED":
        if hw is None or prior_last_sequence > hw:
            lo = (active.start_sequence or 0) if hw is None else hw + 1
            note = {"kind": "CLAIMED_NOT_DELIVERED", "from": lo, "to": prior_last_sequence}
        elif prior_last_sequence < hw:
            return RestartDecision(REJECT, "PRIOR_LAST_SEQUENCE_BELOW_ACCEPTED")
    elif view.semantics != "UNSUPPORTED":
        note = {"kind": "PRIOR_LAST_SEQUENCE_UNKNOWN"}
    return RestartDecision("PENDING_AUTHORIZATION", None, note, PD03)
