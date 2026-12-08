"""Engine H preparation for SOC event intake and missing-evidence integration (F01; P26 / M14 adapter).

Maps a SOC event envelope to an Engine H `Observation` without changing Engine H semantics.

Contract decisions made here (mathematical, not policy):
  * Identity is (tenant, source, stream, epoch, sequence). The tenant is taken from the AUTHENTICATED
    intake principal; an envelope naming another tenant is refused, never re-scoped.
  * `observation_id` is SHA-256 over the RFC 8785 canonical form of the identity-bearing fields, so a
    replayed envelope is a DUPLICATE in Engine H rather than a second observation, and an envelope whose
    evidence digest differs under the same identity is a CONFLICT (Engine H's own rule).
  * The evidence digest is the Engine A H_E of the exact stored bytes (64 hex), never a SIEM field hash.
  * Times are integer milliseconds supplied by the intake service; event time is an interval, never a point.

Contract decisions NOT made here (left open, PD-08):
  * grace windows, heartbeat cadence, slack and clock qualification. `GraceInput` must be passed
    explicitly and is labelled EXPERIMENTAL; with no grace input `evaluate` is never called, so no gap
    can reach CONFIRMED_OBSERVABLE and nothing is alertable.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Mapping

from veritrace_c02.common import Interval, ValidationError
from veritrace_c02.gaps import (EpochRecord, FixedGracePolicy, GapState, MissingEvidenceDetector, Observation,
                                ObservationResult, Scope, SequenceSemantics, StreamKey, StreamProfile)
from veritrace_math.digest import MalformedDigest, parse_digest
from veritrace_math.jcs import canonicalize_value

ADAPTER_VERSION = "veritrace-f01-h-soc-adapter/1"
ENVELOPE = "veritrace.soc-event/v0-f01-proposal"
_FIELDS = ("tenant", "source", "stream", "epoch", "sequence", "evidence_id", "evidence_sha256", "received_at_ms")


class EnvelopeRefused(ValueError):
    """The envelope cannot be mapped; Engine H was not called."""


@dataclass(frozen=True)
class GraceInput:
    """EXPERIMENTAL grace selection (PD-08 open). Recorded verbatim with every evaluation."""

    windows_ms: Mapping[StreamKey, int]
    policy_id: str
    label: str = "EXPERIMENTAL_PD08_UNRESOLVED"


def observation_id(env: Mapping) -> str:
    ident = {k: env[k] for k in _FIELDS}
    return hashlib.sha256(canonicalize_value(ident)).hexdigest()


def to_observation(env: Mapping, *, authenticated_tenant: str) -> Observation:
    missing = [k for k in _FIELDS if k not in env]
    if missing:
        raise EnvelopeRefused(f"missing fields {missing}")
    if env["tenant"] != authenticated_tenant:
        raise EnvelopeRefused("envelope tenant differs from the authenticated intake tenant")
    seq = env["sequence"]
    if seq is not None and (isinstance(seq, bool) or not isinstance(seq, int) or seq < 0):
        raise EnvelopeRefused("sequence must be a non-negative integer or null")
    rt = env["received_at_ms"]
    if isinstance(rt, bool) or not isinstance(rt, int) or rt < 0:
        raise EnvelopeRefused("received_at_ms must be a non-negative integer")
    try:
        digest = parse_digest(env["evidence_sha256"])
    except MalformedDigest as e:
        raise EnvelopeRefused(f"evidence_sha256: {e}") from e
    interval = None
    if env.get("event_time_ms") is not None:
        lo, hi = env["event_time_ms"]
        interval = Interval(lo, hi)
    try:
        scope = Scope(env["tenant"], env["source"], env["stream"], env["epoch"])
        return Observation(scope, seq, env["evidence_id"], digest, rt, observation_id(env), interval)
    except ValidationError as e:
        raise EnvelopeRefused(str(e)) from e


class SocIntake:
    """Thin, stateless-in-policy wrapper: Engine H owns every state and transition."""

    def __init__(self, *, max_open_gaps_per_epoch: int) -> None:
        """The capacity bound is an explicit deployment input (Engine H has no default; nor does this adapter)."""
        self.detector = MissingEvidenceDetector(max_open_gaps_per_epoch=max_open_gaps_per_epoch)

    def register_stream(self, key: StreamKey, *, profile_version: str, epoch: str, start_sequence: int | None,
                        epoch_basis_ref: str | None, authenticated: bool) -> None:
        self.detector.register_profile(StreamProfile(key, SequenceSemantics.CONTIGUOUS, profile_version))
        self.detector.register_epoch(EpochRecord(Scope(key.tenant, key.source, key.stream, epoch), authenticated,
                                                 start_sequence, epoch_basis_ref))

    def ingest(self, env: Mapping, *, authenticated_tenant: str) -> ObservationResult:
        return self.detector.observe(to_observation(env, authenticated_tenant=authenticated_tenant))

    def evaluate(self, now_ms: int, grace: GraceInput | None, *, clock_qualified: Mapping[StreamKey, bool]):
        """No grace input -> no time-driven transition (fail safe: nothing becomes CONFIRMED_OBSERVABLE)."""
        if grace is None:
            return []
        decisions = {k: FixedGracePolicy(w, grace.policy_id).decide(()) for k, w in grace.windows_ms.items()}
        return self.detector.evaluate(now_ms, decisions, clock_qualified=clock_qualified)

    def alertable(self, scope: Scope) -> list[dict]:
        """Only CONFIRMED_OBSERVABLE gaps are alertable, and only ever with the grace label attached."""
        return [{"gap": g.gap_id, "range": [g.lo, g.hi], "state": g.state.value}
                for g in self.detector.gaps(scope) if g.state is GapState.CONFIRMED_OBSERVABLE]
