"""ENGINE H — observable missing-evidence detection (IN-03; P26 reference prototype).

Canonical sources (full mapping in the C02 engineering report):
- docs/research/MISSING_EVIDENCE_DETECTION_MODEL.md: (tenant, source, stream,
  epoch) identity, authenticated contiguous high-water mark plus sparse received
  set, pending -> delayed-resolved / confirmed observable after grace, duplicate
  vs conflict rule, authenticated epochs, grace formula, heartbeat mechanism E.
- docs/product/STATE_MACHINE_SPECIFICATION.md SM-06 (states and allowed transitions).
- docs/product/INNOVATION_FUNCTIONAL_CONTRACTS.md IN-03, FUNCTIONAL_MODULE_SPECIFICATION.md M14,
  INTERNAL_INTERFACE_SPECIFICATION.md IF-19, CAP-14-02 and DOMAIN_ENTITY_CATALOG.json
  (ENT-GAP, ENT-EPOCH, ENT-STREAM, ENT-OBSERVATION, ENT-INTAKE).

Observability boundary. Receiving sequence j under an authenticated contiguous
protocol proves only that unobserved indices below j were expected in that
scope. Records a source never generated, and tail loss after the last observed
or trusted boundary, cannot be detected. A heartbeat signals telemetry health
only; it never creates or confirms a gap. No threshold is frozen here: grace,
heartbeat cadence, slack, clock qualification and capacity are explicit inputs.
"""

from __future__ import annotations

import bisect
import enum
import math
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Iterable, Mapping, Sequence

from .common import Interval, ValidationError, require_digest, require_id, require_int, require_sequence


# --------------------------------------------------------------------- identity


@dataclass(frozen=True, order=True)
class StreamKey:
    tenant: str
    source: str
    stream: str

    def __post_init__(self) -> None:
        require_id(self.tenant, "tenant")
        require_id(self.source, "source")
        require_id(self.stream, "stream")


@dataclass(frozen=True, order=True)
class Scope:
    """ENT-GAP scope: tenant + source + stream + epoch."""

    tenant: str
    source: str
    stream: str
    epoch: str

    def __post_init__(self) -> None:
        require_id(self.epoch, "epoch")
        StreamKey(self.tenant, self.source, self.stream)

    @property
    def key(self) -> StreamKey:
        return StreamKey(self.tenant, self.source, self.stream)

    def __str__(self) -> str:
        return f"{self.tenant}/{self.source}/{self.stream}/{self.epoch}"


class SequenceSemantics(str, enum.Enum):
    CONTIGUOUS = "CONTIGUOUS"  # authenticated monotonic contiguous sequence contract
    UNSEQUENCED = "UNSEQUENCED"  # no sequence contract: no sequence gap can exist


@dataclass(frozen=True)
class StreamProfile:
    """ENT-STREAM (subset): the approved sequence contract for one stream."""

    key: StreamKey
    semantics: SequenceSemantics
    profile_version: str

    def __post_init__(self) -> None:
        if not isinstance(self.semantics, SequenceSemantics):
            raise ValidationError("semantics must be a SequenceSemantics")
        require_id(self.profile_version, "profile_version")


@dataclass(frozen=True)
class EpochRecord:
    """ENT-EPOCH: authenticated stream epoch. `authenticated` is a caller-supplied
    trusted input (restart evidence verification is outside this engine)."""

    scope: Scope
    authenticated: bool
    start_sequence: int | None = None
    basis_ref: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.authenticated, bool):
            raise ValidationError("authenticated must be bool")
        if self.start_sequence is not None:
            require_sequence(self.start_sequence, "start_sequence")
        if self.authenticated:
            require_id(self.basis_ref, "basis_ref (restart/authentication evidence reference)")


@dataclass(frozen=True)
class Observation:
    """One accepted-intake candidate (ENT-INTAKE / ENT-OBSERVATION subset)."""

    scope: Scope
    sequence: int | None
    evidence_id: str
    digest: bytes
    receipt_time: int
    observation_id: str
    event_interval: Interval | None = None


@dataclass(frozen=True)
class TrustedCheckpoint:
    """Trusted expected-sequence boundary for prototype testing.

    The signed checkpoint encoding is unspecified (C01-07); this is a clearly
    identified trusted reference INPUT. `trusted=False` is ignored.
    """

    scope: Scope
    last_sequence: int
    reference_id: str
    trusted: bool
    received_at: int
    chain_head: bytes | None = None


@dataclass(frozen=True)
class Heartbeat:
    key: StreamKey
    epoch: str
    receipt_time: int
    heartbeat_id: str
    authenticated: bool


@dataclass(frozen=True)
class HeartbeatPolicy:
    """Mechanism E inputs: configured cadence plus bounded slack and clock uncertainty."""

    interval: int
    slack: int
    clock_uncertainty: int

    def __post_init__(self) -> None:
        require_int(self.interval, "interval", minimum=1)
        require_int(self.slack, "slack", minimum=0)
        require_int(self.clock_uncertainty, "clock_uncertainty", minimum=0)

    @property
    def allowance(self) -> int:
        return self.interval + self.slack + self.clock_uncertainty


# ------------------------------------------------------------------------ grace


@dataclass(frozen=True)
class DelaySample:
    delay: int
    censored: bool = False  # never observed to arrive within the validation horizon

    def __post_init__(self) -> None:
        require_int(self.delay, "delay", minimum=0)


@dataclass(frozen=True)
class GraceDecision:
    window: int | None  # None: no admissible estimate -> confirmation is held
    policy_id: str
    method: str
    samples: int = 0
    censored: int = 0
    quantile_value: int | None = None
    note: str = ""


@dataclass(frozen=True)
class AdaptiveGracePolicy:
    """W = min(W_max, max(W_min, Q_q(delay) + clock_margin)) (canonical formula).

    Q_q is the nearest-rank quantile (rank = ceil(q*n)). Censored samples are
    ordered as +infinity, so a quantile that lands on a censored sample yields
    W_max (conservative). No samples yields no window (confirmation held).
    All parameters are preregistered inputs (PD-08); none is defaulted here.
    """

    w_min: int
    w_max: int
    quantile: Fraction | float | int
    clock_margin: int
    policy_id: str

    def __post_init__(self) -> None:
        require_int(self.w_min, "w_min", minimum=0)
        require_int(self.w_max, "w_max", minimum=0)
        require_int(self.clock_margin, "clock_margin", minimum=0)
        if self.w_min > self.w_max:
            raise ValidationError("w_min must be <= w_max")
        q = _as_fraction(self.quantile)
        if not (0 < q <= 1):
            raise ValidationError("quantile must be in (0, 1]")
        require_id(self.policy_id, "policy_id")

    def decide(self, history: Sequence[DelaySample]) -> GraceDecision:
        n = len(history)
        cens = sum(1 for s in history if s.censored)
        if n == 0:
            return GraceDecision(None, self.policy_id, "adaptive", 0, 0, None, "no validation history")
        q = _as_fraction(self.quantile)
        rank = max(1, math.ceil(q * n))
        ordered = sorted((math.inf if s.censored else s.delay) for s in history)
        value = ordered[rank - 1]
        if value == math.inf:
            return GraceDecision(self.w_max, self.policy_id, "adaptive", n, cens, None, "quantile censored; W = W_max")
        w = min(self.w_max, max(self.w_min, int(value) + self.clock_margin))
        return GraceDecision(w, self.policy_id, "adaptive", n, cens, int(value))


@dataclass(frozen=True)
class FixedGracePolicy:
    """Fixed-window comparator required by EXP-05."""

    window: int
    policy_id: str

    def __post_init__(self) -> None:
        require_int(self.window, "window", minimum=0)
        require_id(self.policy_id, "policy_id")

    def decide(self, history: Sequence[DelaySample] = ()) -> GraceDecision:
        return GraceDecision(self.window, self.policy_id, "fixed", len(history),
                             sum(1 for s in history if s.censored))


def _as_fraction(q: object) -> Fraction:
    if isinstance(q, bool):
        raise ValidationError("quantile must be numeric")
    if isinstance(q, Fraction):
        return q
    if isinstance(q, int):
        return Fraction(q)
    if isinstance(q, float):
        if not math.isfinite(q):
            raise ValidationError("quantile must be finite")
        return Fraction(repr(q))
    raise ValidationError("quantile must be a Fraction, float or int")


# ------------------------------------------------------------------- heartbeat


class Health(str, enum.Enum):
    HEALTHY = "HEALTHY"
    SILENT = "SILENT"  # collector silence: a telemetry-health signal, not evidence loss
    UNKNOWN = "UNKNOWN"  # no heartbeat contract or no heartbeat before the window


class HeartbeatOutcome(str, enum.Enum):
    ACCEPTED = "ACCEPTED"
    DUPLICATE = "DUPLICATE"
    IGNORED_UNAUTHENTICATED = "IGNORED_UNAUTHENTICATED"
    EPOCH_MISMATCH = "EPOCH_MISMATCH"
    TIME_REGRESSION = "TIME_REGRESSION"


@dataclass(frozen=True)
class HealthAssessment:
    health: Health
    window: tuple[int, int]
    silent_periods: tuple[tuple[int, int], ...]
    heartbeats_used: int


class HeartbeatMonitor:
    """Heartbeat liveness for one stream (mechanism E). Health only; never evidence absence."""

    def __init__(self, key: StreamKey, policy: HeartbeatPolicy) -> None:
        self.key, self.policy = key, policy
        self._times: list[int] = []
        self._ids: set[str] = set()
        self._max_time: int | None = None
        # Silent periods between consecutive heartbeats (p + allowance, q), kept sorted by q and rebuilt
        # lazily after an insertion, so a coverage query costs O(log H + k) instead of O(H).
        self._silent_ends: list[int] = []
        self._silent_starts: list[int] = []
        self._dirty = False
        self.anomalies: list[tuple[str, HeartbeatOutcome]] = []

    def record(self, hb: Heartbeat, active_epoch: str | None) -> HeartbeatOutcome:
        require_int(hb.receipt_time, "heartbeat.receipt_time")
        require_id(hb.heartbeat_id, "heartbeat_id")
        if not hb.authenticated:
            self.anomalies.append((hb.heartbeat_id, HeartbeatOutcome.IGNORED_UNAUTHENTICATED))
            return HeartbeatOutcome.IGNORED_UNAUTHENTICATED
        if hb.heartbeat_id in self._ids:
            return HeartbeatOutcome.DUPLICATE
        if active_epoch is not None and hb.epoch != active_epoch:
            self.anomalies.append((hb.heartbeat_id, HeartbeatOutcome.EPOCH_MISMATCH))
            return HeartbeatOutcome.EPOCH_MISMATCH
        self._ids.add(hb.heartbeat_id)
        outcome = HeartbeatOutcome.ACCEPTED
        if self._max_time is not None and hb.receipt_time < self._max_time - self.policy.clock_uncertainty:
            self.anomalies.append((hb.heartbeat_id, HeartbeatOutcome.TIME_REGRESSION))
            outcome = HeartbeatOutcome.TIME_REGRESSION  # retained, but flagged
        bisect.insort(self._times, hb.receipt_time)
        self._dirty = True
        self._max_time = hb.receipt_time if self._max_time is None else max(self._max_time, hb.receipt_time)
        return outcome

    def status_at(self, now: int) -> Health:
        i = bisect.bisect_right(self._times, now)
        if i == 0:
            return Health.UNKNOWN
        return Health.HEALTHY if now <= self._times[i - 1] + self.policy.allowance else Health.SILENT

    def _rebuild(self) -> None:
        a, t = self.policy.allowance, self._times
        pairs = [(p + a, q) for p, q in zip(t, t[1:]) if q - p > a]
        self._silent_starts = [x for x, _ in pairs]
        self._silent_ends = [y for _, y in pairs]
        self._dirty = False

    def health_over(self, t0: int, t1: int) -> HealthAssessment:
        """HEALTHY iff authenticated heartbeats cover every instant of [t0, t1] within the allowance.

        Uses the last heartbeat at or before t0 and every heartbeat up to t1. A silent period is a
        stretch longer than the allowance with no heartbeat; periods are reported clipped to [t0, t1].
        """
        a = self.policy.allowance
        i = bisect.bisect_right(self._times, t0)
        if i == 0:
            return HealthAssessment(Health.UNKNOWN, (t0, t1), (), 0)
        if self._dirty:
            self._rebuild()
        j = bisect.bisect_right(self._times, t1)
        # Silent periods between consecutive heartbeats inside the window end at a heartbeat q with
        # t0 < q <= t1 (q is never later than the last heartbeat at or before t1).
        lo = bisect.bisect_right(self._silent_ends, t0)
        hi = bisect.bisect_right(self._silent_ends, t1)
        silent = [(max(self._silent_starts[k], t0), self._silent_ends[k]) for k in range(lo, hi)]
        last = self._times[j - 1]
        if last + a < t1:
            silent.append((max(last + a, t0), t1))
        return HealthAssessment(Health.SILENT if silent else Health.HEALTHY, (t0, t1), tuple(silent), j - i + 1)


# -------------------------------------------------------------------- SM-06


class GapState(str, enum.Enum):
    PENDING = "PENDING"
    DELAYED_RESOLVED = "DELAYED_RESOLVED"
    UNKNOWN = "UNKNOWN"
    CONFIRMED_OBSERVABLE = "CONFIRMED_OBSERVABLE"
    REOPENED = "REOPENED"
    CLOSED_SCOPE = "CLOSED_SCOPE"


G = GapState
# Literal transcription of the SM-06 "Allowed transition" table.
ALLOWED_TRANSITIONS: Mapping[GapState, frozenset[GapState]] = {
    G.PENDING: frozenset({G.DELAYED_RESOLVED, G.CONFIRMED_OBSERVABLE, G.UNKNOWN, G.REOPENED}),
    G.CONFIRMED_OBSERVABLE: frozenset({G.UNKNOWN, G.REOPENED}),
    G.UNKNOWN: frozenset({G.PENDING, G.DELAYED_RESOLVED, G.CLOSED_SCOPE}),
    G.REOPENED: frozenset({G.PENDING, G.DELAYED_RESOLVED, G.CLOSED_SCOPE}),
    G.DELAYED_RESOLVED: frozenset(),
    G.CLOSED_SCOPE: frozenset(),
}
OPEN_STATES = frozenset({G.PENDING, G.UNKNOWN, G.CONFIRMED_OBSERVABLE, G.REOPENED})
TERMINAL_STATES = frozenset({G.DELAYED_RESOLVED, G.CLOSED_SCOPE})

# Directive vocabulary -> canonical SM-06 states (the canonical names are used).
DIRECTIVE_STATE_MAP: Mapping[str, GapState] = {
    "PENDING": G.PENDING, "RESOLVED": G.DELAYED_RESOLVED, "CONFIRMED": G.CONFIRMED_OBSERVABLE,
}


class InvalidTransition(ValueError):
    pass


@dataclass(frozen=True)
class Transition:
    frm: GapState | None
    to: GapState | None
    at: int
    reason: str
    basis: tuple[tuple[str, object], ...] = ()


@dataclass
class GapRecord:
    gap_id: str
    scope: Scope
    lo: int
    hi: int
    state: GapState
    first_seen: int
    basis_time: int
    revealed_by: str
    parent: str | None = None
    coarse: bool = False
    unknown_cause: str | None = None
    premature_confirmation: bool = False
    superseded_by: tuple[str, ...] = ()
    history: list[Transition] = field(default_factory=list)

    @property
    def size(self) -> int:
        return self.hi - self.lo + 1


def transition(gap: GapRecord, to: GapState, at: int, reason: str, **basis: object) -> Transition:
    """The only function that changes a gap state. Refuses anything outside SM-06."""
    if to not in ALLOWED_TRANSITIONS[gap.state]:
        raise InvalidTransition(f"{gap.state.value} -> {to.value} is not an SM-06 transition")
    t = Transition(gap.state, to, at, reason, tuple(sorted(basis.items())))
    gap.history.append(t)
    gap.state = to
    return t


@dataclass(frozen=True)
class GapView:
    gap_id: str
    scope: Scope
    lo: int
    hi: int
    state: GapState
    first_seen: int
    basis_time: int
    revealed_by: str
    parent: str | None
    coarse: bool
    unknown_cause: str | None
    premature_confirmation: bool
    superseded_by: tuple[str, ...]
    history: tuple[Transition, ...]

    @property
    def size(self) -> int:
        return self.hi - self.lo + 1


def _late_into_closed(g: GapRecord) -> set[int]:
    return {int(dict(t.basis)["sequence"]) for t in g.history if t.reason == "LATE_ARRIVAL_AFTER_CLOSED_SCOPE"}


def _view(g: GapRecord) -> GapView:
    return GapView(g.gap_id, g.scope, g.lo, g.hi, g.state, g.first_seen, g.basis_time, g.revealed_by, g.parent,
                   g.coarse, g.unknown_cause, g.premature_confirmation, g.superseded_by, tuple(g.history))


# --------------------------------------------------------------- observations


class Arrival(str, enum.Enum):
    """LOCAL PROTOTYPE classification vocabulary (not a product API contract)."""

    ACCEPTED_FIRST = "ACCEPTED_FIRST"
    ACCEPTED_IN_ORDER = "ACCEPTED_IN_ORDER"
    ACCEPTED_GAP_OPENED = "ACCEPTED_GAP_OPENED"
    ACCEPTED_BELOW_FIRST_OBSERVED = "ACCEPTED_BELOW_FIRST_OBSERVED"
    ACCEPTED_OUT_OF_ORDER = "ACCEPTED_OUT_OF_ORDER"  # filled a PENDING hole before its known deadline
    ACCEPTED_LATE_AFTER_DEADLINE = "ACCEPTED_LATE_AFTER_DEADLINE"  # PENDING hole, known deadline passed
    ACCEPTED_LATE_REOPENED = "ACCEPTED_LATE_REOPENED"  # filled a CONFIRMED hole: premature confirmation
    ACCEPTED_LATE_UNKNOWN = "ACCEPTED_LATE_UNKNOWN"  # filled an UNKNOWN or REOPENED hole
    ACCEPTED_LATE_CLOSED_SCOPE = "ACCEPTED_LATE_CLOSED_SCOPE"
    ACCEPTED_IN_COARSE_RANGE = "ACCEPTED_IN_COARSE_RANGE"
    ACCEPTED_UNSEQUENCED = "ACCEPTED_UNSEQUENCED"
    DUPLICATE = "DUPLICATE"
    CONFLICT_SEQUENCE = "CONFLICT_SEQUENCE"
    CONFLICT_IDENTITY = "CONFLICT_IDENTITY"
    REJECTED_INVALID = "REJECTED_INVALID"
    REJECTED_BEFORE_EPOCH_START = "REJECTED_BEFORE_EPOCH_START"
    UNKNOWN_EPOCH = "UNKNOWN_EPOCH"
    UNKNOWN_STREAM = "UNKNOWN_STREAM"


ACCEPTED = frozenset(a for a in Arrival if a.value.startswith("ACCEPTED"))


@dataclass(frozen=True)
class ObservationResult:
    arrival: Arrival
    scope: Scope | None
    detail: str = ""
    gaps_opened: tuple[str, ...] = ()
    transitions: tuple[tuple[str, Transition], ...] = ()
    epoch_transition: str | None = None


@dataclass(frozen=True)
class ConflictRecord:
    kind: Arrival
    scope: Scope
    sequence: int | None
    evidence_id: str
    original: tuple[str, bytes]  # (observation id, digest) retained
    competing: tuple[str, bytes]


class _Board:
    """Sparse scoreboard for one (tenant, source, stream, epoch)."""

    def __init__(self, scope: Scope, epoch: EpochRecord) -> None:
        self.scope = scope
        self.epoch = epoch
        self.start = epoch.start_sequence
        self.accepted: dict[int, tuple[bytes, str, str, int]] = {}  # seq -> (digest, evidence, obs id, receipt)
        self.min_seen: int | None = None
        self.max_seen: int | None = None
        self.frontier: int | None = None  # highest sequence observed or expected
        self.starts: list[int] = []  # sorted lo of OPEN gap records
        self.open: dict[int, GapRecord] = {}
        self.closed_starts: list[int] = []
        self.closed: dict[int, GapRecord] = {}
        self.archive: list[GapRecord] = []
        self.counter = 0
        self.checkpoints: list[TrustedCheckpoint] = []
        self.stats = {"duplicates": 0, "conflicts": 0, "late": 0, "out_of_order": 0,
                      "premature_confirmations": 0, "reopened": 0}

    def new_id(self, lo: int, hi: int) -> str:
        self.counter += 1
        return f"gap:{self.scope}:{lo}-{hi}#{self.counter}"

    def find(self, starts: list[int], table: dict[int, GapRecord], k: int) -> GapRecord | None:
        i = bisect.bisect_right(starts, k) - 1
        if i >= 0:
            g = table[starts[i]]
            if g.lo <= k <= g.hi:
                return g
        return None

    def add_open(self, g: GapRecord) -> None:
        bisect.insort(self.starts, g.lo)
        self.open[g.lo] = g

    def remove_open(self, g: GapRecord) -> None:
        i = bisect.bisect_left(self.starts, g.lo)
        del self.starts[i]
        del self.open[g.lo]

    def add_closed(self, g: GapRecord) -> None:
        bisect.insort(self.closed_starts, g.lo)
        self.closed[g.lo] = g

    def high_water_mark(self) -> int | None:
        base = self.start if self.start is not None else self.min_seen
        if base is None:
            return None
        lows = [x[0] for x in (self.starts, self.closed_starts) if x]
        if lows:
            return min(lows) - 1
        if self.max_seen is None:
            return base - 1
        return self.max_seen


class MissingEvidenceDetector:
    """Engine H. One instance may hold many tenants, sources, streams and epochs; all isolated."""

    def __init__(self, *, max_open_gaps_per_epoch: int) -> None:
        require_int(max_open_gaps_per_epoch, "max_open_gaps_per_epoch", minimum=1)
        self.cap = max_open_gaps_per_epoch
        self._profiles: dict[StreamKey, StreamProfile] = {}
        self._epochs: dict[Scope, EpochRecord] = {}
        self._boards: dict[Scope, _Board] = {}
        self._active: dict[StreamKey, str] = {}
        self._ended: set[Scope] = set()
        self._identity: dict[tuple[str, str], tuple[Scope, int | None, bytes, str]] = {}
        self._unsequenced: dict[StreamKey, dict[str, bytes]] = {}
        self._held: list[tuple[Observation, Arrival, str]] = []  # observations outside any trusted scope
        self._monitors: dict[StreamKey, HeartbeatMonitor] = {}
        self._last_grace: dict[StreamKey, GraceDecision] = {}
        self.conflicts: list[ConflictRecord] = []
        self.epoch_events: list[tuple[StreamKey, str, str, str]] = []  # (key, from, to, kind)

    # ------------------------------------------------------------ configuration

    def register_profile(self, profile: StreamProfile) -> None:
        if profile.key in self._profiles and self._profiles[profile.key] != profile:
            raise ValidationError("a different active profile already exists for this stream")
        self._profiles[profile.key] = profile

    def register_epoch(self, record: EpochRecord) -> None:
        """Register an epoch. Reusing an epoch ID with different context is refused (ENT-EPOCH)."""
        if not isinstance(record, EpochRecord):
            raise ValidationError("record must be an EpochRecord")
        prev = self._epochs.get(record.scope)
        if prev is not None and prev != record:
            raise ValidationError("epoch ID reuse with different context is not allowed")
        self._epochs[record.scope] = record

    def register_heartbeat_policy(self, key: StreamKey, policy: HeartbeatPolicy) -> None:
        if key in self._monitors:
            raise ValidationError("heartbeat policy already registered for this stream")
        self._monitors[key] = HeartbeatMonitor(key, policy)

    # ------------------------------------------------------------------ helpers

    def _board(self, scope: Scope) -> _Board:
        b = self._boards.get(scope)
        if b is None:
            b = self._boards[scope] = _Board(scope, self._epochs[scope])
        return b

    def _pause(self, board: _Board, cause: str, at: int, states: Iterable[GapState] = (G.PENDING, G.CONFIRMED_OBSERVABLE)) -> list[tuple[str, Transition]]:
        out = []
        states = frozenset(states)
        for lo in list(board.starts):
            g = board.open[lo]
            if g.state in states and not g.coarse:
                out.append((g.gap_id, transition(g, G.UNKNOWN, at, cause)))
                g.unknown_cause = cause
        return out

    def _open_gap(self, board: _Board, lo: int, hi: int, at: int, revealed_by: str) -> tuple[str, list]:
        """Open a pending interval, or extend the coarse capacity record (never silently dropped)."""
        if len(board.starts) >= self.cap:
            last = board.open[board.starts[-1]]
            first = board.open[board.starts[0]]
            if last.coarse and lo > last.hi:  # new range above every record: widen the top coarse record
                last.hi = hi
                last.history.append(Transition(last.state, last.state, at, "COARSE_EXTENDED", (("to", hi),)))
                return last.gap_id, []
            if first.coarse and hi < first.lo:  # new range below every record: widen the bottom coarse record
                board.remove_open(first)
                first.lo = lo
                first.history.append(Transition(first.state, first.state, at, "COARSE_EXTENDED", (("from", lo),)))
                board.add_open(first)
                return first.gap_id, []
            g = GapRecord(board.new_id(lo, hi), board.scope, lo, hi, G.PENDING, at, at, revealed_by, coarse=True)
            g.history.append(Transition(None, G.PENDING, at, "OPENED_COARSE"))
            t = transition(g, G.UNKNOWN, at, "CAPACITY_EXCEEDED")
            g.unknown_cause = "CAPACITY_EXCEEDED"
            board.add_open(g)
            return g.gap_id, [(g.gap_id, t)]
        g = GapRecord(board.new_id(lo, hi), board.scope, lo, hi, G.PENDING, at, at, revealed_by)
        g.history.append(Transition(None, G.PENDING, at, "OPENED", (("revealed_by", revealed_by),)))
        board.add_open(g)
        return g.gap_id, []

    def _fill(self, board: _Board, g: GapRecord, k: int, obs: Observation) -> tuple[Arrival, list]:
        if g.coarse:
            return Arrival.ACCEPTED_IN_COARSE_RANGE, []
        key = board.scope.key
        at = obs.receipt_time
        trans: list[tuple[str, Transition]] = []
        prior = g.state
        board.remove_open(g)
        children = []
        for lo, hi in ((g.lo, k - 1), (k + 1, g.hi)):
            if lo <= hi:
                c = GapRecord(board.new_id(lo, hi), g.scope, lo, hi, g.state, g.first_seen, g.basis_time,
                              g.revealed_by, parent=g.gap_id, unknown_cause=g.unknown_cause,
                              premature_confirmation=g.premature_confirmation, history=list(g.history))
                c.history.append(Transition(c.state, c.state, at, "SPLIT", (("from", g.gap_id),)))
                if c.state is G.CONFIRMED_OBSERVABLE:
                    trans.append((c.gap_id, transition(c, G.REOPENED, at, "SIBLING_LATE_ARRIVAL",
                                                       observation=obs.observation_id)))
                board.add_open(c)
                children.append(c)
        piece = GapRecord(board.new_id(k, k), g.scope, k, k, g.state, g.first_seen, g.basis_time, g.revealed_by,
                          parent=g.gap_id, unknown_cause=g.unknown_cause, history=list(g.history))
        piece.history.append(Transition(piece.state, piece.state, at, "SPLIT", (("from", g.gap_id),)))
        if prior is G.CONFIRMED_OBSERVABLE:
            trans.append((piece.gap_id, transition(piece, G.REOPENED, at, "LATE_ARRIVAL_AFTER_CONFIRMATION",
                                                   observation=obs.observation_id)))
            piece.premature_confirmation = True
            board.stats["premature_confirmations"] += 1
            board.stats["reopened"] += 1
        trans.append((piece.gap_id, transition(piece, G.DELAYED_RESOLVED, at, "MATCHING_LATE_ARRIVAL",
                                               observation=obs.observation_id, receipt=at)))
        g.superseded_by = tuple(c.gap_id for c in children) + (piece.gap_id,)
        board.archive.extend([g, piece])
        if prior is G.CONFIRMED_OBSERVABLE:
            arrival = Arrival.ACCEPTED_LATE_REOPENED
            board.stats["late"] += 1
        elif prior in (G.UNKNOWN, G.REOPENED):
            arrival = Arrival.ACCEPTED_LATE_UNKNOWN
            board.stats["late"] += 1
        else:
            dec = self._last_grace.get(key)
            if dec is not None and dec.window is not None and at >= g.basis_time + dec.window:
                arrival = Arrival.ACCEPTED_LATE_AFTER_DEADLINE
                board.stats["late"] += 1
            else:
                arrival = Arrival.ACCEPTED_OUT_OF_ORDER
                board.stats["out_of_order"] += 1
        return arrival, trans

    # ------------------------------------------------------------- observation

    def observe(self, obs: Observation) -> ObservationResult:
        try:
            if not isinstance(obs, Observation) or not isinstance(obs.scope, Scope):
                raise ValidationError("observation must be an Observation with a Scope")
            require_id(obs.evidence_id, "evidence_id")
            require_id(obs.observation_id, "observation_id")
            require_int(obs.receipt_time, "receipt_time")
            digest = require_digest(obs.digest, "digest")
            if obs.event_interval is not None and not isinstance(obs.event_interval, Interval):
                raise ValidationError("event_interval must be an Interval")
            profile = self._profiles.get(obs.scope.key)
            if profile is not None and profile.semantics is SequenceSemantics.CONTIGUOUS:
                k = require_sequence(obs.sequence)
            elif profile is not None and obs.sequence is not None:
                raise ValidationError("an unsequenced stream must not carry a sequence")
        except ValidationError as e:
            return ObservationResult(Arrival.REJECTED_INVALID, getattr(obs, "scope", None), str(e))
        scope, key = obs.scope, obs.scope.key
        if profile is None:
            self._held.append((obs, Arrival.UNKNOWN_STREAM, "no approved stream profile"))
            return ObservationResult(Arrival.UNKNOWN_STREAM, scope, "no approved stream profile; availability unknown")
        if profile.semantics is SequenceSemantics.UNSEQUENCED:
            return self._observe_unsequenced(obs, digest)

        # ---- epoch handling (only an authenticated epoch may reset continuity)
        record = self._epochs.get(scope)
        active = self._active.get(key)
        trans: list[tuple[str, Transition]] = []
        epoch_event = None
        if record is None or not record.authenticated:
            if active is not None and active != scope.epoch:
                trans += self._pause(self._board(Scope(key.tenant, key.source, key.stream, active)),
                                     "UNAUTHENTICATED_EPOCH_CHANGE", obs.receipt_time)
                self.epoch_events.append((key, active, scope.epoch, "UNEXPECTED_UNAUTHENTICATED"))
            self._held.append((obs, Arrival.UNKNOWN_EPOCH, "epoch not registered or not authenticated"))
            return ObservationResult(Arrival.UNKNOWN_EPOCH, scope,
                                     "epoch not authenticated: observation held, no gap inference",
                                     transitions=tuple(trans), epoch_transition="UNAUTHENTICATED" if active else None)
        if active is None:
            self._active[key] = scope.epoch
        elif active != scope.epoch:
            if scope in self._ended:
                pass  # late arrival into an ended authenticated epoch: same-epoch processing below
            else:
                old = Scope(key.tenant, key.source, key.stream, active)
                trans += self._pause(self._board(old), "EPOCH_RESET", obs.receipt_time)
                self._ended.add(old)
                self._active[key] = scope.epoch
                self.epoch_events.append((key, active, scope.epoch, "AUTHENTICATED_RESET"))
                epoch_event = "AUTHENTICATED_RESET"

        board = self._board(scope)
        # ---- duplicate / conflict (same key: same digest duplicate, different digest conflict)
        prev = board.accepted.get(k)
        if prev is not None:
            if prev[0] == digest and prev[1] == obs.evidence_id:
                board.stats["duplicates"] += 1
                return ObservationResult(Arrival.DUPLICATE, scope, "same key and digest; no new record",
                                         transitions=tuple(trans), epoch_transition=epoch_event)
            board.stats["conflicts"] += 1
            self.conflicts.append(ConflictRecord(Arrival.CONFLICT_SEQUENCE, scope, k, obs.evidence_id,
                                                 (prev[2], prev[0]), (obs.observation_id, digest)))
            trans += self._pause(board, "CONFLICT_OBSERVED", obs.receipt_time)
            return ObservationResult(Arrival.CONFLICT_SEQUENCE, scope,
                                     "same key, different content: original retained, dispute recorded",
                                     transitions=tuple(trans), epoch_transition=epoch_event)
        ident = self._identity.get((scope.tenant, obs.evidence_id))
        if ident is not None:
            board.stats["conflicts"] += 1
            self.conflicts.append(ConflictRecord(Arrival.CONFLICT_IDENTITY, scope, k, obs.evidence_id,
                                                 (ident[3], ident[2]), (obs.observation_id, digest)))
            trans += self._pause(board, "CONFLICT_OBSERVED", obs.receipt_time)
            return ObservationResult(Arrival.CONFLICT_IDENTITY, scope,
                                     "evidence identity already bound to another position or content; "
                                     "not counted as recovery", transitions=tuple(trans), epoch_transition=epoch_event)
        if board.start is not None and k < board.start:
            return ObservationResult(Arrival.REJECTED_BEFORE_EPOCH_START, scope,
                                     "sequence precedes the authenticated epoch start", transitions=tuple(trans),
                                     epoch_transition=epoch_event)

        # ---- acceptance and gap bookkeeping
        opened: list[str] = []
        g = board.find(board.starts, board.open, k)
        if g is not None:
            arrival, t2 = self._fill(board, g, k, obs)
            trans += t2
        elif board.frontier is None:
            arrival = Arrival.ACCEPTED_FIRST
            if board.start is not None and k > board.start:
                gid, t2 = self._open_gap(board, board.start, k - 1, obs.receipt_time, obs.observation_id)
                opened.append(gid)
                trans += t2
                arrival = Arrival.ACCEPTED_GAP_OPENED
            board.frontier = k
        elif k > board.frontier:
            if k > board.frontier + 1:
                gid, t2 = self._open_gap(board, board.frontier + 1, k - 1, obs.receipt_time, obs.observation_id)
                opened.append(gid)
                trans += t2
                arrival = Arrival.ACCEPTED_GAP_OPENED
            else:
                arrival = Arrival.ACCEPTED_IN_ORDER
            board.frontier = k
        elif board.start is None and board.min_seen is not None and k < board.min_seen:
            arrival = Arrival.ACCEPTED_BELOW_FIRST_OBSERVED
            if k + 1 <= board.min_seen - 1:
                gid, t2 = self._open_gap(board, k + 1, board.min_seen - 1, obs.receipt_time, obs.observation_id)
                opened.append(gid)
                trans += t2
        else:
            c = board.find(board.closed_starts, board.closed, k)
            if c is None:  # pragma: no cover - structural invariant
                raise AssertionError("sequence below frontier outside every known interval")
            c.history.append(Transition(c.state, c.state, obs.receipt_time, "LATE_ARRIVAL_AFTER_CLOSED_SCOPE",
                                        (("observation", obs.observation_id), ("sequence", k))))
            arrival = Arrival.ACCEPTED_LATE_CLOSED_SCOPE
            board.stats["late"] += 1
        board.accepted[k] = (digest, obs.evidence_id, obs.observation_id, obs.receipt_time)
        board.min_seen = k if board.min_seen is None else min(board.min_seen, k)
        board.max_seen = k if board.max_seen is None else max(board.max_seen, k)
        self._identity[(scope.tenant, obs.evidence_id)] = (scope, k, digest, obs.observation_id)
        return ObservationResult(arrival, scope, "", tuple(opened), tuple(trans), epoch_event)

    def _observe_unsequenced(self, obs: Observation, digest: bytes) -> ObservationResult:
        seen = self._unsequenced.setdefault(obs.scope.key, {})
        prev = seen.get(obs.evidence_id)
        if prev is not None:
            if prev == digest:
                return ObservationResult(Arrival.DUPLICATE, obs.scope, "same identity and digest")
            self.conflicts.append(ConflictRecord(Arrival.CONFLICT_IDENTITY, obs.scope, None, obs.evidence_id,
                                                 ("", prev), (obs.observation_id, digest)))
            return ObservationResult(Arrival.CONFLICT_IDENTITY, obs.scope, "same identity, different digest")
        ident = self._identity.get((obs.scope.tenant, obs.evidence_id))
        if ident is not None:
            self.conflicts.append(ConflictRecord(Arrival.CONFLICT_IDENTITY, obs.scope, None, obs.evidence_id,
                                                 (ident[3], ident[2]), (obs.observation_id, digest)))
            return ObservationResult(Arrival.CONFLICT_IDENTITY, obs.scope, "identity bound elsewhere")
        seen[obs.evidence_id] = digest
        self._identity[(obs.scope.tenant, obs.evidence_id)] = (obs.scope, None, digest, obs.observation_id)
        return ObservationResult(Arrival.ACCEPTED_UNSEQUENCED, obs.scope,
                                 "no sequence contract: completeness is not observable")

    # ------------------------------------------------------ checkpoint / heartbeat

    def apply_checkpoint(self, cp: TrustedCheckpoint) -> ObservationResult:
        """Open the tail interval up to a trusted expected-sequence boundary."""
        try:
            require_sequence(cp.last_sequence, "last_sequence")
            require_id(cp.reference_id, "reference_id")
            require_int(cp.received_at, "received_at")
            if cp.chain_head is not None:
                require_digest(cp.chain_head, "chain_head")
        except ValidationError as e:
            return ObservationResult(Arrival.REJECTED_INVALID, cp.scope, str(e))
        if cp.trusted is not True:
            return ObservationResult(Arrival.REJECTED_INVALID, cp.scope, "untrusted checkpoint reference ignored")
        record = self._epochs.get(cp.scope)
        profile = self._profiles.get(cp.scope.key)
        if record is None or not record.authenticated or profile is None \
                or profile.semantics is not SequenceSemantics.CONTIGUOUS:
            return ObservationResult(Arrival.UNKNOWN_EPOCH, cp.scope, "checkpoint scope is not an authenticated sequence")
        active = self._active.get(cp.scope.key)
        if active is None:
            self._active[cp.scope.key] = cp.scope.epoch  # a trusted boundary for an authenticated epoch starts it
        elif active != cp.scope.epoch and cp.scope not in self._ended:
            return ObservationResult(Arrival.UNKNOWN_EPOCH, cp.scope,
                                     "checkpoint names an epoch that is neither active nor ended; no reset evidence")
        board = self._board(cp.scope)
        board.checkpoints.append(cp)
        base = board.frontier + 1 if board.frontier is not None else board.start
        if base is None:
            return ObservationResult(Arrival.UNKNOWN_EPOCH, cp.scope,
                                     "no epoch start and no observation: tail lower bound unknown")
        if cp.last_sequence < base:
            return ObservationResult(Arrival.ACCEPTED_IN_ORDER, cp.scope,
                                     "checkpoint boundary does not exceed observed or expected range; no effect")
        gid, t = self._open_gap(board, base, cp.last_sequence, cp.received_at, f"checkpoint:{cp.reference_id}")
        board.frontier = cp.last_sequence
        return ObservationResult(Arrival.ACCEPTED_GAP_OPENED, cp.scope, "tail interval expected by trusted checkpoint",
                                 (gid,), tuple(t))

    def record_heartbeat(self, hb: Heartbeat) -> HeartbeatOutcome:
        mon = self._monitors.get(hb.key)
        if mon is None:
            raise ValidationError("no heartbeat policy registered for this stream")
        return mon.record(hb, self._active.get(hb.key))

    def stream_health(self, key: StreamKey, now: int) -> Health:
        mon = self._monitors.get(key)
        return Health.UNKNOWN if mon is None else mon.status_at(now)

    # --------------------------------------------------------------- evaluation

    def evaluate(self, now: int, grace: Mapping[StreamKey, GraceDecision], *,
                 clock_qualified: Mapping[StreamKey, bool]) -> list[tuple[str, Transition]]:
        """Apply time-driven SM-06 transitions at `now` for every open, non-coarse gap.

        PENDING -> CONFIRMED_OBSERVABLE only if the grace deadline has passed AND the
        epoch is authenticated and current AND the clock is qualified AND
        authenticated heartbeats cover every instant of [basis_time, now]. Otherwise
        a gap past its deadline moves to UNKNOWN with the failing condition as cause.
        UNKNOWN (health or clock cause) and REOPENED gaps return to PENDING when the
        epoch, clock and *current* collector health conditions hold again; the
        revised basis restarts the grace window at `now`, so a later confirmation
        again needs uninterrupted coverage of the whole new window.
        """
        require_int(now, "now")
        out: list[tuple[str, Transition]] = []
        for scope, board in sorted(self._boards.items()):
            key = scope.key
            dec = grace.get(key)
            if dec is not None:
                self._last_grace[key] = dec
            mon = self._monitors.get(key)
            for lo in list(board.starts):
                g = board.open[lo]
                if g.coarse or g.state is G.CONFIRMED_OBSERVABLE:
                    continue
                clock_ok = clock_qualified.get(key, False)
                if g.state is G.PENDING:
                    if dec is None or dec.window is None or now < g.basis_time + dec.window:
                        continue
                    cause = self._failing_condition(scope, now, mon, clock_ok, since=g.basis_time)
                    if cause is None:
                        hb = mon.health_over(g.basis_time, now) if mon else None
                        out.append((g.gap_id, transition(
                            g, G.CONFIRMED_OBSERVABLE, now, "GRACE_ELAPSED_EXPECTATION_SUBSTANTIATED",
                            interval=(g.lo, g.hi), grace_window=dec.window, policy=dec.policy_id,
                            method=dec.method, revealed_by=g.revealed_by, epoch_basis=board.epoch.basis_ref,
                            heartbeats=hb.heartbeats_used if hb else 0)))
                    else:
                        out.append((g.gap_id, transition(g, G.UNKNOWN, now, cause)))
                        g.unknown_cause = cause
                    continue
                cause = self._failing_condition(scope, now, mon, clock_ok, since=None)
                if g.state is G.UNKNOWN and g.unknown_cause in ("HEALTH_UNKNOWN", "COLLECTOR_SILENT",
                                                                "CLOCK_UNQUALIFIED") and cause is None:
                    out.append((g.gap_id, transition(g, G.PENDING, now, "REVISED_BASIS_HEALTH_RESTORED")))
                    g.basis_time, g.unknown_cause = now, None
                elif g.state is G.REOPENED and cause is None:
                    out.append((g.gap_id, transition(g, G.PENDING, now, "REVISED_BASIS_AFTER_REOPEN")))
                    g.basis_time = now
        return out

    def _failing_condition(self, scope: Scope, now: int, mon: HeartbeatMonitor | None, clock_ok: bool, *,
                           since: int | None) -> str | None:
        """First failing precondition, or None. `since` given: collector health must cover
        [since, now] (confirmation); `since` None: health at `now` only (restoration)."""
        if not self._epochs[scope].authenticated or scope in self._ended or self._active.get(scope.key) != scope.epoch:
            return "EPOCH_NOT_CURRENT"
        if clock_ok is not True:
            return "CLOCK_UNQUALIFIED"
        if mon is None:
            return "HEALTH_UNKNOWN"
        h = mon.status_at(now) if since is None else mon.health_over(since, now).health
        if h is Health.UNKNOWN:
            return "HEALTH_UNKNOWN"
        if h is Health.SILENT:
            return "COLLECTOR_SILENT"
        return None

    # ------------------------------------------------------ authorized actions

    def _locate(self, gap_id: str) -> tuple[_Board, GapRecord]:
        for b in self._boards.values():
            for g in b.open.values():
                if g.gap_id == gap_id:
                    return b, g
        raise KeyError(gap_id)

    def close_scope(self, gap_id: str, actor: str, reason: str, at: int) -> Transition:
        """UNKNOWN/REOPENED -> CLOSED_SCOPE: an authorized close of an unobservable scope with reason."""
        require_id(actor, "actor")
        require_id(reason, "reason")
        b, g = self._locate(gap_id)
        t = transition(g, G.CLOSED_SCOPE, at, "SCOPE_CLOSED", actor=actor, close_reason=reason)
        b.remove_open(g)
        b.add_closed(g)
        return t

    def revise_basis(self, gap_id: str, actor: str, basis_ref: str, at: int) -> Transition:
        """UNKNOWN/REOPENED -> PENDING on authorized same-epoch evidence (e.g. conflict adjudicated)."""
        require_id(actor, "actor")
        require_id(basis_ref, "basis_ref")
        b, g = self._locate(gap_id)
        if b.scope in self._ended or self._active.get(b.scope.key) != b.scope.epoch:
            raise InvalidTransition("revised basis must come from the same, current authenticated epoch")
        if g.coarse:
            raise InvalidTransition("a coarse capacity record is not an exact interval and cannot be re-based")
        t = transition(g, G.PENDING, at, "REVISED_BASIS", actor=actor, basis=basis_ref)
        g.basis_time, g.unknown_cause = at, None
        return t

    # ----------------------------------------------------------------- queries

    def scopes(self) -> tuple[Scope, ...]:
        return tuple(sorted(self._boards))

    def gaps(self, scope: Scope, *, include_terminal: bool = True) -> tuple[GapView, ...]:
        b = self._boards.get(scope)
        if b is None:
            return ()
        items = [b.open[lo] for lo in b.starts]
        if include_terminal:
            items += [b.closed[lo] for lo in b.closed_starts]
            items += [g for g in b.archive if g.state is G.DELAYED_RESOLVED]
        return tuple(_view(g) for g in sorted(items, key=lambda g: (g.lo, g.hi, g.gap_id)))

    def history_records(self, scope: Scope) -> tuple[GapView, ...]:
        """Every record ever created, including split parents (versioned merge/split history)."""
        b = self._boards.get(scope)
        if b is None:
            return ()
        allg = list(b.open.values()) + list(b.closed.values()) + b.archive
        return tuple(_view(g) for g in sorted(allg, key=lambda g: g.gap_id))

    def missing_intervals(self, scope: Scope) -> tuple[tuple[int, int, GapState], ...]:
        """Unreceived expected intervals (open or closed scope), excluding coarse capacity records.

        Sequences accepted after a scope was closed are carved out of the closed record's range; the
        terminal record itself is unchanged and carries the late-arrival annotation.
        """
        b = self._boards.get(scope)
        if b is None:
            return ()
        out = [(g.lo, g.hi, g.state) for g in b.open.values() if not g.coarse]
        for g in (c for c in b.closed.values() if not c.coarse):  # terminal record kept; later arrivals carved out
            lo = g.lo
            for k in sorted(_late_into_closed(g)):
                if lo <= k - 1:
                    out.append((lo, k - 1, g.state))
                lo = k + 1
            if lo <= g.hi:
                out.append((lo, g.hi, g.state))
        return tuple(sorted(out))

    def high_water_mark(self, scope: Scope) -> int | None:
        b = self._boards.get(scope)
        return None if b is None else b.high_water_mark()

    def accepted_count(self, scope: Scope) -> int:
        b = self._boards.get(scope)
        return 0 if b is None else len(b.accepted)

    def accepted_digests(self, scope: Scope) -> dict[int, bytes]:
        b = self._boards.get(scope)
        return {} if b is None else {k: v[0] for k, v in b.accepted.items()}

    def checkpoints(self, scope: Scope) -> tuple[TrustedCheckpoint, ...]:
        b = self._boards.get(scope)
        return () if b is None else tuple(b.checkpoints)

    def stats(self, scope: Scope) -> dict[str, int]:
        b = self._boards.get(scope)
        return {} if b is None else dict(b.stats, open_gaps=len(b.starts))

    def held(self) -> tuple[tuple[Observation, Arrival, str], ...]:
        return tuple(self._held)

    def epoch_record(self, scope: Scope) -> EpochRecord | None:
        return self._epochs.get(scope)

    def active_epoch(self, key: StreamKey) -> str | None:
        return self._active.get(key)
