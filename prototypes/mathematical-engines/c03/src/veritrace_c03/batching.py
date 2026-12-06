"""Engine J — Adaptive Merkle Batching (IN-05; P17 reference prototype).

Canonical basis:
  * ADAPTIVE_MERKLE_BATCHING_MODEL.md: RFC 9162 topology; "Commit each batch sequence, tenant, ordered
    leaf policy, count, version, root and checkpoint. Packing metadata is outside raw evidence bytes."
    For arrival a_i and relative deadline D_i, one-at-a-time dispatch time t_B and service/confirmation
    bound s_B: t_B + s_B - a_i <= D_i for every admitted i; non-overlapping writes across the guarded
    boundary; objective = measured anchor cost + lambda * total completion latency + mu * CPU/backlog
    cost, with lambda and mu PROPOSED parameters (no thresholds asserted); infeasible deadlines yield an
    explicit delayed/degraded state and durable backlog; never report a false on-time anchor.
    Comparators: fixed size, fixed time and earliest-deadline-first bounded batching.
  * STATE_MACHINE_SPECIFICATION.md SM-03: states OPEN, SEALED, HELD, QUEUED, BLOCKED, ANCHORED, REJECTED;
    single tenant per batch; immutable root after seal; ANCHORED only from verified exact anchoring.
  * IN-05 / CAP-07-04: root and ordered members immutable after seal; stop unsafe admission under
    resource caps; do not drop evidence or rebuild a sealed root to hide a miss.

Uses C01 Engine E (`veritrace_math.merkle`) unchanged for roots and proofs.

NOT defined here (deferred, PD-08 / P17 / P22): production timing, volume, cost or urgency thresholds;
the anchored batch manifest and signed checkpoint encodings; Registry write admission (M12). Every
numeric policy parameter is an EXPERIMENTAL input. Prototype interpretations OD-J-1..5 are listed in
the C03 handoff.
"""

from __future__ import annotations

import enum
import heapq
import math
import time
from dataclasses import dataclass, field
from typing import Callable, Mapping, Sequence

from veritrace_math import merkle

from .common import Check, Outcome, R, ValidationError, check, ok, require_digest, require_id, require_int, \
    require_positive_number, require_text
from .trustconfig import TrustedMerkleCheckpoint

ORDERING_POLICY = "admission-order/v0-prototype"  # members ordered by admission sequence (OD-J-2)
PARTITION_FIELDS = ("source", "stream", "epoch")


# --------------------------------------------------------------------------- inputs


@dataclass(frozen=True)
class BatchItem:
    """One eligible local manifest hash with its scope, arrival a_i and relative deadline D_i."""

    tenant: str
    evidence_ref: str
    manifest_digest: bytes
    arrival: int
    deadline: int | None = None  # relative D_i; None = no hard deadline
    source: str | None = None
    stream: str | None = None
    epoch: str | None = None
    priority: int = 0

    def validate(self) -> "BatchItem":
        require_id(self.tenant, "tenant")
        require_id(self.evidence_ref, "evidence_ref")
        object.__setattr__(self, "manifest_digest", require_digest(self.manifest_digest, "manifest_digest"))
        require_int(self.arrival, "arrival")
        if self.deadline is not None:
            require_int(self.deadline, "deadline", minimum=0)
        for f in PARTITION_FIELDS:
            v = getattr(self, f)
            if v is not None:
                require_id(v, f)
        require_int(self.priority, "priority", minimum=0)
        return self

    @property
    def absolute_deadline(self) -> float:
        return math.inf if self.deadline is None else self.arrival + self.deadline


@dataclass(frozen=True)
class Limits:
    max_batch: int
    max_backlog: int  # accepted but not yet sealed (pending + held), across all scopes
    partition_by: tuple[str, ...] = ("stream", "epoch")  # tenant is always a partition key

    def __post_init__(self) -> None:
        require_int(self.max_batch, "max_batch", minimum=1)
        require_int(self.max_backlog, "max_backlog", minimum=1)
        if not isinstance(self.partition_by, tuple) or any(f not in PARTITION_FIELDS for f in self.partition_by) \
                or len(set(self.partition_by)) != len(self.partition_by):
            raise ValidationError(f"partition_by must be distinct fields from {PARTITION_FIELDS}")


class Admission(str, enum.Enum):
    """LOCAL PROTOTYPE admission vocabulary (not a product contract)."""

    ACCEPTED = "ACCEPTED"
    ACCEPTED_DEADLINE_INFEASIBLE = "ACCEPTED_DEADLINE_INFEASIBLE"  # admitted; delayed/degraded is explicit
    HELD_SCOPE_UNRESOLVED = "HELD_SCOPE_UNRESOLVED"  # admitted into an SM-03 HELD hold
    DUPLICATE = "DUPLICATE"  # same identity and digest: not included again
    CONFLICT = "CONFLICT"  # same identity, different digest: refused and recorded
    REFUSED_BACKPRESSURE = "REFUSED_BACKPRESSURE"  # not admitted: caller keeps the evidence
    REJECTED_INVALID = "REJECTED_INVALID"

    @property
    def accepted(self) -> bool:
        return self in (Admission.ACCEPTED, Admission.ACCEPTED_DEADLINE_INFEASIBLE, Admission.HELD_SCOPE_UNRESOLVED)


@dataclass(frozen=True)
class AdmissionResult:
    status: Admission
    scope: tuple | None
    detail: str = ""


# --------------------------------------------------------------------------- SM-03


class BatchState(str, enum.Enum):
    OPEN = "OPEN"
    SEALED = "SEALED"
    HELD = "HELD"
    QUEUED = "QUEUED"
    BLOCKED = "BLOCKED"
    ANCHORED = "ANCHORED"
    REJECTED = "REJECTED"


B = BatchState
SM03: Mapping[BatchState, frozenset[BatchState]] = {
    B.OPEN: frozenset({B.HELD, B.SEALED}),
    B.HELD: frozenset({B.OPEN}),
    B.SEALED: frozenset({B.QUEUED}),
    B.QUEUED: frozenset({B.BLOCKED, B.ANCHORED, B.REJECTED}),
    B.BLOCKED: frozenset({B.QUEUED}),
    B.ANCHORED: frozenset(),
    B.REJECTED: frozenset(),
}


class InvalidTransition(ValueError):
    pass


@dataclass(frozen=True)
class Member:
    index: int
    evidence_ref: str
    manifest_digest: bytes
    arrival: int
    absolute_deadline: float
    admission_seq: int


@dataclass
class SealedBatch:
    """Immutable members/root after seal; only the lifecycle state and external observations change."""

    batch_id: str
    tenant: str
    scope: tuple
    sequence: int
    version: int
    members: tuple[Member, ...]
    root: bytes
    proofs: tuple[tuple[bytes, ...], ...]
    sealed_at: int
    planned_dispatch: int
    service_bound: int
    trigger: str
    simulated: bool
    ordering_policy: str = ORDERING_POLICY
    state: BatchState = B.SEALED
    history: list[tuple[str, str, int, str]] = field(default_factory=list)
    infeasible_members: tuple[str, ...] = ()
    simulated_confirmation_at: int | None = None
    anchor_observation: Mapping | None = None
    merkle_seconds: float = 0.0
    proof_seconds: float = 0.0

    @property
    def tree_size(self) -> int:
        return len(self.members)

    @property
    def batch_ref(self) -> str:
        return self.batch_id

    def transition(self, to: BatchState, at: int, reason: str) -> None:
        if to not in SM03[self.state]:
            raise InvalidTransition(f"{self.state.value} -> {to.value} is not an SM-03 transition")
        self.history.append((self.state.value, to.value, at, reason))
        self.state = to

    def projection(self) -> dict:
        """Prototype projection of the canonical batch facts (NOT the production manifest encoding)."""
        return {"label": "PROTOTYPE_BATCH_FACTS_NOT_A_MANIFEST", "batch": self.batch_id, "tenant": self.tenant,
                "scope": list(self.scope), "sequence": self.sequence, "version": self.version,
                "ordering": self.ordering_policy, "count": self.tree_size, "root": self.root.hex(),
                "state": self.state.value, "simulated": self.simulated}


@dataclass(frozen=True)
class AnchorObservation:
    """An external anchoring observation. ANCHORED needs `independently_verified` and an exact match."""

    batch_id: str
    tenant: str
    tree_size: int
    root: bytes
    kind: str  # MATCHED | OUTAGE | AMBIGUOUS | REJECTED
    independently_verified: bool
    observed_at: int
    basis: str

    def __post_init__(self) -> None:
        if self.kind not in ("MATCHED", "OUTAGE", "AMBIGUOUS", "REJECTED"):
            raise ValidationError("kind must be MATCHED, OUTAGE, AMBIGUOUS or REJECTED")
        require_text(self.basis, "basis")
        object.__setattr__(self, "root", require_digest(self.root, "root"))


# ------------------------------------------------------------------------ policies


@dataclass
class _ScopeQueue:
    scope: tuple
    pending: dict[int, BatchItem] = field(default_factory=dict)  # admission_seq -> item (insertion = order)
    sum_arrival: int = 0
    heap: list[tuple[float, int]] = field(default_factory=list)  # (absolute deadline, seq), lazy deletion
    next_sequence: int = 1

    def earliest_deadline(self) -> float:
        while self.heap and self.heap[0][1] not in self.pending:
            heapq.heappop(self.heap)
        return self.heap[0][0] if self.heap else math.inf

    def first_arrival(self) -> int | None:
        return next((it.arrival for it in self.pending.values()), None)


@dataclass(frozen=True)
class Decision:
    seal: bool
    trigger: str
    wake: int | None


class Policy:
    name = "abstract"
    edf = False

    def decide(self, q: _ScopeQueue, now: int, est_start: int, cap: int) -> Decision:  # pragma: no cover
        raise NotImplementedError

    def batch_limit(self, cap: int) -> int:
        """Maximum members per sealed batch under this policy (the resource cap unless narrower)."""
        return cap

    def describe(self) -> dict:  # pragma: no cover
        raise NotImplementedError


@dataclass(frozen=True)
class FixedSizePolicy(Policy):
    """Comparator: seal when n items are pending (FIFO). No timer: sparse streams wait."""

    size: int
    name = "fixed-size"

    def __post_init__(self) -> None:
        require_int(self.size, "size", minimum=1)

    def decide(self, q: _ScopeQueue, now: int, est_start: int, cap: int) -> Decision:
        return Decision(len(q.pending) >= self.batch_limit(cap), "SIZE", None)

    def batch_limit(self, cap: int) -> int:
        return min(self.size, cap)

    def describe(self) -> dict:
        return {"policy": self.name, "size": self.size}


@dataclass(frozen=True)
class FixedTimePolicy(Policy):
    """Comparator: seal everything pending T after the oldest pending arrival (bounded by the cap)."""

    period: int
    name = "fixed-time"

    def __post_init__(self) -> None:
        require_int(self.period, "period", minimum=1)

    def decide(self, q: _ScopeQueue, now: int, est_start: int, cap: int) -> Decision:
        if len(q.pending) >= cap:
            return Decision(True, "CAP", None)
        first = q.first_arrival()
        if first is None:
            return Decision(False, "", None)
        due = first + self.period
        return Decision(now >= due, "TIMER", None if now >= due else due)

    def describe(self) -> dict:
        return {"policy": self.name, "period": self.period}


@dataclass(frozen=True)
class AdaptiveDeadlinePolicy(Policy):
    """EDF bounded batching with the canonical deadline constraint and a cost-balance rule (OD-J-1).

    Seal when (a) the cap is reached, or, only while the guarded writer is free (est_start <= now),
    (b) the earliest member deadline would otherwise be missed: now + s_B + guard >= min_i(a_i + D_i),
    or (c) the accumulated latency cost of waiting reaches the anchor cost:
    lambda * sum_i (now - a_i) >= anchor_cost. While the writer is busy, items accumulate (sealing
    earlier cannot dispatch earlier). Rule (c) is an online rent-or-buy heuristic for the canonical
    objective; it is NOT proven optimal. Members are chosen earliest-deadline-first (ties by
    admission order) and leaves keep admission order.
    `anchor_cost`, `latency_weight` (lambda) and `guard` are EXPERIMENTAL inputs.
    """

    service_bound: int
    anchor_cost: float
    latency_weight: float
    guard: int = 0
    name = "adaptive-edf"
    edf = True

    def __post_init__(self) -> None:
        require_int(self.service_bound, "service_bound", minimum=0)
        require_positive_number(self.anchor_cost, "anchor_cost", allow_zero=True)
        require_positive_number(self.latency_weight, "latency_weight", allow_zero=True)
        require_int(self.guard, "guard", minimum=0)

    def decide(self, q: _ScopeQueue, now: int, est_start: int, cap: int) -> Decision:
        n = len(q.pending)
        if n == 0:
            return Decision(False, "", None)
        if n >= cap:
            return Decision(True, "CAP", None)
        if est_start > now:
            # The guarded writer is busy: sealing now cannot dispatch earlier than est_start, it would only
            # fragment the batch and add writer load (positive feedback). Re-evaluate when it is free.
            return Decision(False, "", est_start)
        d_min = q.earliest_deadline()
        if d_min != math.inf and now + self.service_bound + self.guard >= d_min:
            return Decision(True, "DEADLINE", None)
        wake_deadline = None if d_min == math.inf else int(math.floor(d_min - self.service_bound - self.guard))
        wake_cost = None
        if self.latency_weight > 0:
            waited = n * now - q.sum_arrival
            if self.latency_weight * waited >= self.anchor_cost:
                return Decision(True, "COST", None)
            wake_cost = int(math.ceil((self.anchor_cost / self.latency_weight + q.sum_arrival) / n))
        wakes = [w for w in (wake_deadline, wake_cost) if w is not None]
        wake = max(now + 1, min(wakes)) if wakes else None
        return Decision(False, "", wake)

    def describe(self) -> dict:
        return {"policy": self.name, "serviceBound": self.service_bound, "anchorCost": self.anchor_cost,
                "latencyWeight": self.latency_weight, "guard": self.guard, "label": "EXPERIMENTAL_PARAMETERS"}


# ----------------------------------------------------------------------- scheduler


@dataclass(frozen=True)
class ConservationReport:
    accepted: int
    sealed_members: int
    pending: int
    held: int
    duplicates_in_batches: int
    lost: tuple[str, ...]
    extra: tuple[str, ...]

    @property
    def conserved(self) -> bool:
        return (not self.lost and not self.extra and self.duplicates_in_batches == 0
                and self.accepted == self.sealed_members + self.pending + self.held)


class BatchScheduler:
    """Event-driven batch former. Deterministic: no clock, no randomness; every time is an input."""

    def __init__(self, *, policy: Policy, limits: Limits, service_bound: int,
                 writer_estimate: Callable[[int], int] | None = None, simulated: bool = True) -> None:
        if not isinstance(policy, Policy) or not isinstance(limits, Limits):
            raise ValidationError("policy and limits are required")
        require_int(service_bound, "service_bound", minimum=0)
        if not isinstance(simulated, bool):
            raise ValidationError("simulated must be bool")
        self.policy, self.limits, self.service_bound, self.simulated = policy, limits, service_bound, simulated
        self.writer_estimate = writer_estimate or (lambda now: now)
        self._queues: dict[tuple, _ScopeQueue] = {}
        self._held: dict[int, BatchItem] = {}
        self._identity: dict[tuple[str, str], tuple[bytes, int]] = {}
        self._accepted: dict[int, tuple[str, str]] = {}
        self._seq = 0
        self.batches: dict[str, SealedBatch] = {}
        self.log: list[tuple[int, str, str, str]] = []  # (time, admission status, tenant, evidence_ref)
        self.conflicts: list[tuple[str, str, str, str]] = []

    # --------------------------------------------------------------- admission

    def scope_of(self, item: BatchItem) -> tuple | None:
        vals = [getattr(item, f) for f in self.limits.partition_by]
        if any(v is None for v in vals):
            return None
        return (item.tenant, *vals)

    def backlog(self) -> int:
        return sum(len(q.pending) for q in self._queues.values()) + len(self._held)

    def admit(self, item: BatchItem, now: int) -> AdmissionResult:
        try:
            if not isinstance(item, BatchItem):
                raise ValidationError("item must be a BatchItem")
            item.validate()
            require_int(now, "now")
            if item.arrival > now:
                raise ValidationError("arrival is later than the admission time")
        except ValidationError as e:
            return self._logged(now, item, AdmissionResult(Admission.REJECTED_INVALID, None, str(e)))
        ident = (item.tenant, item.evidence_ref)
        prev = self._identity.get(ident)
        if prev is not None:
            if prev[0] == item.manifest_digest:
                return self._logged(now, item, AdmissionResult(Admission.DUPLICATE, None, "already admitted"))
            self.conflicts.append((item.tenant, item.evidence_ref, prev[0].hex(), item.manifest_digest.hex()))
            return self._logged(now, item, AdmissionResult(Admission.CONFLICT, None,
                                                           "same evidence identity with a different manifest digest"))
        if self.backlog() >= self.limits.max_backlog:
            return self._logged(now, item, AdmissionResult(Admission.REFUSED_BACKPRESSURE, None,
                                                           "backlog cap reached; caller must retain the evidence"))
        self._seq += 1
        seq = self._seq
        self._identity[ident] = (item.manifest_digest, seq)
        self._accepted[seq] = ident
        scope = self.scope_of(item)
        if scope is None:
            self._held[seq] = item
            return self._logged(now, item, AdmissionResult(Admission.HELD_SCOPE_UNRESOLVED, None,
                                                           "scope field missing under the partition policy"))
        self._enqueue(scope, seq, item)
        earliest_done = max(now, self.writer_estimate(now)) + self.service_bound
        status = Admission.ACCEPTED_DEADLINE_INFEASIBLE if earliest_done > item.absolute_deadline \
            else Admission.ACCEPTED
        return self._logged(now, item, AdmissionResult(status, scope))

    def _logged(self, now: int, item: object, r: AdmissionResult) -> AdmissionResult:
        t = getattr(item, "tenant", "?")
        e = getattr(item, "evidence_ref", "?")
        self.log.append((now, r.status.value, str(t), str(e)))
        return r

    def _enqueue(self, scope: tuple, seq: int, item: BatchItem) -> None:
        q = self._queues.get(scope)
        if q is None:
            q = self._queues[scope] = _ScopeQueue(scope)
        q.pending[seq] = item
        q.sum_arrival += item.arrival
        heapq.heappush(q.heap, (item.absolute_deadline, seq))

    def resolve_held(self, tenant: str, evidence_ref: str, *, source: str | None = None, stream: str | None = None,
                     epoch: str | None = None) -> AdmissionResult:
        """SM-03 HELD -> OPEN: an authorized scope correction for a held, unsealed item."""
        seq = self._identity.get((tenant, evidence_ref), (None, None))[1]
        if seq is None or seq not in self._held:
            raise InvalidTransition("item is not held")
        old = self._held[seq]
        fixed = BatchItem(old.tenant, old.evidence_ref, old.manifest_digest, old.arrival, old.deadline,
                          source if source is not None else old.source, stream if stream is not None else old.stream,
                          epoch if epoch is not None else old.epoch, old.priority).validate()
        scope = self.scope_of(fixed)
        if scope is None:
            return AdmissionResult(Admission.HELD_SCOPE_UNRESOLVED, None, "scope still unresolved")
        del self._held[seq]
        self._enqueue(scope, seq, fixed)
        return AdmissionResult(Admission.ACCEPTED, scope, "HELD -> OPEN")

    # ------------------------------------------------------------------ sealing

    def step(self, now: int) -> list[SealedBatch]:
        """Apply the policy to every scope (sorted, deterministic). Returns newly sealed batches."""
        require_int(now, "now")
        out: list[SealedBatch] = []
        for scope in sorted(self._queues):
            q = self._queues[scope]
            while q.pending:
                d = self.policy.decide(q, now, max(now, self.writer_estimate(now)), self.limits.max_batch)
                if not d.seal:
                    break
                out.append(self._seal(q, now, d.trigger))
        return out

    def next_wakeup(self, now: int) -> int | None:
        wakes = []
        for scope in sorted(self._queues):
            q = self._queues[scope]
            if q.pending:
                d = self.policy.decide(q, now, max(now, self.writer_estimate(now)), self.limits.max_batch)
                if d.seal:
                    return now
                if d.wake is not None:
                    wakes.append(d.wake)
        return min(wakes) if wakes else None

    def _select(self, q: _ScopeQueue) -> list[int]:
        cap = self.policy.batch_limit(self.limits.max_batch)
        if self.policy.edf:
            chosen = sorted(q.pending, key=lambda s: (q.pending[s].absolute_deadline, s))[:cap]
        else:
            chosen = list(q.pending)[:cap]
        return sorted(chosen)  # leaves in admission order

    def _seal(self, q: _ScopeQueue, now: int, trigger: str) -> SealedBatch:
        seqs = self._select(q)
        items = [q.pending.pop(s) for s in seqs]
        for it in items:
            q.sum_arrival -= it.arrival
        digests = [it.manifest_digest for it in items]
        t0 = time.perf_counter()
        tree = merkle.MerkleTree.from_manifest_digests(digests)
        root = tree.root
        t1 = time.perf_counter()
        proofs = tuple(tuple(tree.inclusion_proof(i)) for i in range(tree.size))
        t2 = time.perf_counter()
        start = max(now, self.writer_estimate(now))
        members = tuple(Member(i, it.evidence_ref, it.manifest_digest, it.arrival, it.absolute_deadline, s)
                        for i, (s, it) in enumerate(zip(seqs, items)))
        infeasible = tuple(m.evidence_ref for m in members if start + self.service_bound > m.absolute_deadline)
        scope = q.scope
        bid = f"{'/'.join(scope)}#{q.next_sequence}v1"
        b = SealedBatch(bid, scope[0], scope, q.next_sequence, 1, members, root, proofs, now, start,
                        self.service_bound, trigger, self.simulated, infeasible_members=infeasible,
                        merkle_seconds=t1 - t0, proof_seconds=t2 - t1)
        b.history.append(("OPEN", "SEALED", now, f"trigger={trigger}"))
        b.transition(B.QUEUED, now, "durable outbox intent (prototype: in memory)")
        q.next_sequence += 1
        self.batches[bid] = b
        return b

    def close(self, now: int, *, final: str) -> list[SealedBatch]:
        """Final partial batches. SEAL_PARTIAL seals all pending; HOLD_PARTIAL leaves them pending, reported."""
        if final not in ("SEAL_PARTIAL", "HOLD_PARTIAL"):
            raise ValidationError("final must be SEAL_PARTIAL or HOLD_PARTIAL")
        out: list[SealedBatch] = []
        if final == "SEAL_PARTIAL":
            for scope in sorted(self._queues):
                q = self._queues[scope]
                while q.pending:
                    out.append(self._seal(q, now, "FINAL_PARTIAL"))
        return out

    # ---------------------------------------------------- external observations

    def record_simulated_confirmation(self, batch_id: str, at: int) -> None:
        """Simulation only. Records a SIMULATED confirmation; the batch state is NOT changed."""
        b = self.batches[batch_id]
        if not b.simulated:
            raise ValidationError("simulated confirmations are only accepted for simulated batches")
        b.simulated_confirmation_at = at

    def record_anchor_observation(self, obs: AnchorObservation) -> BatchState:
        b = self.batches.get(obs.batch_id)
        if b is None:
            raise ValidationError("unknown batch")
        if obs.kind == "MATCHED":
            if b.simulated:
                raise ValidationError("a simulated batch can never be reported as anchored")
            if not obs.independently_verified:
                raise ValidationError("ANCHORED requires an independently verified observation")
            if (obs.tenant, obs.tree_size, obs.root) != (b.tenant, b.tree_size, b.root):
                raise ValidationError("observation does not match the sealed batch (tenant, size, root)")
            b.transition(B.ANCHORED, obs.observed_at, f"verified exact anchoring: {obs.basis}")
        elif obs.kind in ("OUTAGE", "AMBIGUOUS"):
            b.transition(B.BLOCKED, obs.observed_at, obs.kind)
        else:
            b.transition(B.REJECTED, obs.observed_at, f"authoritative rejection: {obs.basis}")
        b.anchor_observation = {"kind": obs.kind, "verified": obs.independently_verified, "basis": obs.basis}
        return b.state

    def requeue(self, batch_id: str, at: int) -> None:
        """BLOCKED -> QUEUED with the same sealed batch (no rebuild)."""
        self.batches[batch_id].transition(B.QUEUED, at, "requeued same sealed batch")

    def new_version(self, batch_id: str, at: int) -> SealedBatch:
        """After an authoritative rejection: explicit new version with the same members; history kept."""
        old = self.batches[batch_id]
        if old.state is not B.REJECTED:
            raise InvalidTransition("a new version requires a REJECTED batch")
        bid = old.batch_id.rsplit("v", 1)[0] + f"v{old.version + 1}"
        nb = SealedBatch(bid, old.tenant, old.scope, old.sequence, old.version + 1, old.members, old.root,
                         old.proofs, at, max(at, self.writer_estimate(at)), self.service_bound, "NEW_VERSION",
                         old.simulated)
        nb.history.append(("OPEN", "SEALED", at, f"new version of {old.batch_id}"))
        nb.transition(B.QUEUED, at, "durable outbox intent (prototype: in memory)")
        self.batches[bid] = nb
        return nb

    # ---------------------------------------------------------------- reporting

    def pending_refs(self) -> list[tuple[str, str]]:
        return [(it.tenant, it.evidence_ref) for q in self._queues.values() for it in q.pending.values()]

    def held_refs(self) -> list[tuple[str, str]]:
        return [(it.tenant, it.evidence_ref) for it in self._held.values()]

    def conservation(self) -> ConservationReport:
        """Every accepted observation is in exactly one place: a sealed batch version-1, pending, or held."""
        accepted = set(self._accepted.values())
        in_batches: list[tuple[str, str]] = [(b.tenant, m.evidence_ref) for b in self.batches.values()
                                             if b.version == 1 for m in b.members]
        placed = in_batches + self.pending_refs() + self.held_refs()
        dup = len(in_batches) - len(set(in_batches))
        lost = tuple(sorted(f"{t}/{e}" for t, e in accepted - set(placed)))
        extra = tuple(sorted(f"{t}/{e}" for t, e in set(placed) - accepted))
        return ConservationReport(len(accepted), len(in_batches), len(self.pending_refs()), len(self._held), dup,
                                  lost, extra)


# ------------------------------------------------------------------- validation


def validate_batch(b: SealedBatch) -> list[Check]:
    """Recompute the batch facts with C01 Engine E. Independent of the scheduler's internal state."""
    out: list[Check] = []
    n = len(b.members)
    if n == 0:
        return [check("batch_members", Outcome.INVALID, R.MALFORMED_INPUT, "empty batch")]
    if [m.index for m in b.members] != list(range(n)):
        out.append(check("batch_order", Outcome.INVALID, R.INVALID_REFERENCE, "indices are not 0..n-1"))
    elif [m.admission_seq for m in b.members] != sorted(m.admission_seq for m in b.members):
        out.append(check("batch_order", Outcome.INVALID, R.INVALID_REFERENCE, "leaves not in admission order"))
    else:
        out.append(ok("batch_order", ordering=b.ordering_policy))
    refs = [m.evidence_ref for m in b.members]
    out.append(ok("batch_unique_members") if len(set(refs)) == n else
               check("batch_unique_members", Outcome.INVALID, R.CONTENT_MISMATCH, "duplicate evidence reference"))
    if b.scope[0] != b.tenant:
        out.append(check("batch_scope", Outcome.INVALID, R.WRONG_CHAIN_IDENTITY, "scope tenant differs"))
    else:
        out.append(ok("batch_scope", scope=list(b.scope)))
    computed = merkle.root_from_leaf_hashes([merkle.veritrace_leaf_hash(m.manifest_digest) for m in b.members])
    out.append(ok("batch_root", root=computed.hex()) if computed == b.root else
               check("batch_root", Outcome.INVALID, R.ROOT_MISMATCH, "recomputed root differs"))
    bad = [m.index for m, p in zip(b.members, b.proofs)
           if not merkle.verify_manifest_inclusion(manifest_digest=m.manifest_digest, leaf_index=m.index,
                                                   tree_size=n, proof=list(p), root=b.root).is_valid]
    if len(b.proofs) != n:
        bad.append(-1)
    out.append(ok("batch_proofs", proofs=n) if not bad else
               check("batch_proofs", Outcome.INVALID, R.INVALID_PROOF, f"invalid proofs at {bad[:5]}"))
    return out


def verify_trusted_binding(b: SealedBatch, trusted: TrustedMerkleCheckpoint | None) -> Check:
    """Compare the sealed facts with an independently trusted (tenant, batch, size, root) statement."""
    if trusted is None:
        return check("batch_binding", Outcome.MISSING, R.MISSING_REFERENCE, "no trusted batch checkpoint")
    if (trusted.tenant, trusted.batch_ref) != (b.tenant, b.batch_ref):
        return check("batch_binding", Outcome.INVALID, R.WRONG_CHAIN_IDENTITY, "checkpoint names another batch")
    if trusted.tree_size != b.tree_size:
        return check("batch_binding", Outcome.INVALID, R.TREE_SIZE_MISMATCH,
                     f"size {b.tree_size} != trusted {trusted.tree_size}")
    if trusted.root != b.root:
        return check("batch_binding", Outcome.INVALID, R.ROOT_MISMATCH, "root differs from trusted root")
    return ok("batch_binding", basis=trusted.basis)


def deadline_report(b: SealedBatch, completed_at: int | None) -> dict:
    """Per-member deadline status from an ACTUAL (or simulated) completion time; never assumed on time."""
    if completed_at is None:
        return {"status": "NOT_COMPLETED", "met": 0, "missed": 0, "unknown": len(b.members)}
    met = sum(1 for m in b.members if completed_at <= m.absolute_deadline)
    return {"status": "COMPLETED", "met": met, "missed": len(b.members) - met, "unknown": 0}


def assert_no_mixed_scope(batches: Sequence[SealedBatch], item_scope: Mapping[str, tuple]) -> list[str]:
    """Return the batch IDs whose members do not all share the batch scope (expected: none)."""
    bad = []
    for b in batches:
        if any(item_scope[f"{b.tenant}|{m.evidence_ref}"] != b.scope for m in b.members):
            bad.append(b.batch_id)
    return bad
