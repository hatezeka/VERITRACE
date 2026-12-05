"""ENGINE G — typed temporal evidence provenance graph (IN-02; P20 reference prototype).

Canonical sources (see the C02 engineering report for the full mapping):
- docs/research/EVIDENCE_PROVENANCE_GRAPH_MODEL.md: G=(V,E), immutable
  tenant-qualified IDs, the edge tuple and the per-edge-type policy table.
- docs/product/INNOVATION_FUNCTIONAL_CONTRACTS.md (IN-02), FUNCTIONAL_MODULE_SPECIFICATION.md (M10),
  INTERNAL_INTERFACE_SPECIFICATION.md (IF-12), PRODUCT_CAPABILITY_REGISTER.json
  (CAP-10-01, CAP-10-02) and DOMAIN_ENTITY_CATALOG.json (ENT-PROV_NODE,
  ENT-PROV_EDGE, ENT-CONFLICT, ENT-DERIVED, ENT-CUSTODY).

Trust boundary. The engine is an in-memory reference model. It
- records attributed assertions: an edge never establishes that the underlying
  factual claim is true;
- reports relations, not factual adjudication (M10);
- does not establish production authorization or tenant isolation. Tenant
  checks here are in-memory guards that model the required behaviour.

All traversals are iterative (no recursion), use visited sets and explicit
budgets, and label truncation instead of treating unexplored links as absent.
"""

from __future__ import annotations

import enum
import hashlib
from collections import deque
from dataclasses import dataclass, field
from typing import Iterable, Mapping, Sequence

from veritrace_math.jcs import canonicalize_value
from veritrace_math.outcomes import Outcome

from .common import Interval, ValidationError, require_digest, require_id, require_int


# --------------------------------------------------------------------------- types


class NodeType(str, enum.Enum):
    """Node classes named in EVIDENCE_PROVENANCE_GRAPH_MODEL.md ("Nodes include ...").

    EVIDENCE is an original evidence version (ENT-EVIDENCE). DERIVED is a derived
    revision (ENT-DERIVED). ACTIVITY is required by the canonical generated_by /
    performed_by rows (evidence -> activity -> actor) and by PROV-DM [F03].
    """

    EVIDENCE = "EVIDENCE"
    DERIVED = "DERIVED"
    SOURCE = "SOURCE"
    ASSET = "ASSET"
    AGENT = "AGENT"
    ACTIVITY = "ACTIVITY"
    EVENT = "EVENT"
    INCIDENT = "INCIDENT"
    CUSTODY_ACTION = "CUSTODY_ACTION"
    VERIFICATION_RESULT = "VERIFICATION_RESULT"
    EXTERNAL_COMMITMENT = "EXTERNAL_COMMITMENT"


class EdgeType(str, enum.Enum):
    """Canonical edge types (EVIDENCE_PROVENANCE_GRAPH_MODEL.md edge table)."""

    DERIVED_FROM = "derived_from"
    CUSTODY_SUCCESSOR = "custody_successor"
    GENERATED_BY = "generated_by"
    PERFORMED_BY = "performed_by"
    REPORTS = "reports"
    CORRELATES_WITH = "correlates_with"
    VERIFIED_BY = "verified_by"
    ANCHORED_TO = "anchored_to"


class Availability(str, enum.Enum):
    """ENT-PROV_NODE lifecycle: registered, or tombstone/withheld projection under policy.

    UNAVAILABLE models a registered node whose referenced record cannot be read
    (for example a vault outage); it is not evidence that the record never existed.
    """

    AVAILABLE = "AVAILABLE"
    UNAVAILABLE = "UNAVAILABLE"
    WITHHELD = "WITHHELD"
    TOMBSTONED = "TOMBSTONED"


class ConfidenceBasis(str, enum.Enum):
    """Basis *asserted* by the asserting actor (edge tuple "confidence basis").

    The engine never upgrades support from this field: see `support_status`.
    """

    DECLARED = "DECLARED"
    EVIDENCE_SUPPORTED = "EVIDENCE_SUPPORTED"
    INDEPENDENTLY_VERIFIED = "INDEPENDENTLY_VERIFIED"


E = EdgeType
T = NodeType
ALL_NODE_TYPES = frozenset(NodeType)


@dataclass(frozen=True)
class EdgeRule:
    sources: frozenset[NodeType]
    targets: frozenset[NodeType]
    acyclic: bool
    note: str


# Direction and policy are canonical. The endpoint *type sets* are this
# prototype's reading of the direction column (OD-G-1 in the report).
EDGE_RULES: Mapping[EdgeType, EdgeRule] = {
    E.DERIVED_FROM: EdgeRule(frozenset({T.DERIVED}), frozenset({T.EVIDENCE, T.DERIVED}), True,
                             "derived revision -> earlier input revision; DAG invariant"),
    E.CUSTODY_SUCCESSOR: EdgeRule(frozenset({T.CUSTODY_ACTION}), frozenset({T.CUSTODY_ACTION}), True,
                                  "new custody action -> prior action; no cycle; disputed parallel claims preserved"),
    E.GENERATED_BY: EdgeRule(frozenset({T.EVIDENCE, T.DERIVED}), frozenset({T.ACTIVITY}), False,
                             "evidence -> activity; interval consistency when known"),
    E.PERFORMED_BY: EdgeRule(frozenset({T.ACTIVITY}), frozenset({T.AGENT}), False,
                             "activity -> actor"),
    E.REPORTS: EdgeRule(frozenset({T.EVENT, T.INCIDENT, T.EVIDENCE, T.DERIVED}), ALL_NODE_TYPES, False,
                        "assertion or event -> related node; may cycle"),
    E.CORRELATES_WITH: EdgeRule(ALL_NODE_TYPES, ALL_NODE_TYPES, False,
                                "related nodes; may cycle; bounded traversal"),
    E.VERIFIED_BY: EdgeRule(frozenset({T.EVIDENCE, T.DERIVED}), frozenset({T.VERIFICATION_RESULT}), False,
                            "evidence version -> verification result; match immutable version"),
    E.ANCHORED_TO: EdgeRule(frozenset({T.EVIDENCE, T.DERIVED}), frozenset({T.EXTERNAL_COMMITMENT}), False,
                            "evidence version -> external commitment; typed pending until observed"),
}
ACYCLIC_EDGE_TYPES = frozenset(t for t, r in EDGE_RULES.items() if r.acyclic)
DEPENDENCY_EDGE_TYPES = (E.DERIVED_FROM, E.GENERATED_BY, E.PERFORMED_BY)


@dataclass(frozen=True, order=True)
class NodeId:
    """Immutable tenant-qualified identity: tenantId + nodeType + resource key + version."""

    tenant: str
    node_type: NodeType
    key: str
    version: int

    def __post_init__(self) -> None:
        require_id(self.tenant, "node.tenant")
        if not isinstance(self.node_type, NodeType):
            raise ValidationError("node.node_type must be a NodeType")
        require_id(self.key, "node.key")
        require_int(self.version, "node.version", minimum=0)

    def __str__(self) -> str:
        return f"{self.tenant}/{self.node_type.value}/{self.key}@{self.version}"


@dataclass(frozen=True)
class Origin:
    """Source / stream / epoch / sequence scope of an original evidence capture (ENT-EVIDENCE)."""

    source_id: str
    stream_id: str
    epoch_id: str
    sequence: int | None = None

    def __post_init__(self) -> None:
        require_id(self.source_id, "origin.source_id")
        require_id(self.stream_id, "origin.stream_id")
        require_id(self.epoch_id, "origin.epoch_id")
        if self.sequence is not None:
            require_int(self.sequence, "origin.sequence", minimum=0)


@dataclass(frozen=True)
class ParentRef:
    """Declared parent revision of a derived node, with the digest observed at derivation time."""

    node: NodeId
    digest: bytes | None = None


@dataclass(frozen=True)
class Node:
    id: NodeId
    digest: bytes | None = None
    interval: Interval | None = None
    availability: Availability = Availability.AVAILABLE
    origin: Origin | None = None
    declared_parents: tuple[ParentRef, ...] = ()
    subject: NodeId | None = None
    subject_digest: bytes | None = None
    verification_outcome: Outcome | None = None


@dataclass(frozen=True)
class Edge:
    edge_id: str
    assertion_version: int
    tenant: str
    edge_type: EdgeType
    source: NodeId
    target: NodeId
    asserting_actor: str
    confidence_basis: ConfidenceBasis
    receipt_time: int
    event_interval: Interval | None = None
    evidence_ref: NodeId | None = None

    def binding(self) -> tuple:
        """Logical assertion binding: one logical assertion per immutable binding (IF-12)."""
        return (self.tenant, self.edge_type, self.source, self.target, self.asserting_actor, self.evidence_ref)


# ------------------------------------------------------------------------- results


class Disposition(str, enum.Enum):
    APPENDED = "APPENDED"
    APPENDED_DISPUTED = "APPENDED_DISPUTED"  # appended; a conflict record preserves the competing claim
    DUPLICATE = "DUPLICATE"  # identical repeat; no new record
    CONFLICT = "CONFLICT"  # competing claim retained as a conflict record; original untouched
    REJECTED = "REJECTED"


class GReason(str, enum.Enum):
    """LOCAL PROTOTYPE reason vocabulary (not a product API contract)."""

    OK = "OK"
    MALFORMED = "MALFORMED"
    NOT_VISIBLE = "NOT_VISIBLE"  # missing OR foreign endpoint: deliberately indistinguishable
    STALE_REVISION = "STALE_REVISION"
    SELF_REFERENCE = "SELF_REFERENCE"
    INVALID_ENDPOINT_TYPE = "INVALID_ENDPOINT_TYPE"
    FORBIDDEN_CYCLE = "FORBIDDEN_CYCLE"
    CYCLE_CHECK_BUDGET_EXCEEDED = "CYCLE_CHECK_BUDGET_EXCEEDED"
    DUPLICATE_IDENTICAL = "DUPLICATE_IDENTICAL"
    DUPLICATE_ASSERTION = "DUPLICATE_ASSERTION"
    IDENTITY_CONFLICT = "IDENTITY_CONFLICT"
    ENDPOINT_IMMUTABLE = "ENDPOINT_IMMUTABLE"
    VERSION_SEQUENCE = "VERSION_SEQUENCE"
    SUBJECT_MISMATCH = "SUBJECT_MISMATCH"
    DIGEST_MISMATCH = "DIGEST_MISMATCH"
    TIMELINE_INCOMPATIBLE = "TIMELINE_INCOMPATIBLE"
    LINEAGE_DIGEST_MISMATCH = "LINEAGE_DIGEST_MISMATCH"
    PARALLEL_CUSTODY_CLAIM = "PARALLEL_CUSTODY_CLAIM"
    DISPUTED_ASSERTION = "DISPUTED_ASSERTION"


@dataclass(frozen=True)
class Conflict:
    """ENT-CONFLICT: attributable discrepancy. Never collapses the competing inputs."""

    conflict_id: str
    tenant: str
    category: GReason
    refs: tuple[str, ...]
    detail: str
    revision: int
    competing: object = None  # the competing claim, retained verbatim


@dataclass(frozen=True)
class MutationResult:
    disposition: Disposition
    reason: GReason
    detail: str = ""
    revision: int = 0
    conflict_ids: tuple[str, ...] = ()
    witness: tuple[NodeId, ...] = ()  # cycle witness path (target ... source) for FORBIDDEN_CYCLE

    @property
    def accepted(self) -> bool:
        return self.disposition in (Disposition.APPENDED, Disposition.APPENDED_DISPUTED)


@dataclass(frozen=True)
class Budget:
    """Explicit traversal bounds (CAP-10-02: depth, fan-out and page budget). No defaults are frozen."""

    max_depth: int
    max_nodes: int
    max_fanout: int
    max_paths: int = 1

    def __post_init__(self) -> None:
        for name in ("max_depth", "max_nodes", "max_fanout", "max_paths"):
            require_int(getattr(self, name), f"budget.{name}", minimum=1)


class Completeness(str, enum.Enum):
    COMPLETE = "COMPLETE"  # every reachable link in the searched scope was expanded
    PARTIAL = "PARTIAL"  # a budget, withheld node or foreign hop stopped expansion
    NOT_VISIBLE = "NOT_VISIBLE"  # start node missing or outside the caller's tenant


@dataclass(frozen=True)
class Traversal:
    start: NodeId | None
    direction: str
    edge_types: tuple[EdgeType, ...]
    completeness: Completeness
    depth: Mapping[NodeId, int]
    edges: tuple[str, ...]
    truncated: tuple[tuple[str, str], ...]  # (node str, reason)
    unavailable: tuple[NodeId, ...]
    conflicts: tuple[str, ...]

    @property
    def nodes(self) -> tuple[NodeId, ...]:
        return tuple(sorted(self.depth))

    def reached(self, include_start: bool = False) -> tuple[NodeId, ...]:
        return tuple(sorted(n for n in self.depth if include_start or n != self.start))


# ---------------------------------------------------------------------- the graph


def _validate_node(node: Node) -> Node:
    if not isinstance(node, Node) or not isinstance(node.id, NodeId):
        raise ValidationError("node must be a Node with a NodeId")
    t = node.id.node_type
    if not isinstance(node.availability, Availability):
        raise ValidationError("availability must be an Availability")
    if node.interval is not None and not isinstance(node.interval, Interval):
        raise ValidationError("interval must be an Interval")
    if t in (T.EVIDENCE, T.DERIVED):
        if node.digest is None:
            raise ValidationError(f"{t.value} node requires its exact digest")
        object.__setattr__(node, "digest", require_digest(node.digest, "node.digest"))
    elif node.digest is not None:
        object.__setattr__(node, "digest", require_digest(node.digest, "node.digest"))
    if node.declared_parents and t is not T.DERIVED:
        raise ValidationError("only DERIVED nodes declare parent revisions")
    if t is T.EVIDENCE and node.origin is not None and not isinstance(node.origin, Origin):
        raise ValidationError("origin must be an Origin")
    for p in node.declared_parents:
        if not isinstance(p, ParentRef) or not isinstance(p.node, NodeId):
            raise ValidationError("declared parent must be a ParentRef")
        if p.node.tenant != node.id.tenant:
            raise ValidationError("declared parent must be in the same tenant")
        if p.digest is not None:
            object.__setattr__(p, "digest", require_digest(p.digest, "parent.digest"))
    if t in (T.CUSTODY_ACTION, T.VERIFICATION_RESULT, T.EXTERNAL_COMMITMENT):
        if not isinstance(node.subject, NodeId):
            raise ValidationError(f"{t.value} node requires a subject NodeId")
        if node.subject.tenant != node.id.tenant:
            raise ValidationError("subject must be in the same tenant")
    if t is T.VERIFICATION_RESULT and not isinstance(node.verification_outcome, Outcome):
        raise ValidationError("VERIFICATION_RESULT requires a canonical verification_outcome")
    if node.subject_digest is not None:
        object.__setattr__(node, "subject_digest", require_digest(node.subject_digest, "subject_digest"))
    return node


def _validate_edge(edge: Edge) -> Edge:
    if not isinstance(edge, Edge):
        raise ValidationError("edge must be an Edge")
    require_id(edge.edge_id, "edge.edge_id")
    require_int(edge.assertion_version, "edge.assertion_version", minimum=1)
    require_id(edge.tenant, "edge.tenant")
    if not isinstance(edge.edge_type, EdgeType):
        raise ValidationError("edge.edge_type is not a canonical EdgeType")
    if not isinstance(edge.source, NodeId) or not isinstance(edge.target, NodeId):
        raise ValidationError("edge endpoints must be NodeId values")
    require_id(edge.asserting_actor, "edge.asserting_actor")
    if not isinstance(edge.confidence_basis, ConfidenceBasis):
        raise ValidationError("edge.confidence_basis must be a ConfidenceBasis")
    require_int(edge.receipt_time, "edge.receipt_time")
    if edge.event_interval is not None and not isinstance(edge.event_interval, Interval):
        raise ValidationError("edge.event_interval must be an Interval")
    if edge.evidence_ref is not None and not isinstance(edge.evidence_ref, NodeId):
        raise ValidationError("edge.evidence_ref must be a NodeId")
    return edge


class ProvenanceGraph:
    """Append-only in-memory provenance graph for any number of tenants.

    `revision` increases by one per accepted mutation (node, edge version,
    conflict, dispute or availability event). A caller that validated a proposal
    against revision r passes `expected_revision=r`; a commit against a changed
    graph is refused with STALE_REVISION and must be re-proposed, modelling the
    canonical atomic DAG guard against concurrent writers (IF-12).
    """

    def __init__(self, *, cycle_check_max_nodes: int | None = None) -> None:
        if cycle_check_max_nodes is not None:
            require_int(cycle_check_max_nodes, "cycle_check_max_nodes", minimum=1)
        self._cycle_cap = cycle_check_max_nodes
        self._nodes: dict[NodeId, Node] = {}
        self._edges: dict[str, list[Edge]] = {}  # edge_id -> versions (append-only)
        self._edge_tenant: dict[str, str] = {}
        self._out: dict[EdgeType, dict[NodeId, list[str]]] = {t: {} for t in EdgeType}
        self._in: dict[EdgeType, dict[NodeId, list[str]]] = {t: {} for t in EdgeType}
        self._bindings: dict[tuple, str] = {}
        self._conflicts: list[Conflict] = []
        self._conflicts_by_ref: dict[str, list[int]] = {}
        self._availability: dict[NodeId, list[tuple[int, Availability, str, str]]] = {}
        self._rejections: list[tuple[int, str, GReason, str]] = []  # audit of denied changes
        self.revision = 0

    # ---------------------------------------------------------------- internals

    def _bump(self) -> int:
        self.revision += 1
        return self.revision

    def _conflict(self, tenant: str, category: GReason, refs: Iterable[str], detail: str,
                  competing: object = None) -> str:
        rev = self._bump()
        cid = f"conflict:{tenant}:{len(self._conflicts) + 1}"
        refs_t = tuple(sorted(set(refs)))
        self._conflicts.append(Conflict(cid, tenant, category, refs_t, detail, rev, competing))
        for r in refs_t:
            self._conflicts_by_ref.setdefault(r, []).append(len(self._conflicts) - 1)
        return cid

    def _reject(self, subject: str, reason: GReason, detail: str, **kw) -> MutationResult:
        self._rejections.append((self.revision, subject, reason, detail))
        disp = kw.pop("disposition", Disposition.REJECTED)
        return MutationResult(disp, reason, detail, self.revision, **kw)

    def _visible(self, tenant: str, node_id: NodeId) -> bool:
        return node_id.tenant == tenant and node_id in self._nodes

    def _adj(self, edge_type: EdgeType, node: NodeId, reverse: bool) -> list[str]:
        return (self._in if reverse else self._out)[edge_type].get(node, [])

    def _other(self, edge_id: str, reverse: bool) -> NodeId:
        e = self._edges[edge_id][0]
        return e.source if reverse else e.target

    # ------------------------------------------------------------------ reading

    def node(self, tenant: str, node_id: NodeId) -> Node | None:
        return self._nodes.get(node_id) if self._visible(tenant, node_id) else None

    def availability(self, node_id: NodeId) -> Availability:
        events = self._availability.get(node_id)
        if events:
            return events[-1][1]
        return self._nodes[node_id].availability

    def edge_versions(self, tenant: str, edge_id: str) -> tuple[Edge, ...]:
        if self._edge_tenant.get(edge_id) != tenant:
            return ()
        return tuple(self._edges[edge_id])

    def current_edge(self, tenant: str, edge_id: str) -> Edge | None:
        v = self.edge_versions(tenant, edge_id)
        return v[-1] if v else None

    def conflicts(self, tenant: str) -> tuple[Conflict, ...]:
        return tuple(c for c in self._conflicts if c.tenant == tenant)

    def conflicts_touching(self, refs: Iterable[str]) -> tuple[str, ...]:
        idx: set[int] = set()
        for r in refs:
            idx.update(self._conflicts_by_ref.get(r, ()))
        return tuple(sorted(self._conflicts[i].conflict_id for i in idx))

    def rejection_log(self) -> tuple[tuple[int, str, GReason, str], ...]:
        return tuple(self._rejections)

    def node_count(self, tenant: str | None = None) -> int:
        return sum(1 for n in self._nodes if tenant is None or n.tenant == tenant)

    def edge_count(self, tenant: str | None = None) -> int:
        return sum(1 for e, t in self._edge_tenant.items() if tenant is None or t == tenant)

    # ------------------------------------------------------------------- nodes

    def add_node(self, node: Node, *, expected_revision: int | None = None) -> MutationResult:
        try:
            node = _validate_node(node)
        except ValidationError as e:
            return self._reject("node", GReason.MALFORMED, str(e))
        if expected_revision is not None and expected_revision != self.revision:
            return self._reject(str(node.id), GReason.STALE_REVISION,
                                f"proposal validated at revision {expected_revision}, graph is at {self.revision}")
        existing = self._nodes.get(node.id)
        if existing is not None:
            if existing == node:
                return MutationResult(Disposition.DUPLICATE, GReason.DUPLICATE_IDENTICAL,
                                      "identical node identity and content", self.revision)
            cid = self._conflict(node.id.tenant, GReason.IDENTITY_CONFLICT, [str(node.id)],
                                 "same immutable identity with different content; original retained", node)
            return MutationResult(Disposition.CONFLICT, GReason.IDENTITY_CONFLICT,
                                  "original node retained, competing claim recorded", self.revision, (cid,))
        self._nodes[node.id] = node
        return MutationResult(Disposition.APPENDED, GReason.OK, "", self._bump())

    def record_availability(self, tenant: str, node_id: NodeId, availability: Availability,
                            actor: str, reason: str) -> MutationResult:
        """Append an availability event (the node record itself is never rewritten)."""
        if not self._visible(tenant, node_id):
            return self._reject("availability", GReason.NOT_VISIBLE, "node not visible in scope")
        try:
            require_id(actor, "actor")
            require_id(reason, "reason")
            if not isinstance(availability, Availability):
                raise ValidationError("availability must be an Availability")
        except ValidationError as e:
            return self._reject("availability", GReason.MALFORMED, str(e))
        rev = self._bump()
        self._availability.setdefault(node_id, []).append((rev, availability, actor, reason))
        return MutationResult(Disposition.APPENDED, GReason.OK, "", rev)

    # ------------------------------------------------------------------- edges

    def add_edge(self, edge: Edge, *, expected_revision: int | None = None) -> MutationResult:
        try:
            edge = _validate_edge(edge)
        except ValidationError as e:
            return self._reject("edge", GReason.MALFORMED, str(e))
        if expected_revision is not None and expected_revision != self.revision:
            return self._reject(edge.edge_id, GReason.STALE_REVISION,
                                f"proposal validated at revision {expected_revision}, graph is at {self.revision}")
        tenant = edge.tenant
        # Missing and foreign endpoints are reported identically (no cross-tenant disclosure).
        for ref in (edge.source, edge.target) + ((edge.evidence_ref,) if edge.evidence_ref else ()):
            if not self._visible(tenant, ref):
                return self._reject(edge.edge_id, GReason.NOT_VISIBLE,
                                    "an endpoint or evidence reference is not visible in this scope")
        if edge.source == edge.target:
            return self._reject(edge.edge_id, GReason.SELF_REFERENCE, "edge endpoints are identical")
        rule = EDGE_RULES[edge.edge_type]
        if edge.source.node_type not in rule.sources or edge.target.node_type not in rule.targets:
            return self._reject(edge.edge_id, GReason.INVALID_ENDPOINT_TYPE,
                                f"{edge.edge_type.value} does not allow {edge.source.node_type.value} -> "
                                f"{edge.target.node_type.value} ({rule.note})")

        versions = self._edges.get(edge.edge_id)
        if versions is not None:
            return self._append_version(edge, versions)
        if edge.assertion_version != 1:
            return self._reject(edge.edge_id, GReason.VERSION_SEQUENCE, "a new assertion starts at version 1")
        existing = self._bindings.get(edge.binding())
        if existing is not None:
            return MutationResult(Disposition.DUPLICATE, GReason.DUPLICATE_ASSERTION,
                                  f"same logical assertion already recorded as {existing}", self.revision)

        if rule.acyclic:
            found, witness, exhausted = self._path_exists(edge.edge_type, edge.target, edge.source)
            if exhausted:
                return self._reject(edge.edge_id, GReason.CYCLE_CHECK_BUDGET_EXCEEDED,
                                    "cycle check budget exhausted; edge refused (fail closed)")
            if found:
                return self._reject(edge.edge_id, GReason.FORBIDDEN_CYCLE,
                                    f"{edge.edge_type.value} would close a cycle", witness=witness)

        rejection, disputes = self._semantic_checks(edge)
        if rejection is not None:
            return rejection
        self._edges[edge.edge_id] = [edge]
        self._edge_tenant[edge.edge_id] = tenant
        self._out[edge.edge_type].setdefault(edge.source, []).append(edge.edge_id)
        self._in[edge.edge_type].setdefault(edge.target, []).append(edge.edge_id)
        self._bindings[edge.binding()] = edge.edge_id
        rev = self._bump()
        cids = tuple(self._conflict(tenant, cat, refs, detail) for cat, refs, detail in disputes)
        if cids:
            return MutationResult(Disposition.APPENDED_DISPUTED, disputes[0][0],
                                  "; ".join(d for _, _, d in disputes), self.revision, cids)
        return MutationResult(Disposition.APPENDED, GReason.OK, "", rev)

    def _append_version(self, edge: Edge, versions: list[Edge]) -> MutationResult:
        last = versions[-1]
        if edge.assertion_version <= last.assertion_version:
            prior = versions[edge.assertion_version - 1] if edge.assertion_version >= 1 else None
            if prior == edge:
                return MutationResult(Disposition.DUPLICATE, GReason.DUPLICATE_IDENTICAL,
                                      "identical assertion version", self.revision)
            cid = self._conflict(edge.tenant, GReason.IDENTITY_CONFLICT, [edge.edge_id],
                                 "same edge identity and version with different content; original retained", edge)
            return MutationResult(Disposition.CONFLICT, GReason.IDENTITY_CONFLICT,
                                  "original assertion retained, competing claim recorded", self.revision, (cid,))
        if edge.assertion_version != last.assertion_version + 1:
            return self._reject(edge.edge_id, GReason.VERSION_SEQUENCE,
                                f"next assertion version must be {last.assertion_version + 1}")
        if (edge.tenant, edge.edge_type, edge.source, edge.target) != (last.tenant, last.edge_type, last.source, last.target):
            return self._reject(edge.edge_id, GReason.ENDPOINT_IMMUTABLE,
                                "edge type and endpoints are fixed for all assertion versions")
        versions.append(edge)
        return MutationResult(Disposition.APPENDED, GReason.OK, "new assertion version; prior retained", self._bump())

    def _semantic_checks(self, edge: Edge) -> tuple[MutationResult | None, list[tuple[GReason, list[str], str]]]:
        src, dst = self._nodes[edge.source], self._nodes[edge.target]
        disputes: list[tuple[GReason, list[str], str]] = []
        refs = [edge.edge_id, str(edge.source), str(edge.target)]
        t = edge.edge_type
        if t is E.DERIVED_FROM:
            if src.interval and dst.interval and src.interval.definitely_before(dst.interval):
                disputes.append((GReason.TIMELINE_INCOMPATIBLE, refs,
                                 "derived revision interval ends before its input interval starts"))
            for p in src.declared_parents:
                if p.node == dst.id and p.digest is not None and p.digest != dst.digest:
                    disputes.append((GReason.LINEAGE_DIGEST_MISMATCH, refs,
                                     "parent digest recorded at derivation differs from the input revision digest"))
        elif t is E.CUSTODY_SUCCESSOR:
            if src.subject != dst.subject:
                return self._reject(edge.edge_id, GReason.SUBJECT_MISMATCH,
                                    "custody successor and predecessor concern different item versions"), []
            if src.interval and dst.interval and src.interval.definitely_before(dst.interval):
                disputes.append((GReason.TIMELINE_INCOMPATIBLE, refs,
                                 "successor custody action ends before the prior action starts"))
            rivals = [eid for eid in self._adj(E.CUSTODY_SUCCESSOR, dst.id, True)
                      if self._edges[eid][0].source != src.id]
            if rivals:
                disputes.append((GReason.PARALLEL_CUSTODY_CLAIM, refs + rivals,
                                 "another custody action already claims the same predecessor; both preserved"))
        elif t is E.GENERATED_BY:
            if src.interval and dst.interval and src.interval.definitely_before(dst.interval):
                disputes.append((GReason.TIMELINE_INCOMPATIBLE, refs,
                                 "evidence interval ends before the generating activity starts"))
        elif t in (E.VERIFIED_BY, E.ANCHORED_TO):
            if dst.subject != src.id:
                return self._reject(edge.edge_id, GReason.SUBJECT_MISMATCH,
                                    "result/commitment subject is a different evidence version"), []
            if dst.subject_digest is not None and dst.subject_digest != src.digest:
                disputes.append((GReason.DIGEST_MISMATCH, refs,
                                 "result/commitment digest differs from the evidence version digest"))
        return None, disputes

    def dispute_edge(self, tenant: str, edge_id: str, actor: str, reason: str) -> MutationResult:
        """Append a dispute against an assertion; the assertion itself is never rewritten."""
        if self._edge_tenant.get(edge_id) != tenant:
            return self._reject(edge_id, GReason.NOT_VISIBLE, "edge not visible in scope")
        try:
            require_id(actor, "actor")
            require_id(reason, "reason")
        except ValidationError as e:
            return self._reject(edge_id, GReason.MALFORMED, str(e))
        cid = self._conflict(tenant, GReason.DISPUTED_ASSERTION, [edge_id], f"{actor}: {reason}")
        return MutationResult(Disposition.APPENDED, GReason.DISPUTED_ASSERTION, "", self.revision, (cid,))

    def _path_exists(self, edge_type: EdgeType, start: NodeId, goal: NodeId) -> tuple[bool, tuple[NodeId, ...], bool]:
        """Iterative BFS over one acyclic edge type. Returns (found, witness path, budget exhausted)."""
        if not self._in[edge_type].get(goal) or not self._out[edge_type].get(start):
            return False, (), False  # goal has no incoming / start has no outgoing edge: O(1)
        parent: dict[NodeId, NodeId | None] = {start: None}
        q = deque([start])
        out = self._out[edge_type]
        while q:
            n = q.popleft()
            for eid in out.get(n, ()):
                m = self._edges[eid][0].target
                if m in parent:
                    continue
                parent[m] = n
                if m == goal:
                    path = [m]
                    while parent[path[-1]] is not None:
                        path.append(parent[path[-1]])  # type: ignore[arg-type]
                    return True, tuple(reversed(path)), False
                if self._cycle_cap is not None and len(parent) > self._cycle_cap:
                    return False, (), True
                q.append(m)
        return False, (), False

    # ------------------------------------------------------------- traversals

    def traverse(self, tenant: str, start: NodeId, edge_types: Sequence[EdgeType], *,
                 reverse: bool, budget: Budget) -> Traversal:
        """Bounded deterministic BFS. `reverse=False` follows edge direction (source -> target)."""
        types = tuple(edge_types)
        if not isinstance(budget, Budget):
            raise ValidationError("budget must be a Budget")
        if not self._visible(tenant, start):
            return Traversal(None, "reverse" if reverse else "forward", types, Completeness.NOT_VISIBLE,
                             {}, (), (), (), ())
        depth: dict[NodeId, int] = {start: 0}
        edges_seen: set[str] = set()
        truncated: list[tuple[str, str]] = []
        unavailable: list[NodeId] = []
        q = deque([start])
        while q:
            n = q.popleft()
            av = self.availability(n)
            if av is not Availability.AVAILABLE:
                unavailable.append(n)
            if av is Availability.WITHHELD and n != start:
                truncated.append((str(n), "WITHHELD"))
                continue
            nbrs: list[tuple[NodeId, str]] = []
            for t in types:
                for eid in self._adj(t, n, reverse):
                    nbrs.append((self._other(eid, reverse), eid))
            if not nbrs:
                continue
            if depth[n] >= budget.max_depth:
                truncated.append((str(n), "DEPTH"))
                continue
            nbrs.sort()
            if len(nbrs) > budget.max_fanout:
                truncated.append((str(n), "FANOUT"))
                nbrs = nbrs[: budget.max_fanout]
            for m, eid in nbrs:
                if m.tenant != tenant:  # defensive: never cross scope, never disclose the foreign id
                    truncated.append((str(n), "CROSS_SCOPE_HOP"))
                    continue
                edges_seen.add(eid)
                if m in depth:
                    continue
                if len(depth) >= budget.max_nodes:
                    truncated.append((str(n), "NODE_BUDGET"))
                    break
                depth[m] = depth[n] + 1
                q.append(m)
        refs = [str(x) for x in depth] + list(edges_seen)
        return Traversal(start, "reverse" if reverse else "forward", types,
                         Completeness.PARTIAL if truncated else Completeness.COMPLETE,
                         depth, tuple(sorted(edges_seen)), tuple(sorted(set(truncated))),
                         tuple(sorted(set(unavailable))), self.conflicts_touching(refs))

    def ancestors(self, tenant: str, node: NodeId, budget: Budget) -> Traversal:
        """Input revisions a node was derived from (follows derived_from)."""
        return self.traverse(tenant, node, (E.DERIVED_FROM,), reverse=False, budget=budget)

    def descendants(self, tenant: str, node: NodeId, budget: Budget) -> Traversal:
        """Derived revisions downstream of a node (reverse derived_from)."""
        return self.traverse(tenant, node, (E.DERIVED_FROM,), reverse=True, budget=budget)

    def dependencies(self, tenant: str, node: NodeId, budget: Budget,
                     edge_types: Sequence[EdgeType] = DEPENDENCY_EDGE_TYPES) -> Traversal:
        """What a node depends on: inputs, generating activities and their actors."""
        return self.traverse(tenant, node, edge_types, reverse=False, budget=budget)

    def reverse_dependencies(self, tenant: str, node: NodeId, budget: Budget,
                             edge_types: Sequence[EdgeType] = DEPENDENCY_EDGE_TYPES) -> Traversal:
        return self.traverse(tenant, node, edge_types, reverse=True, budget=budget)

    def custody_history(self, tenant: str, action: NodeId, budget: Budget) -> Traversal:
        return self.traverse(tenant, action, (E.CUSTODY_SUCCESSOR,), reverse=False, budget=budget)

    def origins(self, tenant: str, node: NodeId, budget: Budget) -> "OriginReport":
        """Original sources of a (derived) node and every reason the answer may be incomplete."""
        tr = self.ancestors(tenant, node, budget)
        if tr.completeness is Completeness.NOT_VISIBLE:
            return OriginReport(node, Completeness.NOT_VISIBLE, (), (), (), (), tr)
        originals, unresolved, unavailable = [], [], []
        missing: list[tuple[NodeId, NodeId]] = []
        truncated_nodes = {s for s, _ in tr.truncated}
        for n in tr.nodes:
            nd = self._nodes[n]
            for p in nd.declared_parents:
                if p.node not in self._nodes:
                    missing.append((n, p.node))
            if self._out[E.DERIVED_FROM].get(n) or str(n) in truncated_nodes:
                continue
            if n.node_type is T.EVIDENCE:
                originals.append(n)
                if self.availability(n) is not Availability.AVAILABLE:
                    unavailable.append(n)
            else:
                unresolved.append(n)  # derived revision with no recorded input
        complete = (tr.completeness is Completeness.COMPLETE and not unresolved and not missing
                    and not unavailable and bool(originals))
        return OriginReport(node, Completeness.COMPLETE if complete else Completeness.PARTIAL,
                            tuple(sorted(originals)), tuple(sorted(unresolved)), tuple(sorted(missing)),
                            tuple(sorted(unavailable)), tr)

    def provenance_paths(self, tenant: str, start: NodeId, budget: Budget,
                         target: NodeId | None = None) -> "PathReport":
        """Enumerate simple derived_from paths from `start` to `target` (or to every sink).

        Iterative DFS in deterministic order; stops at `max_paths` and `max_depth`
        and labels the result PARTIAL rather than implying no other path exists.
        """
        if not self._visible(tenant, start) or (target is not None and not self._visible(tenant, target)):
            return PathReport(start, target, Completeness.NOT_VISIBLE, (), ())
        out = self._out[E.DERIVED_FROM]
        paths: list[tuple[NodeId, ...]] = []
        truncated: set[str] = set()
        # Backtracking DFS: one shared path list plus an on-path set, so each step costs O(fan-out),
        # not O(path length); a path tuple is copied only when it is emitted.
        path: list[NodeId] = [start]
        on_path: set[NodeId] = {start}
        frames: list[list] = []  # [sorted successors, next index] aligned with path
        expanded = 0
        stop = False

        def visit(n: NodeId) -> list[NodeId] | None:
            nonlocal expanded, stop
            succ = sorted(self._edges[e][0].target for e in out.get(n, ()))
            if (target is not None and n == target) or (target is None and not succ):
                paths.append(tuple(path))
                if len(paths) >= budget.max_paths:
                    stop = True
                return None
            if not succ:
                return None  # dead end that is not the requested target
            if len(path) - 1 >= budget.max_depth:
                truncated.add("DEPTH")
                return None
            expanded += 1
            if expanded > budget.max_nodes:
                truncated.add("NODE_BUDGET")
                stop = True
                return None
            if len(succ) > budget.max_fanout:
                truncated.add("FANOUT")
                succ = succ[: budget.max_fanout]
            return succ

        first = visit(start)
        if first is not None:
            frames.append([first, 0])
        while frames and not stop:
            frame = frames[-1]
            succ, i = frame
            if i >= len(succ):
                frames.pop()
                on_path.discard(path.pop())
                continue
            frame[1] = i + 1
            m = succ[i]
            if m in on_path:  # DAG by construction; guard kept for untrusted snapshots
                continue
            path.append(m)
            on_path.add(m)
            nxt = visit(m)
            if nxt is None:
                on_path.discard(path.pop())
            else:
                frames.append([nxt, 0])
        if stop and len(paths) >= budget.max_paths and any(
                m not in on_path for succ, i in frames for m in succ[i:]):
            truncated.add("MAX_PATHS")
        paths.sort()
        return PathReport(start, target, Completeness.PARTIAL if truncated else Completeness.COMPLETE,
                          tuple(paths), tuple(sorted(truncated)))

    def verify_derivation_path(self, tenant: str, path: Sequence[NodeId]) -> "PathCheck":
        """Check that each consecutive hop of a claimed path is a recorded derived_from edge."""
        if len(path) < 2:
            return PathCheck(False, 0, "a derivation path needs at least two nodes")
        for i, n in enumerate(path):
            if not isinstance(n, NodeId) or not self._visible(tenant, n):
                return PathCheck(False, i, "node not visible in scope")
        if len(set(path)) != len(path):
            return PathCheck(False, 0, "path repeats a node")
        out = self._out[E.DERIVED_FROM]
        for i in range(len(path) - 1):
            if not any(self._edges[e][0].target == path[i + 1] for e in out.get(path[i], ())):
                return PathCheck(False, i, f"no derived_from edge {path[i]} -> {path[i + 1]}")
        return PathCheck(True, None, "every hop is a recorded derived_from assertion")

    def impact_of(self, tenant: str, node: NodeId, budget: Budget) -> "ImpactReport":
        """Structural consequence of an invalid or unavailable node for downstream derived evidence.

        FULLY_DEPENDENT: every recorded derived_from lineage of the descendant to an
        original passes through `node`. HAS_INDEPENDENT_LINEAGE: at least one path
        reaches an original EVIDENCE node avoiding `node`. UNDETERMINED: budget or
        visibility stopped the search, so full dependence is not claimed.
        """
        desc = self.descendants(tenant, node, budget)
        if desc.completeness is Completeness.NOT_VISIBLE:
            return ImpactReport(node, Completeness.NOT_VISIBLE, {}, desc)
        downstream = desc.reached()
        # Region: everything reachable forward from the descendants without passing `node`.
        region: set[NodeId] = set()
        q = deque(downstream)
        region.update(downstream)
        exhausted = desc.completeness is not Completeness.COMPLETE
        out = self._out[E.DERIVED_FROM]
        while q:
            n = q.popleft()
            for eid in out.get(n, ()):
                m = self._edges[eid][0].target
                if m == node or m in region:
                    continue
                if len(region) >= budget.max_nodes:
                    exhausted = True
                    continue
                if self.availability(m) is Availability.WITHHELD:
                    exhausted = True
                    continue
                region.add(m)
                q.append(m)
        good = {n for n in region if n.node_type is T.EVIDENCE}
        q = deque(sorted(good))
        inc = self._in[E.DERIVED_FROM]
        while q:
            n = q.popleft()
            for eid in inc.get(n, ()):
                p = self._edges[eid][0].source
                if p in region and p not in good:
                    good.add(p)
                    q.append(p)
        cls: dict[NodeId, str] = {}
        for d in downstream:
            if d in good:
                cls[d] = "HAS_INDEPENDENT_LINEAGE"
            else:
                cls[d] = "UNDETERMINED" if exhausted else "FULLY_DEPENDENT"
        return ImpactReport(node, Completeness.PARTIAL if exhausted else Completeness.COMPLETE, cls, desc)

    def conflicting_ancestry(self, tenant: str, node: NodeId, budget: Budget) -> "AncestryConflicts":
        """Conflicts recorded against the node, its ancestors or the edges between them."""
        tr = self.ancestors(tenant, node, budget)
        if tr.completeness is Completeness.NOT_VISIBLE:
            return AncestryConflicts(node, Completeness.NOT_VISIBLE, ())
        refs = [str(n) for n in tr.nodes] + list(tr.edges)
        ids = set(self.conflicts_touching(refs))
        found = tuple(c for c in self._conflicts if c.conflict_id in ids)
        return AncestryConflicts(node, tr.completeness, found)

    # ------------------------------------------------------- support semantics

    def support_status(self, tenant: str, edge_id: str) -> "SupportStatus":
        """Computed support of an assertion. Never derived from the asserted confidence basis.

        Precedence: UNRESOLVED (an endpoint is not available) > CONFLICTED >
        MISSING_SUPPORT (evidence reference not available) > INDEPENDENTLY_VERIFIED >
        EVIDENCE_SUPPORTED > DECLARED. ANCHORED_TO edges are EXTERNAL_PENDING until an
        independent observation is supplied outside this engine.
        """
        e = self.current_edge(tenant, edge_id)
        if e is None:
            return SupportStatus(edge_id, "NOT_VISIBLE", "edge not visible in scope")
        note = "support status describes recorded evidence links only; it does not establish the asserted fact"
        if any(self.availability(n) is not Availability.AVAILABLE for n in (e.source, e.target)):
            return SupportStatus(edge_id, "UNRESOLVED", note)
        if self.conflicts_touching([edge_id]):
            return SupportStatus(edge_id, "CONFLICTED", note)
        if e.edge_type is E.ANCHORED_TO:
            return SupportStatus(edge_id, "EXTERNAL_PENDING", note)
        if e.evidence_ref is None:
            return SupportStatus(edge_id, "DECLARED", note)
        if self.availability(e.evidence_ref) is not Availability.AVAILABLE:
            return SupportStatus(edge_id, "MISSING_SUPPORT", note)
        ev = self._nodes[e.evidence_ref]
        for vid in self._out[E.VERIFIED_BY].get(e.evidence_ref, ()):
            res = self._nodes[self._edges[vid][0].target]
            if (res.verification_outcome is Outcome.VALID and ev.digest is not None
                    and res.subject_digest == ev.digest and not self.conflicts_touching([vid, str(res.id)])):
                return SupportStatus(edge_id, "INDEPENDENTLY_VERIFIED", note)
        return SupportStatus(edge_id, "EVIDENCE_SUPPORTED", note)

    def missing_references(self, tenant: str) -> tuple["MissingRef", ...]:
        """Declared references that do not resolve to a recorded node or link in this tenant."""
        out: list[MissingRef] = []
        for n, nd in self._nodes.items():
            if n.tenant != tenant:
                continue
            for p in nd.declared_parents:
                if p.node not in self._nodes:
                    out.append(MissingRef("DECLARED_PARENT_ABSENT", str(n), str(p.node)))
                elif not any(self._edges[e][0].target == p.node for e in self._out[E.DERIVED_FROM].get(n, ())):
                    out.append(MissingRef("DECLARED_PARENT_NOT_LINKED", str(n), str(p.node)))
            if n.node_type is T.DERIVED and not self._out[E.DERIVED_FROM].get(n):
                out.append(MissingRef("DERIVED_WITHOUT_INPUT", str(n), ""))
            if nd.subject is not None and nd.subject not in self._nodes:
                out.append(MissingRef("SUBJECT_ABSENT", str(n), str(nd.subject)))
            if self.availability(n) is not Availability.AVAILABLE:
                out.append(MissingRef(f"NODE_{self.availability(n).value}", str(n), ""))
        return tuple(sorted(out))

    # ------------------------------------------------------ projection / export

    def snapshot(self, tenant: str) -> tuple[tuple[Node, ...], tuple[Edge, ...]]:
        nodes = tuple(sorted((n for n in self._nodes.values() if n.id.tenant == tenant), key=lambda n: n.id))
        edges = tuple(sorted((v[-1] for eid, v in self._edges.items() if self._edge_tenant[eid] == tenant),
                             key=lambda e: e.edge_id))
        return nodes, edges

    def projection(self, tenant: str) -> dict:
        """Deterministic projection, independent of insertion order for the same accepted content."""
        nodes, edges = self.snapshot(tenant)
        return {
            "tenant": tenant,
            "nodes": [_node_json(n, self.availability(n.id)) for n in nodes],
            "edges": [_edge_json(e) for e in edges],
            "conflicts": sorted([c.category.value, list(c.refs)] for c in self.conflicts(tenant)),
        }

    def projection_digest(self, tenant: str) -> str:
        """SHA-256 over RFC 8785 JCS of the projection (C01 Engine B)."""
        return hashlib.sha256(canonicalize_value(self.projection(tenant))).hexdigest()


def _node_json(n: Node, availability: Availability) -> dict:
    return {
        "id": str(n.id), "digest": n.digest.hex() if n.digest else None,
        "interval": n.interval.to_list() if n.interval else None, "availability": availability.value,
        "origin": [n.origin.source_id, n.origin.stream_id, n.origin.epoch_id, n.origin.sequence] if n.origin else None,
        "parents": [[str(p.node), p.digest.hex() if p.digest else None] for p in n.declared_parents],
        "subject": str(n.subject) if n.subject else None,
        "subjectDigest": n.subject_digest.hex() if n.subject_digest else None,
        "outcome": n.verification_outcome.value if n.verification_outcome else None,
    }


def _edge_json(e: Edge) -> dict:
    return {
        "id": e.edge_id, "version": e.assertion_version, "type": e.edge_type.value,
        "source": str(e.source), "target": str(e.target), "actor": e.asserting_actor,
        "basis": e.confidence_basis.value, "receipt": e.receipt_time,
        "interval": e.event_interval.to_list() if e.event_interval else None,
        "evidence": str(e.evidence_ref) if e.evidence_ref else None,
    }


# --------------------------------------------------------------- query results


@dataclass(frozen=True)
class OriginReport:
    node: NodeId
    completeness: Completeness
    originals: tuple[NodeId, ...]
    unresolved_derived: tuple[NodeId, ...]
    missing_parents: tuple[tuple[NodeId, NodeId], ...]
    unavailable_originals: tuple[NodeId, ...]
    traversal: Traversal


@dataclass(frozen=True)
class PathReport:
    start: NodeId
    target: NodeId | None
    completeness: Completeness
    paths: tuple[tuple[NodeId, ...], ...]
    truncated: tuple[str, ...]


@dataclass(frozen=True)
class PathCheck:
    valid: bool
    first_invalid_hop: int | None
    detail: str


@dataclass(frozen=True)
class ImpactReport:
    node: NodeId
    completeness: Completeness
    classification: Mapping[NodeId, str]
    traversal: Traversal


@dataclass(frozen=True)
class AncestryConflicts:
    node: NodeId
    completeness: Completeness
    conflicts: tuple[Conflict, ...]


@dataclass(frozen=True)
class SupportStatus:
    edge_id: str
    status: str
    note: str


@dataclass(frozen=True, order=True)
class MissingRef:
    kind: str
    holder: str
    reference: str


# ------------------------------------------------- untrusted snapshot verifier


@dataclass(frozen=True)
class Violation:
    kind: str
    refs: tuple[str, ...]


@dataclass(frozen=True)
class ConsistencyReport:
    consistent: bool
    violations: tuple[Violation, ...]
    cycles: Mapping[EdgeType, tuple[tuple[NodeId, ...], ...]] = field(default_factory=dict)


def strongly_connected_components(nodes: Iterable[NodeId], succ: Mapping[NodeId, Sequence[NodeId]]) -> list[list[NodeId]]:
    """Iterative Tarjan SCC (no recursion). Returns components in deterministic order."""
    index: dict[NodeId, int] = {}
    low: dict[NodeId, int] = {}
    on_stack: set[NodeId] = set()
    stack: list[NodeId] = []
    comps: list[list[NodeId]] = []
    counter = 0
    for root in sorted(nodes):
        if root in index:
            continue
        work: list[tuple[NodeId, int]] = [(root, 0)]
        while work:
            v, i = work.pop()
            if i == 0:
                index[v] = low[v] = counter
                counter += 1
                stack.append(v)
                on_stack.add(v)
            children = succ.get(v, ())
            recurse = False
            while i < len(children):
                w = children[i]
                i += 1
                if w not in index:
                    work.append((v, i))
                    work.append((w, 0))
                    recurse = True
                    break
                if w in on_stack:
                    low[v] = min(low[v], index[w])
            if recurse:
                continue
            if low[v] == index[v]:
                comp = []
                while True:
                    w = stack.pop()
                    on_stack.discard(w)
                    comp.append(w)
                    if w == v:
                        break
                comps.append(sorted(comp))
            if work:
                parent = work[-1][0]
                low[parent] = min(low[parent], low[v])
    return comps


def verify_snapshot(nodes: Sequence[Node], edges: Sequence[Edge], tenant: str) -> ConsistencyReport:
    """Verify every structural invariant of an UNTRUSTED graph snapshot for one tenant.

    Unlike `ProvenanceGraph.add_*`, nothing here assumes the snapshot was built
    through validated appends, so imported or mutated snapshots are checked.
    """
    v: list[Violation] = []
    by_id: dict[NodeId, Node] = {}
    for n in nodes:
        try:
            _validate_node(n)
        except ValidationError as e:
            v.append(Violation("MALFORMED_NODE", (repr(getattr(n, "id", n)), str(e))))
            continue
        if n.id.tenant != tenant:
            v.append(Violation("FOREIGN_NODE", ("<foreign>",)))
            continue
        if n.id in by_id and by_id[n.id] != n:
            v.append(Violation("IDENTITY_CONFLICT", (str(n.id),)))
            continue
        by_id[n.id] = n
    seen_ids: dict[str, Edge] = {}
    bindings: dict[tuple, str] = {}
    succ: dict[EdgeType, dict[NodeId, list[NodeId]]] = {t: {} for t in ACYCLIC_EDGE_TYPES}
    for e in edges:
        try:
            _validate_edge(e)
        except ValidationError as ex:
            v.append(Violation("MALFORMED_EDGE", (repr(getattr(e, "edge_id", e)), str(ex))))
            continue
        if e.edge_id in seen_ids:
            v.append(Violation("DUPLICATE_EDGE_ID", (e.edge_id,)))
            continue
        seen_ids[e.edge_id] = e
        if e.tenant != tenant or e.source.tenant != tenant or e.target.tenant != tenant:
            v.append(Violation("CROSS_SCOPE_EDGE", (e.edge_id,)))
            continue
        if e.source not in by_id or e.target not in by_id:
            v.append(Violation("MISSING_ENDPOINT", (e.edge_id,)))
            continue
        if e.evidence_ref is not None and e.evidence_ref not in by_id:
            v.append(Violation("MISSING_EVIDENCE_REF", (e.edge_id, str(e.evidence_ref))))
        if e.source == e.target:
            v.append(Violation("SELF_REFERENCE", (e.edge_id,)))
            continue
        rule = EDGE_RULES[e.edge_type]
        if e.source.node_type not in rule.sources or e.target.node_type not in rule.targets:
            v.append(Violation("INVALID_ENDPOINT_TYPE", (e.edge_id,)))
            continue
        if e.binding() in bindings:
            v.append(Violation("DUPLICATE_ASSERTION", (bindings[e.binding()], e.edge_id)))
        bindings[e.binding()] = e.edge_id
        if e.edge_type is E.CUSTODY_SUCCESSOR and by_id[e.source].subject != by_id[e.target].subject:
            v.append(Violation("SUBJECT_MISMATCH", (e.edge_id,)))
        if e.edge_type in (E.VERIFIED_BY, E.ANCHORED_TO) and by_id[e.target].subject != e.source:
            v.append(Violation("SUBJECT_MISMATCH", (e.edge_id,)))
        if rule.acyclic:
            succ[e.edge_type].setdefault(e.source, []).append(e.target)
    cycles: dict[EdgeType, tuple[tuple[NodeId, ...], ...]] = {}
    for t, s in succ.items():
        for k in s:
            s[k].sort()
        comps = [c for c in strongly_connected_components(by_id.keys(), s) if len(c) > 1]
        if comps:
            cycles[t] = tuple(tuple(c) for c in comps)
            for c in comps:
                v.append(Violation(f"FORBIDDEN_CYCLE_{t.value}", tuple(str(x) for x in c)))
    for n in by_id.values():
        if n.id.node_type is T.DERIVED and not succ[E.DERIVED_FROM].get(n.id):
            v.append(Violation("DERIVED_WITHOUT_INPUT", (str(n.id),)))
    v.sort(key=lambda x: (x.kind, x.refs))
    structural = [x for x in v if x.kind != "DERIVED_WITHOUT_INPUT" and x.kind != "MISSING_EVIDENCE_REF"]
    return ConsistencyReport(not structural, tuple(v), cycles)
