"""Evidence provenance graph (P20, M10): persistent product integration of Engine G.

Engine G (``veritrace_c02.graph``) is the unmodified Package C reference engine (research/veritrace-mathematics
``abc5b7a``; byte identity pinned by tests). It owns every graph semantic: endpoint-type rules, the
``derived_from`` and ``custody_successor`` DAG invariants, duplicate and identity handling, disputes
(timeline incompatibility, lineage digest mismatch, parallel custody claims, subject mismatch), bounded
traversal with explicit truncation, and computed support status. This module adds what Package C lacks:

- durable, tenant-scoped PostgreSQL storage (vt.prov_node / vt.prov_edge / vt.prov_conflict) with FORCE RLS,
  composite tenant foreign keys and append-only triggers;
- an atomic write guard: every provenance mutation of a tenant runs under one transaction-scoped advisory
  lock, so two concurrent edges can never jointly close a forbidden cycle; the binding unique index and the
  append-only triggers back the engine's rules in the database;
- hydration: for each mutation or traversal the engine is loaded with exactly the bounded subgraph its rules
  need (endpoints, the reachable acyclic region, rival custody claims, same-binding assertions). Hydration is
  bounded and fails closed (CYCLE_CHECK_BUDGET_EXCEEDED) instead of accepting an edge it could not check.

Nothing here infers a relationship. An edge is an attributed assertion; identical checksums or timestamps
never create one.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import uuid
from dataclasses import dataclass

from veritrace_c02 import graph as G
from veritrace_c02.common import Interval, ValidationError
from veritrace_math import jcs

from . import audit, permissions
from .errors import BadRequest, Conflict, NotVisible, VeritraceError
from .storage import StorageIntegrityError

ENGINE_G_SOURCE = "research/veritrace-mathematics@abc5b7a prototypes/mathematical-engines/c02/src/veritrace_c02/graph.py"
CYCLE_CHECK_MAX_NODES = 10_000      # product bound for OD-G-5 (fail closed when exceeded); not a policy approval
HYDRATION_MAX_NODES = 20_000        # hard bound on nodes loaded for one traversal
MAX_BUDGET = G.Budget(max_depth=64, max_nodes=5_000, max_fanout=500, max_paths=100)
INCOMPLETENESS_KINDS = frozenset({"DERIVED_WITHOUT_INPUT"})
OPEN_DECISIONS = ("OD-G-1", "OD-G-2", "OD-G-3", "OD-G-4", "OD-G-5", "OD-G-6")
MAX_RECEIPT_MS = 2**53 - 1
_RECEIPT_FILTER = """
  ($1::bigint IS NULL AND $2::bigint IS NULL OR
   (SELECT v.receipt_time_ms FROM vt.prov_edge v
    WHERE v.tenant_id = e.tenant_id AND v.edge_id = e.edge_id
    ORDER BY v.assertion_version DESC LIMIT 1)
   BETWEEN COALESCE($1::bigint, '-9223372036854775808'::bigint)
       AND COALESCE($2::bigint, '9223372036854775807'::bigint))
"""


class ProvenanceRejected(VeritraceError):
    status, code, public_message = 422, "PROVENANCE_REJECTED", "The provenance assertion was refused."


def now_ms() -> int:
    return int(dt.datetime.now(dt.timezone.utc).timestamp() * 1000)


def to_ms(t: dt.datetime | None) -> int | None:
    return None if t is None else int(t.timestamp() * 1000)


def _interval(lo, hi) -> Interval | None:
    return None if lo is None else Interval(int(lo), int(hi))


@dataclass
class _Hydrated:
    engine: G.ProvenanceGraph
    by_uuid: dict[str, G.NodeId]
    by_node: dict[G.NodeId, str]


class ProvenanceService:
    def __init__(self, db, store=None):
        self.db, self.store = db, store

    # ------------------------------------------------------------------ node identity
    @staticmethod
    def _node_id(row: dict, tenant_id: str) -> G.NodeId:
        return G.NodeId(str(tenant_id), G.NodeType(row["node_type"]), row["resource_key"], row["version"])

    def _engine_node(self, row: dict, tenant_id: str, subjects: dict[str, G.NodeId],
                     availability: G.Availability | None = None) -> G.Node:
        nid = self._node_id(row, tenant_id)
        parents = tuple(G.ParentRef(G.NodeId(str(tenant_id), G.NodeType(p["type"]), p["key"], p["version"]),
                                    bytes.fromhex(p["digest"]) if p.get("digest") else None)
                        for p in (row["declared_parents"] or []))
        subject = subjects.get(str(row["subject_node_id"])) if row["subject_node_id"] else None
        return G.Node(nid, bytes(row["digest"]) if row["digest"] else None,
                      _interval(row["interval_lo_ms"], row["interval_hi_ms"]),
                      availability or G.Availability(row["availability"]), None, parents, subject,
                      bytes(row["subject_digest"]) if row["subject_digest"] else None, None)

    def ensure_node(self, t, tenant_id: str, actor_id: str, node_type: str, key: str, version: int, *,
                    digest: bytes | None = None, interval: tuple[int, int] | None = None,
                    subject_node_id: str | None = None, subject_digest: bytes | None = None,
                    declared_parents: list[dict] | None = None, correlation_id: str = "") -> str:
        """Register a typed node once (identity is immutable). An identical re-registration returns the node;
        a different claim on the same identity is kept as an IDENTITY_CONFLICT and the original is retained."""
        parents = declared_parents or []
        row = t.one("SELECT * FROM vt.prov_node WHERE tenant_id = $1 AND node_type = $2 AND resource_key = $3 "
                    "AND version = $4", tenant_id, node_type, key, version)
        if row is not None:
            same = (bytes(row["digest"]) if row["digest"] else None) == digest and \
                (_interval(row["interval_lo_ms"], row["interval_hi_ms"]) == (Interval(*interval) if interval else None)) \
                and (str(row["subject_node_id"]) if row["subject_node_id"] else None) == subject_node_id
            if not same:
                self._record_conflict(t, tenant_id, actor_id, "IDENTITY_CONFLICT", [f"node:{row['node_id']}"],
                                      "same immutable node identity claimed with different content; original "
                                      "retained", {"digest": digest.hex() if digest else None}, correlation_id)
            return str(row["node_id"])
        # Validate with the engine before persisting (no invalid record is persisted: SC-09).
        subjects = {}
        if subject_node_id:
            srow = t.one("SELECT * FROM vt.prov_node WHERE node_id = $1", subject_node_id)
            if srow is None:
                raise NotVisible()
            subjects[subject_node_id] = self._node_id(srow, tenant_id)
        probe = {"node_type": node_type, "resource_key": key, "version": version, "digest": digest,
                 "interval_lo_ms": interval[0] if interval else None, "interval_hi_ms": interval[1] if interval else None,
                 "availability": "AVAILABLE", "declared_parents": parents, "subject_node_id": subject_node_id,
                 "subject_digest": subject_digest}
        try:
            node = self._engine_node(probe, tenant_id, subjects)
            if node.id.node_type is G.NodeType.VERIFICATION_RESULT:
                raise ValidationError("verification-result nodes are not registered by this product version")
            res = G.ProvenanceGraph().add_node(node)
        except (ValidationError, ValueError, KeyError) as e:
            raise BadRequest(f"invalid provenance node: {e}") from e
        if not res.accepted:
            raise BadRequest(f"invalid provenance node: {res.reason.value} {res.detail}")
        node_uuid = str(uuid.uuid4())
        t.run("INSERT INTO vt.prov_node (node_id, tenant_id, node_type, resource_key, version, digest, interval_lo_ms, "
              "interval_hi_ms, subject_node_id, subject_digest, declared_parents, registered_by) "
              "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)", node_uuid, tenant_id, node_type, key, version, digest,
              interval[0] if interval else None, interval[1] if interval else None, subject_node_id, subject_digest,
              parents, actor_id)
        return node_uuid

    def evidence_node(self, t, tenant_id: str, actor_id: str, evidence_id: str, correlation_id: str = "") -> str:
        ev = t.one("SELECT evidence_id, version, raw_sha256, acquired_at, received_at FROM vt.evidence "
                   "WHERE evidence_id = $1", evidence_id)
        if ev is None:
            raise NotVisible()
        # The evidence time interval is only what is known: the claimed acquisition time (if any) to receipt.
        lo = to_ms(ev["acquired_at"]) if ev["acquired_at"] and ev["acquired_at"] <= ev["received_at"] else None
        interval = (lo, to_ms(ev["received_at"])) if lo is not None else None
        return self.ensure_node(t, tenant_id, actor_id, "EVIDENCE", str(ev["evidence_id"]), ev["version"],
                                digest=bytes(ev["raw_sha256"]), interval=interval, correlation_id=correlation_id)

    # ------------------------------------------------------------------ conflicts
    def _record_conflict(self, t, tenant_id, actor_id, category: str, refs: list[str], detail: str,
                         competing: dict | None, correlation_id: str) -> str:
        cid = str(uuid.uuid4())
        t.run("INSERT INTO vt.prov_conflict (conflict_id, tenant_id, category, refs, detail, competing, raised_by, "
              "correlation_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)", cid, tenant_id, category, sorted(set(refs)),
              detail[:4000], competing, actor_id, correlation_id or "-")
        audit.append(t, tenant_id=tenant_id, principal_id=actor_id, action="provenance.conflict",
                     resource_type="prov_conflict", resource_id=cid, outcome="SUCCESS",
                     correlation_id=correlation_id or "-", detail={"category": category, "refs": sorted(set(refs))})
        return cid

    def record_conflict(self, t, tenant_id, actor_id, category, refs, detail, competing=None, correlation_id=""):
        return self._record_conflict(t, tenant_id, actor_id, category, refs, detail, competing, correlation_id)

    # ------------------------------------------------------------------ hydration
    def _load_nodes(self, t, tenant_id: str, ids: set[str], hyd: _Hydrated, availability_check: bool = False) -> None:
        ids = {i for i in ids if i and i not in hyd.by_uuid}
        if not ids:
            return
        rows = t.q("SELECT * FROM vt.prov_node WHERE node_id = ANY($1::uuid[])", tuple(sorted(ids)))
        subj_ids = {str(r["subject_node_id"]) for r in rows if r["subject_node_id"]} - set(hyd.by_uuid)
        subj_rows = t.q("SELECT * FROM vt.prov_node WHERE node_id = ANY($1::uuid[])", tuple(sorted(subj_ids))) if subj_ids else []
        subjects = {str(r["node_id"]): self._node_id(r, tenant_id) for r in subj_rows}
        subjects.update({u: n for u, n in hyd.by_uuid.items()})
        for r in rows:
            subjects.setdefault(str(r["node_id"]), self._node_id(r, tenant_id))
        for r in sorted(rows, key=lambda r: (r["registered_at"], str(r["node_id"]))):
            av = self._observed_availability(t, tenant_id, r) if availability_check else None
            node = self._engine_node(r, tenant_id, subjects, av)
            res = hyd.engine.add_node(node)
            if not res.accepted and res.disposition is not G.Disposition.DUPLICATE:
                raise RuntimeError(f"persisted node failed engine validation: {res.reason.value}")
            hyd.by_uuid[str(r["node_id"])] = node.id
            hyd.by_node[node.id] = str(r["node_id"])

    def _observed_availability(self, t, tenant_id: str, row: dict) -> G.Availability | None:
        """Projection-time observation: is the referenced original or derived content still in the vault?"""
        if self.store is None or row["node_type"] not in ("EVIDENCE", "DERIVED"):
            return None
        table, col = ("vt.evidence", "evidence_id") if row["node_type"] == "EVIDENCE" else ("vt.derived_artifact",
                                                                                            "derived_id")
        try:
            uuid.UUID(row["resource_key"])
        except ValueError:
            return G.Availability.UNAVAILABLE
        rec = t.one(f"SELECT storage_ref FROM {table} WHERE {col} = $1", row["resource_key"])
        if rec is None:
            return G.Availability.UNAVAILABLE
        try:
            with self.store.open_original(rec["storage_ref"], tenant_id):
                return None
        except (OSError, StorageIntegrityError):
            return G.Availability.UNAVAILABLE

    def _engine_edge(self, r: dict, tenant_id: str, hyd: _Hydrated) -> G.Edge:
        return G.Edge(str(r["edge_id"]), r["assertion_version"], str(tenant_id), G.EdgeType(r["edge_type"]),
                      hyd.by_uuid[str(r["source_node_id"])], hyd.by_uuid[str(r["target_node_id"])],
                      str(r["asserting_actor"]), G.ConfidenceBasis(r["confidence_basis"]), r["receipt_time_ms"],
                      _interval(r["event_lo_ms"], r["event_hi_ms"]),
                      hyd.by_uuid[str(r["evidence_node_id"])] if r["evidence_node_id"] else None)

    def _load_edges(self, t, tenant_id: str, rows: list[dict], hyd: _Hydrated) -> None:
        need = set()
        for r in rows:
            need.update(str(x) for x in (r["source_node_id"], r["target_node_id"], r["evidence_node_id"]) if x)
        self._load_nodes(t, tenant_id, need, hyd)
        for r in sorted(rows, key=lambda r: (r["created_at"], str(r["edge_id"]), r["assertion_version"])):
            hyd.engine.add_edge(self._engine_edge(r, tenant_id, hyd))

    def _reachable(self, t, start: str, edge_types: list[str], reverse: bool, max_depth: int | None,
                   limit: int, receipt_scope: tuple[int | None, int | None] = (None, None)) -> list[str]:
        a, b = ("target_node_id", "source_node_id") if reverse else ("source_node_id", "target_node_id")
        rows = t.q(f"""
            WITH RECURSIVE r(node_id, depth) AS (
              SELECT $3::uuid, 0
              UNION
              SELECT e.{b}, r.depth + 1 FROM r JOIN vt.prov_edge e ON e.{a} = r.node_id
              WHERE e.edge_type = ANY($4::text[]) AND e.assertion_version = 1
                AND ($5::integer IS NULL OR r.depth < $5) AND {_RECEIPT_FILTER}
            )
            SELECT node_id FROM (SELECT node_id, min(depth) AS d FROM r GROUP BY node_id) x
            ORDER BY d, node_id LIMIT $6""", *receipt_scope, start, tuple(edge_types), max_depth, limit)
        return [str(r["node_id"]) for r in rows]

    # ------------------------------------------------------------------ append
    def append_edge(self, t, tenant_id: str, actor_id: str, edge_type: str, source_node_id: str,
                    target_node_id: str, *, evidence_node_id: str | None = None, basis: str = "DECLARED",
                    event_interval: tuple[int, int] | None = None, correlation_id: str = "",
                    edge_id: str | None = None, assertion_version: int = 1, receipt_time_ms: int | None = None) -> dict:
        """Append one attributed assertion inside the caller's transaction. Raises ProvenanceRejected (with the
        engine's reason) for a refused edge; returns the persisted disposition otherwise."""
        try:
            etype = G.EdgeType(edge_type)
            cbasis = G.ConfidenceBasis(basis)
        except ValueError as e:
            raise BadRequest("unknown edge type or confidence basis") from e
        t.run("SELECT pg_advisory_xact_lock(hashtextextended('prov:' || $1::text, 0))", str(tenant_id))
        hyd = _Hydrated(G.ProvenanceGraph(cycle_check_max_nodes=CYCLE_CHECK_MAX_NODES), {}, {})
        endpoints = {source_node_id, target_node_id} | ({evidence_node_id} if evidence_node_id else set())
        for x in endpoints:
            try:
                uuid.UUID(str(x))
            except ValueError as e:
                raise ProvenanceRejected("an endpoint or evidence reference is not visible in this scope",
                                         detail={"reason": "NOT_VISIBLE"}) from e
        self._load_nodes(t, tenant_id, endpoints, hyd)
        if any(x not in hyd.by_uuid for x in endpoints):
            raise ProvenanceRejected("an endpoint or evidence reference is not visible in this scope",
                                     detail={"reason": "NOT_VISIBLE"})
        rule = G.EDGE_RULES[etype]
        if rule.acyclic:
            region = self._reachable(t, target_node_id, [edge_type], False, None, CYCLE_CHECK_MAX_NODES + 2)
            if len(region) > CYCLE_CHECK_MAX_NODES + 1:
                raise ProvenanceRejected("cycle check budget exhausted; edge refused (fail closed)",
                                         detail={"reason": "CYCLE_CHECK_BUDGET_EXCEEDED"})
            rows = t.q("SELECT * FROM vt.prov_edge WHERE edge_type = $1 AND source_node_id = ANY($2::uuid[])",
                       edge_type, tuple(region))
            self._load_edges(t, tenant_id, rows, hyd)
        if etype is G.EdgeType.CUSTODY_SUCCESSOR:
            rivals = t.q("SELECT * FROM vt.prov_edge WHERE edge_type = 'custody_successor' AND target_node_id = $1",
                         target_node_id)
            self._load_edges(t, tenant_id, rivals, hyd)
        same = t.q("SELECT * FROM vt.prov_edge WHERE edge_type = $1 AND source_node_id = $2 AND target_node_id = $3 "
                   "AND asserting_actor = $4 AND evidence_node_id IS NOT DISTINCT FROM $5::uuid",
                   edge_type, source_node_id, target_node_id, actor_id, evidence_node_id)
        if edge_id:
            same += t.q("SELECT * FROM vt.prov_edge WHERE edge_id = $1", edge_id)
        self._load_edges(t, tenant_id, same, hyd)
        eid = edge_id or str(uuid.uuid4())
        receipt = receipt_time_ms if receipt_time_ms is not None else now_ms()
        try:
            edge = G.Edge(eid, assertion_version, str(tenant_id), etype, hyd.by_uuid[source_node_id],
                          hyd.by_uuid[target_node_id], str(actor_id), cbasis, receipt,
                          Interval(*event_interval) if event_interval else None,
                          hyd.by_uuid[evidence_node_id] if evidence_node_id else None)
        except (ValidationError, ValueError) as e:
            raise BadRequest(f"invalid provenance edge: {e}") from e
        conflicts_before = len(hyd.engine.conflicts(str(tenant_id)))
        res = hyd.engine.add_edge(edge)
        if res.disposition is G.Disposition.DUPLICATE:
            existing = next((str(r["edge_id"]) for r in same if r["assertion_version"] == 1), eid)
            return {"edge_id": existing, "disposition": "DUPLICATE", "reason": res.reason.value}
        if res.disposition is G.Disposition.CONFLICT:
            c = hyd.engine.conflicts(str(tenant_id))[-1]
            cid = self._record_conflict(t, tenant_id, actor_id, c.category.value, [f"edge:{eid}"], c.detail,
                                        {"edge_type": edge_type, "source": source_node_id, "target": target_node_id},
                                        correlation_id)
            return {"edge_id": eid, "disposition": "CONFLICT", "reason": res.reason.value, "conflict_ids": [cid]}
        if not res.accepted:
            witness = [hyd.by_node.get(n) for n in res.witness]
            raise ProvenanceRejected(f"{res.reason.value}: {res.detail}",
                                     detail={"reason": res.reason.value, "witness": witness})
        t.run("INSERT INTO vt.prov_edge (edge_id, assertion_version, tenant_id, edge_type, source_node_id, "
              "target_node_id, evidence_node_id, asserting_actor, confidence_basis, receipt_time_ms, event_lo_ms, "
              "event_hi_ms, disposition, engine_reason, correlation_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,"
              "$12,$13,$14,$15)", eid, assertion_version, tenant_id, edge_type, source_node_id, target_node_id,
              evidence_node_id, actor_id, basis, receipt, event_interval[0] if event_interval else None,
              event_interval[1] if event_interval else None, res.disposition.value, res.reason.value,
              correlation_id or "-")
        cids = []
        for c in hyd.engine.conflicts(str(tenant_id))[conflicts_before:]:
            if c.conflict_id not in res.conflict_ids:
                continue
            refs = []
            for r in c.refs:
                if r == eid or r in {str(x["edge_id"]) for x in same}:
                    refs.append(f"edge:{r}")
                elif r in {str(n) for n in hyd.by_node}:
                    refs.append(f"node:{next(u for n, u in hyd.by_node.items() if str(n) == r)}")
                else:
                    refs.append(f"edge:{r}")
            cids.append(self._record_conflict(t, tenant_id, actor_id, c.category.value, refs, c.detail, None,
                                              correlation_id))
        audit.append(t, tenant_id=tenant_id, principal_id=actor_id, action="provenance.append",
                     resource_type="prov_edge", resource_id=eid, outcome="SUCCESS", correlation_id=correlation_id or "-",
                     detail={"edge_type": edge_type, "disposition": res.disposition.value,
                             "reason": res.reason.value, "conflicts": cids})
        return {"edge_id": eid, "disposition": res.disposition.value, "reason": res.reason.value, "conflict_ids": cids}

    def dispute_edge(self, t, tenant_id: str, actor_id: str, edge_id: str, reason: str, correlation_id: str) -> str:
        if not isinstance(reason, str) or not 10 <= len(reason.strip()) <= 2000:
            raise BadRequest("a dispute reason of 10 to 2000 characters is required")
        try:
            uuid.UUID(str(edge_id))
        except ValueError as e:
            raise NotVisible() from e
        if t.one("SELECT 1 AS x FROM vt.prov_edge WHERE edge_id = $1", edge_id) is None:
            raise NotVisible()
        return self._record_conflict(t, tenant_id, actor_id, "DISPUTED_ASSERTION", [f"edge:{edge_id}"],
                                     reason.strip(), None, correlation_id)

    def review_conflict(self, t, tenant_id: str, actor_id: str, conflict_id: str, decision: str, reason: str,
                        correlation_id: str) -> dict:
        if decision not in ("UNDER_REVIEW", "RESOLVED", "REOPENED"):
            raise BadRequest("decision must be UNDER_REVIEW, RESOLVED or REOPENED")
        if not isinstance(reason, str) or not 10 <= len(reason.strip()) <= 2000:
            raise BadRequest("a review reason of 10 to 2000 characters is required")
        c = t.one("SELECT * FROM vt.prov_conflict WHERE conflict_id = $1", conflict_id)
        if c is None:
            raise NotVisible()
        if str(c["raised_by"]) == str(actor_id) and decision == "RESOLVED":
            raise Conflict("the principal who raised a conflict cannot resolve it (separation of duties)")
        cur = self._conflict_status(t, conflict_id)
        allowed = {"OPEN": ("UNDER_REVIEW", "RESOLVED"), "UNDER_REVIEW": ("RESOLVED",),
                   "RESOLVED": ("REOPENED",), "REOPENED": ("UNDER_REVIEW", "RESOLVED")}
        if decision not in allowed[cur]:
            raise Conflict(f"conflict is {cur}; {decision} is not permitted")
        rid = str(uuid.uuid4())
        t.run("INSERT INTO vt.prov_conflict_review (review_id, tenant_id, conflict_id, decision, reason, reviewer, "
              "correlation_id) VALUES ($1,$2,$3,$4,$5,$6,$7)", rid, tenant_id, conflict_id, decision, reason.strip(),
              actor_id, correlation_id)
        audit.append(t, tenant_id=tenant_id, principal_id=actor_id, action="provenance.conflict_review",
                     resource_type="prov_conflict", resource_id=conflict_id, outcome="SUCCESS",
                     correlation_id=correlation_id, detail={"decision": decision, "from": cur})
        return {"conflict_id": conflict_id, "status": decision, "review_id": rid}

    @staticmethod
    def _conflict_status(t, conflict_id: str) -> str:
        r = t.one("SELECT decision FROM vt.prov_conflict_review WHERE conflict_id = $1 ORDER BY decided_at DESC, "
                  "review_id DESC LIMIT 1", conflict_id)
        return r["decision"] if r else "OPEN"

    def conflicts_for(self, t, refs: list[str]) -> list[dict]:
        if not refs:
            return []
        rows = t.q("SELECT c.*, (SELECT decision FROM vt.prov_conflict_review r WHERE r.conflict_id = c.conflict_id "
                   "ORDER BY decided_at DESC, review_id DESC LIMIT 1) AS status FROM vt.prov_conflict c "
                   "WHERE c.refs ?| $1::text[] ORDER BY c.raised_at, c.conflict_id", tuple(sorted(set(refs))))
        return [{"conflict_id": str(r["conflict_id"]), "category": r["category"], "refs": r["refs"],
                 "detail": r["detail"], "status": r["status"] or "OPEN", "raised_by": str(r["raised_by"]),
                 "raised_at": r["raised_at"]} for r in rows]

    # ------------------------------------------------------------------ reads
    def node_view(self, t, node_uuid: str) -> dict | None:
        r = t.one("SELECT * FROM vt.prov_node WHERE node_id = $1", node_uuid)
        return None if r is None else self._node_json(r, None, None)

    @staticmethod
    def _node_json(r: dict, depth: int | None, availability: str | None) -> dict:
        return {"node_id": str(r["node_id"]), "type": r["node_type"], "key": r["resource_key"], "version": r["version"],
                "digest": bytes(r["digest"]).hex() if r["digest"] else None,
                "interval_ms": [r["interval_lo_ms"], r["interval_hi_ms"]] if r["interval_lo_ms"] is not None else None,
                "subject_node_id": str(r["subject_node_id"]) if r["subject_node_id"] else None,
                "availability": availability or r["availability"], "depth": depth,
                "registered_at": r["registered_at"]}

    def find_node(self, t, node_type: str, key: str, version: int | None = None) -> str | None:
        r = t.one("SELECT node_id FROM vt.prov_node WHERE node_type = $1 AND resource_key = $2 "
                  "AND ($3::int IS NULL OR version = $3) ORDER BY version DESC LIMIT 1", node_type, key, version)
        return str(r["node_id"]) if r else None

    def projection(self, tenant_id: str, start_node_id: str, *, edge_types: list[str], direction: str,
                   budget: G.Budget, actor_id: str | None = None, correlation_id: str = "",
                   receipt_scope: tuple[int | None, int | None] = (None, None)) -> dict:
        """Bounded, deterministic API projection (contract veritrace.provenance-projection/v1)."""
        try:
            types = [G.EdgeType(x) for x in edge_types]
        except ValueError as e:
            raise BadRequest("unknown edge type") from e
        if direction not in ("forward", "reverse"):
            raise BadRequest("direction must be forward or reverse")
        try:
            uuid.UUID(str(start_node_id))
        except ValueError as e:
            raise NotVisible() from e
        with self.db.tenant_tx(tenant_id, isolation="REPEATABLE READ") as t:
            if t.one("SELECT 1 AS x FROM vt.prov_node WHERE node_id = $1", start_node_id) is None:
                raise NotVisible()
            limit = min(HYDRATION_MAX_NODES, budget.max_nodes * (budget.max_fanout + 1) + 1)
            region = self._reachable(t, start_node_id, [x.value for x in types], direction == "reverse",
                                     budget.max_depth + 1, limit + 1, receipt_scope)
            hydration_truncated = len(region) > limit
            region = region[:limit]
            hyd = _Hydrated(G.ProvenanceGraph(), {}, {})
            self._load_nodes(t, tenant_id, set(region), hyd, availability_check=True)
            rows = t.q("SELECT e.* FROM vt.prov_edge e WHERE e.edge_type = ANY($3::text[]) "
                       "AND e.source_node_id = ANY($4::uuid[]) AND e.target_node_id = ANY($4::uuid[]) "
                       f"AND {_RECEIPT_FILTER}", *receipt_scope, tuple(x.value for x in types), tuple(region))
            evid = {str(r["evidence_node_id"]) for r in rows if r["evidence_node_id"]}
            self._load_nodes(t, tenant_id, evid, hyd, availability_check=True)
            self._load_edges(t, tenant_id, rows, hyd)
            start = hyd.by_uuid[start_node_id]
            tr = hyd.engine.traverse(str(tenant_id), start, types, reverse=direction == "reverse", budget=budget)
            node_rows = {str(r["node_id"]): r for r in t.q("SELECT * FROM vt.prov_node WHERE node_id = ANY($1::uuid[])",
                                                           tuple(hyd.by_node[n] for n in tr.nodes))}
            versioned_rows = {(str(r["edge_id"]), r["assertion_version"]): r for r in rows}
            edge_rows = {}
            for eid in tr.edges:
                current_edge = hyd.engine.current_edge(str(tenant_id), eid)
                edge_rows[eid] = versioned_rows[(eid, current_edge.assertion_version)]
            refs = [f"node:{u}" for u in node_rows] + [f"edge:{e}" for e in edge_rows]
            conflicts = self.conflicts_for(t, refs)
        open_conflict_refs = {r for c in conflicts if c["status"] != "RESOLVED" for r in c["refs"]}
        nodes = []
        for n in tr.nodes:
            u = hyd.by_node[n]
            nodes.append(self._node_json(node_rows[u], tr.depth[n], hyd.engine.availability(n).value))
        edges = []
        for eid in sorted(edge_rows):
            r = edge_rows[eid]
            st = hyd.engine.support_status(str(tenant_id), eid).status
            if st not in ("UNRESOLVED", "NOT_VISIBLE") and f"edge:{eid}" in open_conflict_refs:
                st = "CONFLICTED"
            edges.append({"edge_id": eid, "assertion_version": r["assertion_version"], "type": r["edge_type"],
                          "source": str(r["source_node_id"]), "target": str(r["target_node_id"]),
                          "evidence_node_id": str(r["evidence_node_id"]) if r["evidence_node_id"] else None,
                          "asserting_actor": str(r["asserting_actor"]), "confidence_basis": r["confidence_basis"],
                          "support_status": st, "disposition": r["disposition"],
                          "causal": r["edge_type"] in ("derived_from", "custody_successor", "generated_by",
                                                       "performed_by"),
                          "receipt_time_ms": r["receipt_time_ms"],
                          "event_interval_ms": [r["event_lo_ms"], r["event_hi_ms"]] if r["event_lo_ms"] is not None
                          else None})
        truncated = [{"node_id": hyd.by_node.get(_parse_node(s, hyd)), "reason": why} for s, why in tr.truncated]
        if hydration_truncated:
            truncated.append({"node_id": None, "reason": "HYDRATION_BOUND"})
        completeness = tr.completeness.value if not hydration_truncated else "PARTIAL"
        body = {"schema": "veritrace.provenance-projection/v1", "start": start_node_id, "direction": direction,
                "edge_types": [x.value for x in types],
                "budget": {"max_depth": budget.max_depth, "max_nodes": budget.max_nodes,
                           "max_fanout": budget.max_fanout},
                "completeness": completeness, "truncated": truncated, "nodes": nodes, "edges": edges,
                "unavailable": sorted(hyd.by_node[n] for n in tr.unavailable),
                "conflicts": conflicts, "engine": ENGINE_G_SOURCE, "open_decisions": list(OPEN_DECISIONS),
                "note": ("Edges are attributed assertions, not established facts. PARTIAL means a budget, withheld "
                         "node or bound stopped expansion; unexplored links are not absent. Overlapping intervals "
                         "are never ordered.")}
        if receipt_scope != (None, None):
            body["receipt_scope"] = {"from_ms": receipt_scope[0], "to_ms": receipt_scope[1]}
        body["projection_sha256"] = hashlib.sha256(jcs.canonicalize_value(_jsonable(
            {k: v for k, v in body.items() if k not in ("conflicts",)}))).hexdigest()
        if actor_id is not None:
            # The audit chain must read its latest committed head after taking its own append lock.
            with self.db.tenant_tx(tenant_id) as t:
                audit.append(t, tenant_id=tenant_id, principal_id=actor_id, action="provenance.read",
                             resource_type="prov_node", resource_id=start_node_id, outcome="SUCCESS",
                             correlation_id=correlation_id or "-", purpose="provenance.read",
                             policy_version=permissions.matrix_version(),
                             detail={"nodes": len(nodes), "edges": len(edges), "completeness": completeness,
                                     "projection_sha256": body["projection_sha256"]})
        return body

    def consistency(self, tenant_id: str) -> dict:
        """Independent re-check of the tenant's persisted graph with Engine G's snapshot verifier."""
        with self.db.tenant_tx(tenant_id) as t:
            total = t.one("SELECT count(*) AS n FROM vt.prov_node")["n"]
            if total > HYDRATION_MAX_NODES:
                return {"status": "INDETERMINATE", "reason": "graph exceeds the verification bound", "nodes": total}
            hyd = _Hydrated(G.ProvenanceGraph(), {}, {})
            ids = {str(r["node_id"]) for r in t.q("SELECT node_id FROM vt.prov_node")}
            self._load_nodes(t, tenant_id, ids, hyd)
            edges = t.q("SELECT * FROM vt.prov_edge ORDER BY created_at, edge_id, assertion_version")
        nodes = [hyd.engine.node(str(tenant_id), n) for n in hyd.by_node]
        latest: dict[str, dict] = {}
        for r in edges:  # the snapshot holds the current assertion version of each edge (Engine G snapshot())
            if str(r["edge_id"]) not in latest or r["assertion_version"] > latest[str(r["edge_id"])]["assertion_version"]:
                latest[str(r["edge_id"])] = r
        eng_edges = [self._engine_edge(r, tenant_id, hyd) for r in latest.values()]
        rep = G.verify_snapshot(nodes, eng_edges, str(tenant_id))
        rev = {str(n): u for n, u in hyd.by_node.items()}
        found = [{"kind": v.kind, "refs": [rev.get(r, r) for r in v.refs]} for v in rep.violations]
        # Incomplete provenance (a derived revision with no recorded input) is reported, not treated as corruption.
        incomplete = [v for v in found if v["kind"] in INCOMPLETENESS_KINDS]
        violations = [v for v in found if v["kind"] not in INCOMPLETENESS_KINDS]
        return {"status": "INVALID" if violations else "VALID", "engine_consistent": rep.consistent,
                "nodes": len(nodes), "edges": len(eng_edges), "violations": violations[:200],
                "incomplete_provenance": incomplete[:200], "engine": ENGINE_G_SOURCE}


def _parse_node(s: str, hyd: _Hydrated):
    for n in hyd.by_node:
        if str(n) == s:
            return n
    return None


def _jsonable(o):
    import json
    return json.loads(json.dumps(o, default=lambda x: x.isoformat() if hasattr(x, "isoformat") else str(x)))


def budget_from(params, default_depth=8, default_nodes=500, default_fanout=50) -> G.Budget:
    def num(name, default, cap):
        raw = params.get(name)
        if raw is None:
            return default
        try:
            v = int(raw)
        except (TypeError, ValueError) as e:
            raise BadRequest(f"{name} must be an integer") from e
        if not 1 <= v <= cap:
            raise BadRequest(f"{name} must be between 1 and {cap}")
        return v
    return G.Budget(max_depth=num("max_depth", default_depth, MAX_BUDGET.max_depth),
                    max_nodes=num("max_nodes", default_nodes, MAX_BUDGET.max_nodes),
                    max_fanout=num("max_fanout", default_fanout, MAX_BUDGET.max_fanout))
