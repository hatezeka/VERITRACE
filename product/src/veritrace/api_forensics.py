"""MEC05 HTTP routes: digital forensics (IF-11), provenance (IF-12) and chain of custody (IF-13).

Same conventions as the rest of the product API: bearer session, server-resolved tenant, canonical role-capability
check before any data access, RLS-scoped queries, uniform 404 for not-visible resources, bounded inputs and
JSON contract versions named in each response schema.
"""

from __future__ import annotations

import datetime as dt
import uuid

from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from . import permissions
from .errors import BadRequest, NotVisible, PayloadTooLarge
from .provenance import MAX_RECEIPT_MS, budget_from

API_VERSION = "mec05.v1"


def _api():
    from . import api  # late import: api imports this module
    return api


def _idem(request: Request) -> str:
    key = request.headers.get("idempotency-key", "")
    if not 1 <= len(key) <= 128:
        raise BadRequest("an Idempotency-Key header of 1 to 128 characters is required")
    return key


def _uuid(value) -> str:
    try:
        return str(uuid.UUID(str(value)))
    except (ValueError, TypeError) as e:
        raise NotVisible() from e


async def _ctx(request: Request, op: str, *, scoped: bool = True):
    a = _api()
    p = await a.principal(request)
    permissions.require(p.roles, op, resource_scoped=scoped)
    return a, p, a.svc(request), request.state.cid


def _ok(a, body, status=200):
    if isinstance(body, dict):
        body = dict(body, api_version=API_VERSION)
    return a.J(body, status_code=status)


# ------------------------------------------------------------------ forensics
async def create_examination(request: Request):
    a, p, s, cid = await _ctx(request, "forensic.prepare", scoped=False)
    body = await a.json_body(request)
    r = await run_in_threadpool(s.forensics.create, p, title=body.get("title"), purpose=body.get("purpose"),
                                idempotency_key=_idem(request), correlation_id=cid)
    return _ok(a, r, 200 if r["replayed"] else 201)


async def list_examinations(request: Request):
    a, p, s, _ = await _ctx(request, "forensic.read", scoped=False)
    evidence = request.query_params.get("evidence_id")
    evidence_id = _uuid(evidence) if evidence is not None else None
    items = await run_in_threadpool(s.forensics.list, p, evidence_id=evidence_id)
    result = {"items": items}
    if evidence_id is not None:
        result.update(evidence_filter=evidence_id, limit_reached=len(items) == 200)
    return _ok(a, result)


async def examination_detail(request: Request):
    a, p, s, _ = await _ctx(request, "forensic.read")
    return _ok(a, await run_in_threadpool(s.forensics.detail, p, _uuid(request.path_params["eid"])))


async def assign_examiner(request: Request):
    a, p, s, cid = await _ctx(request, "forensic.prepare")
    body = await a.json_body(request)
    fn = s.forensics.revoke if body.get("revoke") is True else s.forensics.assign
    return _ok(a, await run_in_threadpool(fn, p, _uuid(request.path_params["eid"]), username=str(body.get("username", "")),
                                          correlation_id=cid))


async def add_scope(request: Request):
    a, p, s, cid = await _ctx(request, "forensic.prepare")
    body = await a.json_body(request)
    return _ok(a, await run_in_threadpool(s.forensics.add_evidence, p, _uuid(request.path_params["eid"]),
                                          evidence_id=body.get("evidence_id"), correlation_id=cid))


async def transition(request: Request):
    a = _api()
    p = await a.principal(request)
    body = await a.json_body(request)
    to = body.get("to_status")
    if to not in ("RUNNING", "PAUSED", "COMPLETED", "FAILED", "REVIEWED"):
        raise BadRequest("to_status must be RUNNING, PAUSED, COMPLETED, FAILED or REVIEWED")
    permissions.require(p.roles, "forensic.review" if to == "REVIEWED" else "forensic.prepare", resource_scoped=True)
    s = a.svc(request)
    return _ok(a, await run_in_threadpool(s.forensics.transition, p, _uuid(request.path_params["eid"]), to_status=to,
                                          expected_revision=body.get("expected_revision"), reason=body.get("reason"),
                                          correlation_id=request.state.cid))


async def start_run(request: Request):
    a, p, s, cid = await _ctx(request, "forensic.prepare")
    body = await a.json_body(request)
    rr = body.get("reproduce_run_id")
    r = await run_in_threadpool(s.forensics.run, p, _uuid(request.path_params["eid"]), correlation_id=cid,
                                reproduce_run_id=str(rr) if rr else None)
    return _ok(a, r, 201)


async def run_detail(request: Request):
    a, p, s, _ = await _ctx(request, "forensic.read")
    return _ok(a, await run_in_threadpool(s.forensics.run_detail, p, _uuid(request.path_params["eid"]),
                                          _uuid(request.path_params["rid"])))


async def add_finding(request: Request):
    a, p, s, cid = await _ctx(request, "forensic.prepare")
    body = await a.json_body(request)
    r = await run_in_threadpool(s.forensics.add_finding, p, _uuid(request.path_params["eid"]),
                                statement=body.get("statement"), uncertainty=body.get("uncertainty"),
                                supporting_refs=body.get("supporting_refs"), interval_ms=body.get("interval_ms"),
                                supersedes=body.get("supersedes"), correlation_id=cid)
    return _ok(a, r, 201)


async def register_derived(request: Request):
    a, p, s, cid = await _ctx(request, "forensic.prepare")
    from .forensics.service import MAX_DERIVED_BYTES
    q = request.query_params
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > MAX_DERIVED_BYTES:
        raise PayloadTooLarge(detail={"max_bytes": MAX_DERIVED_BYTES})
    data = b""
    async for chunk in request.stream():
        data += chunk
        if len(data) > MAX_DERIVED_BYTES:
            raise PayloadTooLarge(detail={"max_bytes": MAX_DERIVED_BYTES})
    parents = []
    for item in (q.get("parents") or "").split(","):
        kind, _, pid = item.strip().partition(":")
        if kind and pid:
            parents.append({"type": kind.upper(), "id": pid})
    r = await run_in_threadpool(s.forensics.register_derived, p, _uuid(request.path_params["eid"]), parents=parents,
                                transformation=q.get("transformation"), tool_name=q.get("tool_name"),
                                tool_version=q.get("tool_version"), purpose=q.get("purpose"),
                                media_type=q.get("media_type") or "application/octet-stream", data=data,
                                correlation_id=cid)
    return _ok(a, r, 201)


async def derived_content(request: Request):
    a, p, s, cid = await _ctx(request, "forensic.read")
    data, meta = await run_in_threadpool(s.forensics.derived_content, p, _uuid(request.path_params["did"]),
                                         correlation_id=cid)
    return Response(data, media_type="application/octet-stream",
                    headers={"X-Content-SHA256": meta["sha256"], "X-Derived-Media-Type": meta["media_type"],
                             "Content-Disposition": f'attachment; filename="{request.path_params["did"]}.bin"'})


async def timeline_preview(request: Request):
    a, p, s, cid = await _ctx(request, "forensic.timeline_read")
    return _ok(a, await run_in_threadpool(s.forensics.timeline, p, _uuid(request.path_params["eid"]), publish=False,
                                          correlation_id=cid))


async def timeline_publish(request: Request):
    a, p, s, cid = await _ctx(request, "forensic.adjudicate")
    return _ok(a, await run_in_threadpool(s.forensics.timeline, p, _uuid(request.path_params["eid"]), publish=True,
                                          correlation_id=cid), 201)


async def export_examination(request: Request):
    a, p, s, cid = await _ctx(request, "forensic.read")
    return _ok(a, await run_in_threadpool(s.forensics.export, p, _uuid(request.path_params["eid"]), correlation_id=cid))


async def examination_history(request: Request):
    a, p, s, _ = await _ctx(request, "forensic.read")
    return _ok(a, {"items": await run_in_threadpool(s.forensics.history, p, _uuid(request.path_params["eid"]))})


# ------------------------------------------------------------------ provenance
def _types(raw: str | None, default: list[str]) -> list[str]:
    if not raw:
        return default
    items = [x.strip() for x in raw.split(",") if x.strip()]
    if not 1 <= len(items) <= 8:
        raise BadRequest("edge_types must list 1 to 8 edge types")
    return items


async def provenance_graph(request: Request):
    a, p, s, cid = await _ctx(request, "provenance.read")
    q = request.query_params
    direction = q.get("direction", "forward")
    types = _types(q.get("edge_types"), ["derived_from", "generated_by", "performed_by", "custody_successor",
                                         "reports", "correlates_with", "anchored_to"])
    budget = budget_from(q)
    return _ok(a, await run_in_threadpool(s.provenance.projection, p.tenant_id, _uuid(request.path_params["nid"]),
                                          edge_types=types, direction=direction, budget=budget,
                                          actor_id=p.principal_id, correlation_id=cid, receipt_scope=_receipt_scope(q)))


def _receipt_scope(query) -> tuple[int | None, int | None]:
    bounds = []
    for name in ("receipt_from_ms", "receipt_to_ms"):
        values = query.getlist(name)
        if not values:
            bounds.append(None)
            continue
        value = values[0]
        if (len(values) != 1 or len(value) > 16 or not value.isascii() or not value.isdecimal()
                or int(value) > MAX_RECEIPT_MS):
            raise BadRequest(f"{name} must be one nonnegative integer Unix timestamp in milliseconds")
        bounds.append(int(value))
    start, end = bounds
    if start is not None and end is not None and start > end:
        raise BadRequest("receipt_from_ms must not exceed receipt_to_ms")
    return start, end


async def provenance_lookup(request: Request):
    a, p, s, _ = await _ctx(request, "provenance.read")
    q = request.query_params
    ntype, key = q.get("type", ""), q.get("key", "")
    if ntype not in ("EVIDENCE", "DERIVED", "CUSTODY_ACTION", "ACTIVITY", "AGENT") or not 1 <= len(key) <= 256:
        raise BadRequest("type and key are required")

    def work():
        with s.db.tenant_tx(p.tenant_id) as t:
            nid = s.provenance.find_node(t, ntype, key)
            if nid is None:
                raise NotVisible()
            return s.provenance.node_view(t, nid)
    return _ok(a, await run_in_threadpool(work))


async def append_edge(request: Request):
    a, p, s, cid = await _ctx(request, "provenance.append", scoped=False)
    body = await a.json_body(request)
    etype = body.get("edge_type")
    if etype == "custody_successor":
        # Custody action authority belongs to M11: custody edges are appended only by a recorded custody action.
        raise BadRequest("custody_successor is appended by the chain-of-custody service, not asserted directly")
    iv = body.get("event_interval_ms")
    if iv is not None and not (isinstance(iv, list) and len(iv) == 2 and all(isinstance(x, int) and not
                                                                            isinstance(x, bool) for x in iv)):
        raise BadRequest("event_interval_ms must be [lo, hi] integers")

    def work():
        with s.db.tenant_tx(p.tenant_id) as t:
            return s.provenance.append_edge(t, p.tenant_id, p.principal_id, str(etype),
                                            _uuid(body.get("source_node_id")), _uuid(body.get("target_node_id")),
                                            evidence_node_id=_uuid(body["evidence_node_id"])
                                            if body.get("evidence_node_id") else None,
                                            basis=body.get("confidence_basis", "DECLARED"),
                                            event_interval=tuple(iv) if iv else None, correlation_id=cid)
    try:
        r = await run_in_threadpool(work)
    except Exception as e:
        from .provenance import ProvenanceRejected
        if isinstance(e, (ProvenanceRejected, NotVisible)):
            await run_in_threadpool(_audit_denied, s, p, "provenance.append", body, e, cid)
        raise
    return _ok(a, r, 200 if r["disposition"] == "DUPLICATE" else 201)


def _audit_denied(s, p, action, body, e, cid):
    from . import audit
    with s.db.tenant_tx(p.tenant_id) as t:
        audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action=action, resource_type="prov_edge",
                     resource_id=None, outcome="DENIED", correlation_id=cid,
                     detail={"reason": (e.detail or {}).get("reason", e.code),
                             "edge_type": str(body.get("edge_type"))[:40]})


async def dispute_edge(request: Request):
    a, p, s, cid = await _ctx(request, "provenance.append")
    body = await a.json_body(request)

    def work():
        with s.db.tenant_tx(p.tenant_id) as t:
            return {"conflict_id": s.provenance.dispute_edge(t, p.tenant_id, p.principal_id,
                                                             _uuid(request.path_params["edge"]),
                                                             body.get("reason"), cid)}
    return _ok(a, await run_in_threadpool(work), 201)


async def review_conflict(request: Request):
    a, p, s, cid = await _ctx(request, "provenance.append")
    body = await a.json_body(request)

    def work():
        with s.db.tenant_tx(p.tenant_id) as t:
            return s.provenance.review_conflict(t, p.tenant_id, p.principal_id, _uuid(request.path_params["cid"]),
                                                body.get("decision"), body.get("reason"), cid)
    return _ok(a, await run_in_threadpool(work), 201)


async def list_conflicts(request: Request):
    a, p, s, _ = await _ctx(request, "provenance.read", scoped=False)
    ref = request.query_params.get("ref")

    def work():
        with s.db.tenant_tx(p.tenant_id) as t:
            if ref:
                return s.provenance.conflicts_for(t, [ref[:200]])
            rows = t.q("SELECT conflict_id::text AS ref FROM vt.prov_conflict ORDER BY raised_at DESC LIMIT 200")
            ids = [r["ref"] for r in rows]
            out = []
            for i in ids:
                c = t.one("SELECT c.*, (SELECT decision FROM vt.prov_conflict_review r WHERE r.conflict_id = c.conflict_id "
                          "ORDER BY decided_at DESC, review_id DESC LIMIT 1) AS status FROM vt.prov_conflict c "
                          "WHERE conflict_id = $1", i)
                out.append({"conflict_id": i, "category": c["category"], "refs": c["refs"], "detail": c["detail"],
                            "status": c["status"] or "OPEN", "raised_at": c["raised_at"]})
            return out
    return _ok(a, {"items": await run_in_threadpool(work)})


async def provenance_consistency(request: Request):
    a, p, s, _ = await _ctx(request, "provenance.read", scoped=False)
    return _ok(a, await run_in_threadpool(s.provenance.consistency, p.tenant_id))


# ------------------------------------------------------------------ custody
async def propose_custody(request: Request):
    a, p, s, cid = await _ctx(request, "custody.request")
    body = await a.json_body(request)
    r = await run_in_threadpool(s.custody.propose, p, _uuid(request.path_params["evidence_id"]),
                                kind=body.get("kind"), expected_predecessor_id=body.get("expected_predecessor_id"),
                                reason=body.get("reason"), recipient_username=body.get("recipient"),
                                storage_location=body.get("storage_location"),
                                corrects_action_id=body.get("corrects_action_id"), idempotency_key=_idem(request),
                                correlation_id=cid)
    return _ok(a, r, 200 if r.get("replayed") else 201)


async def custody_timeline(request: Request):
    a, p, s, _ = await _ctx(request, "custody.read")
    return _ok(a, await run_in_threadpool(s.custody.timeline, p, _uuid(request.path_params["evidence_id"])))


async def custody_summary(request: Request):
    a, p, s, _ = await _ctx(request, "custody.read")
    return _ok(a, await run_in_threadpool(s.custody.summary, p, _uuid(request.path_params["evidence_id"])))


async def custody_pending(request: Request):
    a, p, s, _ = await _ctx(request, "custody.read", scoped=False)
    return _ok(a, {"items": await run_in_threadpool(s.custody.pending, p)})


async def custody_action(request: Request):
    a, p, s, _ = await _ctx(request, "custody.read")
    return _ok(a, await run_in_threadpool(s.custody.action, p, _uuid(request.path_params["aid"])))


async def custody_decide(request: Request):
    a, p, s, cid = await _ctx(request, "custody.approve")
    body = await a.json_body(request)
    vu = body.get("valid_until")
    try:
        valid_until = dt.datetime.fromisoformat(vu) if vu else None
        if valid_until is not None and valid_until.tzinfo is None:
            raise ValueError
    except (ValueError, TypeError) as e:
        raise BadRequest("valid_until must be an ISO 8601 timestamp with offset") from e
    return _ok(a, await run_in_threadpool(s.custody.decide, p, _uuid(request.path_params["aid"]),
                                          decision=body.get("decision"), reason=body.get("reason"),
                                          valid_until=valid_until, correlation_id=cid))


async def custody_record(request: Request):
    a, p, s, cid = await _ctx(request, "custody.request")
    return _ok(a, await run_in_threadpool(s.custody.record, p, _uuid(request.path_params["aid"]), correlation_id=cid))


async def custody_decline(request: Request):
    a, p, s, cid = await _ctx(request, "custody.request")
    body = await a.json_body(request)
    return _ok(a, await run_in_threadpool(s.custody.decline, p, _uuid(request.path_params["aid"]),
                                          reason=body.get("reason"), correlation_id=cid))


async def custody_challenge(request: Request):
    a, p, s, cid = await _ctx(request, "custody.approve")
    body = await a.json_body(request)
    return _ok(a, await run_in_threadpool(s.custody.challenge, p, _uuid(request.path_params["aid"]),
                                          reason=body.get("reason"), supporting_refs=body.get("supporting_refs"),
                                          correlation_id=cid))


ROUTES = [
    Route("/api/v1/forensics/examinations", create_examination, methods=["POST"]),
    Route("/api/v1/forensics/examinations", list_examinations, methods=["GET"]),
    Route("/api/v1/forensics/examinations/{eid}", examination_detail),
    Route("/api/v1/forensics/examinations/{eid}/assignments", assign_examiner, methods=["POST"]),
    Route("/api/v1/forensics/examinations/{eid}/evidence", add_scope, methods=["POST"]),
    Route("/api/v1/forensics/examinations/{eid}/transitions", transition, methods=["POST"]),
    Route("/api/v1/forensics/examinations/{eid}/runs", start_run, methods=["POST"]),
    Route("/api/v1/forensics/examinations/{eid}/runs/{rid}", run_detail),
    Route("/api/v1/forensics/examinations/{eid}/findings", add_finding, methods=["POST"]),
    Route("/api/v1/forensics/examinations/{eid}/derived", register_derived, methods=["POST"]),
    Route("/api/v1/forensics/examinations/{eid}/timeline", timeline_preview, methods=["GET"]),
    Route("/api/v1/forensics/examinations/{eid}/timeline", timeline_publish, methods=["POST"]),
    Route("/api/v1/forensics/examinations/{eid}/export", export_examination),
    Route("/api/v1/forensics/examinations/{eid}/history", examination_history),
    Route("/api/v1/forensics/derived/{did}/content", derived_content),
    Route("/api/v1/provenance/nodes/{nid}/graph", provenance_graph),
    Route("/api/v1/provenance/lookup", provenance_lookup),
    Route("/api/v1/provenance/edges", append_edge, methods=["POST"]),
    Route("/api/v1/provenance/edges/{edge}/disputes", dispute_edge, methods=["POST"]),
    Route("/api/v1/provenance/conflicts", list_conflicts),
    Route("/api/v1/provenance/conflicts/{cid}/reviews", review_conflict, methods=["POST"]),
    Route("/api/v1/provenance/consistency", provenance_consistency),
    Route("/api/v1/evidence/{evidence_id}/custody", propose_custody, methods=["POST"]),
    Route("/api/v1/evidence/{evidence_id}/custody", custody_timeline, methods=["GET"]),
    Route("/api/v1/evidence/{evidence_id}/custody/summary", custody_summary),
    Route("/api/v1/custody/actions", custody_pending),
    Route("/api/v1/custody/actions/{aid}", custody_action),
    Route("/api/v1/custody/actions/{aid}/decision", custody_decide, methods=["POST"]),
    Route("/api/v1/custody/actions/{aid}/record", custody_record, methods=["POST"]),
    Route("/api/v1/custody/actions/{aid}/decline", custody_decline, methods=["POST"]),
    Route("/api/v1/custody/actions/{aid}/challenge", custody_challenge, methods=["POST"]),
]
