"""Tenant-scoped normalization and reads of persisted SOC revisions."""

import base64
import json

from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.routing import Route

from veritrace_soc import authz, projections
from veritrace_soc.common import parse_rfc3339, require_id
from veritrace_soc.events import MAX_PAYLOAD, RawRecord, SourceProfile
from veritrace_soc.model import EvidenceRef

from .errors import BadRequest, NotVisible, PayloadTooLarge
from .soc_detection import detection_services, evaluate_rule_window
from .soc_events import EVENT_ROWS, DurableEvents, event_record
from .soc_gaps import DurableGaps, configuration_input, stream_configuration
from .soc_alert_actions import alert_action, list_alerts
from .soc_incidents import incident_action, list_incidents, open_incident, propose_handoff_custody, read_incident


async def register_profile(request: Request):
    from . import api

    principal = await api.principal(request)
    authz.require(principal, "soc.profile.manage")
    body = await api.json_body(request)
    if "tenant_id" in body:
        raise BadRequest("Tenant scope comes from the authenticated session.")
    try:
        profile = SourceProfile.from_dict({**body, "tenant_id": principal.tenant_id})
        profile.validate()
    except (TypeError, AttributeError) as error:
        raise BadRequest("Invalid SOC source profile.") from error
    if len(profile.version) > 64:
        raise BadRequest("Profile versions are limited to 64 characters.")
    service = DurableEvents(api.svc(request).db)
    result = await run_in_threadpool(service.register_profile, principal, profile, correlation_id=request.state.cid)
    return api.J(projections.result("ok", result))


async def ingest_event(request: Request):
    from . import api

    principal = await api.principal(request)
    authz.require(principal, "soc.event.ingest")
    body = await api.json_body(request, limit=96 * 1024)
    if set(body) - {"source_id", "observation_id", "receipt_time", "payload_b64", "evidence_ref"}:
        raise BadRequest("Unsupported SOC event intake fields.")
    receipt = parse_rfc3339(body.get("receipt_time"))
    if receipt is None:
        raise BadRequest("A receipt timestamp with explicit offset is required.")
    try:
        payload = base64.b64decode(body.get("payload_b64"), validate=True)
        reference = EvidenceRef.parse(body["evidence_ref"]) if body.get("evidence_ref") is not None else None
    except (TypeError, ValueError, KeyError, AttributeError) as error:
        raise BadRequest("Invalid SOC event payload or evidence reference.") from error
    if len(payload) > MAX_PAYLOAD:
        raise PayloadTooLarge(detail={"max_bytes": MAX_PAYLOAD})
    source = require_id(body.get("source_id"), "source_id")
    observation = require_id(body.get("observation_id"), "observation_id")
    raw = RawRecord(principal.tenant_id, source, observation, receipt, payload, reference)
    service = DurableEvents(api.svc(request).db)
    outcome = await run_in_threadpool(service.ingest, principal, raw, correlation_id=request.state.cid)
    data = {"outcome": outcome.outcome, "event": projections.event_view(outcome.event)}
    return api.J(projections.result("ok", data), status_code=201 if outcome.outcome in ("ACCEPTED", "NEW_REVISION") else 200)


def _rule_operation(services, actor, cid, method, *args, **kwargs):
    with services.db.tenant_tx(actor.tenant_id) as t:
        rules, _detector, _alerts = detection_services(t, actor.tenant_id, cid, writing=True)
        return getattr(rules, method)(actor, *args, correlation_id=cid, **kwargs)


async def prepare_rule(request: Request):
    from . import api

    actor = await api.principal(request)
    authz.require(actor, "soc.rule.prepare")
    body = await api.json_body(request)
    value = await run_in_threadpool(_rule_operation, api.svc(request), actor, request.state.cid, "prepare", body)
    return api.J(projections.result("ok", value), status_code=201)


async def transition_rule(request: Request):
    from . import api

    actor = await api.principal(request)
    authz.require(actor, "soc.rule.approve")
    method = request.path_params["action"]
    if method not in ("approve", "activate", "disable"):
        raise NotVisible()
    rule_id = require_id(request.path_params["id"], "rule_id")
    version = request.path_params["version"]
    if not 1 <= version <= 2**31 - 1:
        raise NotVisible()
    body = await api.json_body(request)
    fields = {"expected_revision", "reason"} if method == "disable" else {"expected_revision"}
    if set(body) != fields or type(body["expected_revision"]) is not int:
        raise BadRequest("Supply the exact expected revision and any required reason.")
    value = await run_in_threadpool(_rule_operation, api.svc(request), actor, request.state.cid, method,
                                   rule_id, version, **body)
    return api.J(projections.result("ok", value))


def _read_detection_record(services, actor, cid, collection, identity):
    with services.db.tenant_tx(actor.tenant_id, isolation="REPEATABLE READ") as t:
        _rules, detector, alerts = detection_services(t, actor.tenant_id, cid)
        if collection == "detections":
            return projections.detection_view(detector.get(actor, identity))
        return projections.alert_view(alerts.get(actor, identity))


async def _detection_detail(request: Request, collection):
    from . import api

    actor = await api.principal(request)
    identity = api._uuid(request.path_params["id"])
    view = await run_in_threadpool(_read_detection_record, api.svc(request), actor, request.state.cid,
                                  collection, identity)
    return api.J(projections.result("ok", view))


async def detection_record(request: Request):
    return await _detection_detail(request, "detections")


async def alert_record(request: Request):
    return await _detection_detail(request, "alerts")


async def incident_create(request: Request):
    from . import api

    actor = await api.principal(request)
    authz.require(actor, "incident.open")
    body = await api.json_body(request)
    triggers, alerts = body.get("trigger"), body.get("alert_ids", [])
    if set(body) - {"title", "trigger", "alert_ids"} or not isinstance(triggers, list) or not isinstance(alerts, list):
        raise BadRequest("Supply a title, exact trigger references and optional alert IDs.")
    alert_ids = [api._uuid(identity) for identity in alerts]
    record = await run_in_threadpool(open_incident, api.svc(request).db, actor, body.get("title"), triggers,
                                     alert_ids, request.state.cid)
    return api.J(projections.result("ok", projections.incident_view(record)), status_code=201)


async def incident_record(request: Request):
    from . import api

    actor = await api.principal(request)
    identity = api._uuid(request.path_params["id"])
    record = await run_in_threadpool(read_incident, api.svc(request).db, actor, identity, request.state.cid)
    return api.J(projections.result("ok", projections.incident_view(record)))


async def incident_list(request: Request):
    from . import api

    actor = await api.principal(request)
    authz.require(actor, "incident.read")
    q = request.query_params
    state, cursor = q.get("state"), q.get("cursor")
    raw = q.get("limit", "50")
    if not raw.isdecimal() or not 1 <= int(raw) <= 100:
        raise BadRequest("limit must be between 1 and 100.")
    if cursor is not None:
        cursor = api._uuid(cursor)
    page = await run_in_threadpool(list_incidents, api.svc(request).db, actor, state, int(raw), cursor,
                                   request.state.cid)
    items = [{k: i[k] for k in ("incident_id", "title", "state", "case_revision", "owner", "assignees",
                                "created_at", "revision")} for i in page["items"]]
    return api.J(projections.result("ok", {"entity": "INCIDENT_LIST", "items": items},
                                    next_cursor=page["next_cursor"]))


async def incident_handoff_custody(request: Request):
    """PRB-CL-20: the custody holder proposes the MEC05 handover of one item of an approved incident handoff."""
    from . import api, permissions
    from .api_forensics import _idem

    actor = await api.principal(request)
    permissions.require(actor.roles, "custody.request")
    identity = api._uuid(request.path_params["id"])
    handoff = api._uuid(request.path_params["handoff"])
    body = await api.json_body(request)
    record = await run_in_threadpool(propose_handoff_custody, api.svc(request), actor, identity, handoff, body,
                                     _idem(request), request.state.cid)
    return api.J(projections.result("ok", record), status_code=200 if record.get("replayed") else 201)


async def incident_transition(request: Request):
    from . import api

    actor = await api.principal(request)
    identity = api._uuid(request.path_params["id"])
    body = await api.json_body(request)
    record = await run_in_threadpool(incident_action, api.svc(request).db, actor, identity,
                                     request.path_params["action"], body, request.state.cid)
    return api.J(projections.result("ok", projections.incident_view(record)))


def _limit(request, default="50"):
    raw = request.query_params.get("limit", default)
    if not raw.isdecimal() or not 1 <= int(raw) <= 100:
        raise BadRequest("limit must be between 1 and 100.")
    return int(raw)


async def rule_window(request: Request):
    from . import api

    actor = await api.principal(request)
    body = await api.json_body(request)
    if set(body) != {"start", "end"}:
        raise BadRequest("Supply exactly start and end (RFC 3339).")
    start, end = parse_rfc3339(body["start"]), parse_rfc3339(body["end"])
    if start is None or end is None:
        raise BadRequest("start and end must be RFC 3339 timestamps with an explicit offset.")
    rule_id = require_id(request.path_params["id"], "rule_id")
    result = await run_in_threadpool(evaluate_rule_window, api.svc(request).db, actor, rule_id,
                                     request.path_params["version"], start, end, request.state.cid)
    return api.J(projections.result("ok", result))


async def alert_list(request: Request):
    from . import api

    actor = await api.principal(request)
    q = request.query_params
    cursor = api._uuid(q["cursor"]) if "cursor" in q else None
    page = await run_in_threadpool(list_alerts, api.svc(request).db, actor, q.get("state"), _limit(request), cursor,
                                   request.state.cid)
    return api.J(projections.result("ok", {"entity": "ALERT_LIST", "items": page["items"]},
                                    next_cursor=page["next_cursor"]))


async def alert_transition(request: Request):
    from . import api

    actor = await api.principal(request)
    identity = api._uuid(request.path_params["id"])
    body = await api.json_body(request)
    record = await run_in_threadpool(alert_action, api.svc(request).db, actor, identity,
                                     request.path_params["action"], body, request.state.cid)
    return api.J(projections.result("ok", projections.alert_view(record)))


def _event_cursor_encode(receipt_time, event_id) -> str:
    raw = json.dumps([receipt_time.isoformat(), str(event_id)], separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _event_cursor_decode(token: str):
    """PRB-CL-27: the cursor carries the last (receipt_time, event_id) itself, never a lookup of the cursor event's
    current revision (a new revision moved or removed that position and silently skipped the remaining events)."""
    import datetime as dt
    import uuid

    try:
        if len(token) > 200:
            raise ValueError
        when, identity = json.loads(base64.urlsafe_b64decode(token + "=" * (-len(token) % 4)))
        at = dt.datetime.fromisoformat(when)
        if at.tzinfo is None:
            raise ValueError
        return at, str(uuid.UUID(identity))
    except (ValueError, TypeError, json.JSONDecodeError):
        raise BadRequest("The cursor is not valid for this list.", detail={"reason": "INVALID_CURSOR"}) from None


async def event_list(request: Request):
    """PRB-CL-05: current event revisions of one source, keyset-paged by (receipt_time, event_id), tenant-scoped."""
    from . import api, audit, permissions

    principal = await api.principal(request)
    authz.require(principal, "soc.event.read")
    q = request.query_params
    source = q.get("source_id")
    if not source:
        raise BadRequest("source_id is required.")
    require_id(source, "source_id")
    limit = _limit(request)
    after = _event_cursor_decode(q["cursor"]) if "cursor" in q else (None, None)

    def work():
        with api.svc(request).db.tenant_tx(principal.tenant_id, isolation="REPEATABLE READ") as t:
            rows = t.q(EVENT_ROWS + " WHERE e.source_id=$1 AND e.state='CURRENT' AND ($2::timestamptz IS NULL OR "
                       "(e.receipt_time, e.event_id) > ($2::timestamptz, $3::uuid)) "
                       "ORDER BY e.receipt_time, e.event_id LIMIT $4", source, after[0], after[1], limit + 1)
            items = [projections.event_view(event_record(r)) for r in rows[:limit]]
            last = rows[limit - 1] if len(rows) > limit else None
        # PRB-CL-29: the audit chain head is read after its own lock, outside the REPEATABLE READ snapshot.
        with api.svc(request).db.tenant_tx(principal.tenant_id) as t:
            audit.append(t, tenant_id=principal.tenant_id, principal_id=principal.principal_id,
                         action="soc.event.list", resource_type="soc_event", resource_id="*", outcome="SUCCESS",
                         correlation_id=request.state.cid, purpose="soc.event.read",
                         policy_version=permissions.matrix_version(),
                         detail={"source_id": source, "returned": len(items)})
        nxt = _event_cursor_encode(last["receipt_time"], last["event_id"]) if last else None
        return projections.result("ok", {"entity": "EVENT_LIST", "items": items}, next_cursor=nxt)

    return api.J(await run_in_threadpool(work))


async def event_query(request: Request):
    """PRB-CL-27 (US-M13-001, DASH-06): bounded M13 query with filters, per-source coverage and an empty result
    labelled as a clean negative only under complete coverage (veritrace_soc.events.EventService.query)."""
    from veritrace_soc.events import EventService

    from . import api
    from .soc_audit import DeferredAudit
    from .soc_detection import DetectionRepository, DetectionTransaction, _engine_h_coverage

    principal = await api.principal(request)
    authz.require(principal, "soc.event.read")
    body = await api.json_body(request)
    allowed = {"start", "end", "filters", "source_ids", "include_superseded", "limit", "cursor"}
    if set(body) - allowed or not {"start", "end"} <= set(body):
        raise BadRequest("Supply start and end, and optionally filters, source_ids, include_superseded, limit, "
                         "cursor.", detail={"reason": "UNSUPPORTED_FIELD"})
    start, end = parse_rfc3339(body["start"]), parse_rfc3339(body["end"])
    if start is None or end is None:
        raise BadRequest("start and end must be RFC 3339 timestamps.", detail={"reason": "INVALID_TIME_RANGE"})
    limit = body.get("limit", 50)
    superseded = body.get("include_superseded", False)
    sources, filters, cursor = body.get("source_ids"), body.get("filters") or {}, body.get("cursor")
    if not isinstance(limit, int) or isinstance(limit, bool) or not isinstance(superseded, bool) \
            or not isinstance(filters, dict) or (sources is not None and not isinstance(sources, list)) \
            or (cursor is not None and not isinstance(cursor, str)):
        raise BadRequest("Invalid query parameters.", detail={"reason": "INVALID_QUERY"})

    class _Window(DetectionTransaction):
        def scan(self, table, predicate):
            if table == "event" and superseded:
                rows = self.tx.q(EVENT_ROWS + " WHERE e.effective_time >= $1 AND e.effective_time < $2 "
                                 "ORDER BY e.effective_time, e.event_id LIMIT $3", start, end, 50_001)
                if len(rows) > 50_000:
                    from .errors import DependencyUnavailable
                    raise DependencyUnavailable("The window holds more events than one query may read.",
                                                detail={"reason": "WINDOW_EVENT_BOUND_EXCEEDED"})
                return [r for r in (event_record(row) for row in rows) if predicate(r)]
            return super().scan(table, predicate)

    def work():
        audit = DeferredAudit()  # PRB-CL-29
        with api.svc(request).db.tenant_tx(principal.tenant_id, isolation="REPEATABLE READ") as t:
            repo = DetectionRepository(_Window(t, principal.tenant_id, event_window=(start, end)))
            service = EventService(repo, audit, coverage=_engine_h_coverage(t, principal.tenant_id))
            out = service.query(principal, start=start, end=end, filters=filters, source_ids=sources,
                                include_superseded=superseded, limit=limit, cursor=cursor,
                                correlation_id=request.state.cid)
        audit.flush(api.svc(request).db, principal.tenant_id)
        return projections.event_query_view(out)

    return api.J(await run_in_threadpool(work))


async def event_detail(request: Request):
    from . import api, audit, permissions

    principal = await api.principal(request)
    authz.require(principal, "soc.event.read", resource_scoped=True)
    event_id = api._uuid(request.path_params["event_id"])
    value = request.query_params.get("revision")
    try:
        revision = int(value) if value is not None else None
    except ValueError as error:
        raise BadRequest("revision must be a positive integer") from error
    if revision is not None and not 1 <= revision <= 2**31 - 1:
        raise BadRequest("revision must be a positive integer")

    def work():
        with api.svc(request).db.tenant_tx(principal.tenant_id) as t:
            row = t.one(EVENT_ROWS + " WHERE e.event_id = $1 "
                        "AND (($2::integer IS NULL AND e.state = 'CURRENT') OR e.event_revision = $2) "
                        "ORDER BY e.event_revision DESC LIMIT 1", event_id, revision)
            if row is None:
                raise NotVisible()
            result = projections.result("ok", projections.event_view(event_record(row)))
            audit.append(t, tenant_id=principal.tenant_id, principal_id=principal.principal_id,
                         action="soc.event.read", resource_type="soc_event", resource_id=event_id,
                         outcome="SUCCESS", correlation_id=request.state.cid,
                         purpose="soc.event.read", policy_version=permissions.matrix_version(),
                         detail={"revision": row["event_revision"], "event_digest": row["digest"]})
            return result

    return api.J(await run_in_threadpool(work))


async def configure_stream(request: Request):
    from . import api

    principal = await api.principal(request)
    authz.require(principal, "soc.gap.adjudicate")
    configuration = stream_configuration(principal.tenant_id, await api.json_body(request))
    service = api.svc(request)
    gaps = DurableGaps(service.db, capacity=service.settings.soc_max_open_gaps_per_epoch)
    await run_in_threadpool(gaps.apply, principal, "configure_stream", configuration_input(configuration),
                            correlation_id=request.state.cid)
    return api.J(projections.result("ok", {"source_id": configuration.source_id, "stream_id": configuration.stream_id}))


async def register_epoch(request: Request):
    from . import api

    principal = await api.principal(request)
    authz.require(principal, "soc.gap.adjudicate")
    source = require_id(request.path_params["source"], "source_id")
    stream = require_id(request.path_params["stream"], "stream_id")
    body = await api.json_body(request)
    epoch_no = body.get("collector_epoch_no")
    if set(body) != {"collector_epoch_no"} or type(epoch_no) is not int or not 1 <= epoch_no <= 2**31 - 1:
        raise BadRequest("An authorized collector epoch number is required.")
    service = api.svc(request)
    gaps = DurableGaps(service.db, capacity=service.settings.soc_max_open_gaps_per_epoch)
    epoch = await run_in_threadpool(gaps.register_collector_epoch, principal, source, stream, epoch_no,
                                   correlation_id=request.state.cid)
    return api.J(projections.result("ok", {"epoch_id": epoch}))


async def list_gaps(request: Request):
    from . import api

    principal = await api.principal(request)
    authz.require(principal, "soc.gap.read")
    source = request.query_params.get("source_id")
    if source is not None:
        require_id(source, "source_id")
    service = api.svc(request)
    gaps = DurableGaps(service.db, capacity=service.settings.soc_max_open_gaps_per_epoch)
    items = await run_in_threadpool(gaps.list, principal, source_id=source)
    if items is None:
        return api.J(projections.result("unavailable", dependency="SOC_ENGINE_H_STREAM_PROFILE"))
    return api.J(projections.result("ok" if items else "empty", {"items": items}))


ROUTES = [
    Route("/api/v1/soc/rules", prepare_rule, methods=["POST"]),
    Route("/api/v1/soc/rules/{id}/versions/{version:int}/windows", rule_window, methods=["POST"]),
    Route("/api/v1/soc/rules/{id}/versions/{version:int}:{action}", transition_rule, methods=["POST"]),
    Route("/api/v1/soc/detections/{id}", detection_record, methods=["GET"]),
    Route("/api/v1/soc/alerts", alert_list, methods=["GET"]),
    Route("/api/v1/soc/alerts/{id}/actions/{action}", alert_transition, methods=["POST"]),
    Route("/api/v1/soc/alerts/{id}", alert_record, methods=["GET"]),
    Route("/api/v1/incidents", incident_create, methods=["POST"]),
    Route("/api/v1/incidents", incident_list, methods=["GET"]),
    Route("/api/v1/incidents/{id}/actions/{action}", incident_transition, methods=["POST"]),
    Route("/api/v1/incidents/{id}/handoffs/{handoff}/custody-proposals", incident_handoff_custody, methods=["POST"]),
    Route("/api/v1/incidents/{id}", incident_record, methods=["GET"]),
    Route("/api/v1/soc/profiles", register_profile, methods=["POST"]),
    Route("/api/v1/soc/events:ingest", ingest_event, methods=["POST"]),
    Route("/api/v1/soc/events:query", event_query, methods=["POST"]),
    Route("/api/v1/soc/events", event_list, methods=["GET"]),
    Route("/api/v1/soc/events/{event_id}", event_detail),
    Route("/api/v1/soc/streams", configure_stream, methods=["POST"]),
    Route("/api/v1/soc/streams/{source}/{stream}/epochs", register_epoch, methods=["POST"]),
    Route("/api/v1/soc/gaps", list_gaps),
]
