"""Tenant-local CTI intake and exact stored version reads."""

import re

from starlette.concurrency import run_in_threadpool
from starlette.routing import Route

from veritrace_soc import authz, projections
from veritrace_soc.common import require_id
from veritrace_soc.stix import MAX_ENVELOPE_BYTES

from . import strictjson
from .cti_records import cti_operation
from .errors import BadRequest, NotVisible, UnsupportedMediaType


TAXII_21 = re.compile(r'application/taxii\+json\s*;\s*version\s*=\s*(?:2\.1|"2\.1")', re.I)


async def _register(request, operation, method, fields):
    from . import api

    actor = await api.principal(request)
    authz.require(actor, operation)
    body = await api.json_body(request)
    if set(body) != fields:
        raise BadRequest("Invalid CTI registration fields.")
    record = await run_in_threadpool(cti_operation, api.svc(request).db, actor, method, request.state.cid, body)
    return api.J(projections.result("ok", record), status_code=201)


async def collection(request):
    return await _register(request, "cti.prepare", "create_collection", {"collection_id", "name", "classification"})


async def source(request):
    return await _register(request, "cti.assess", "register_source", {"source_id", "name", "reliability", "basis"})


async def receive(request):
    from . import api

    actor = await api.principal(request)
    authz.require(actor, "cti.prepare")
    if not TAXII_21.fullmatch(request.headers.get("content-type", "").strip()):
        raise UnsupportedMediaType("TAXII 2.1 JSON is required.", detail={"reason": "UNSUPPORTED_MEDIA_TYPE"})
    raw = await api.bounded_body(request, MAX_ENVELOPE_BYTES)
    try:
        strictjson.loads_object(raw)
    except strictjson.StrictJSONError as error:
        raise BadRequest("Invalid TAXII JSON body.", detail={"reason": error.reason}) from error
    arguments = {"collection_id": require_id(request.path_params["collection"], "collection_id"),
                 "source_id": require_id(request.query_params.get("source_id"), "source_id"),
                 "assertion_kind": request.query_params.get("assertion_kind"), "envelope": raw}
    admitted = await run_in_threadpool(cti_operation, api.svc(request).db, actor, "receive", request.state.cid, arguments)
    return api.J(projections.result("ok", admitted))


async def detail(request):
    from . import api

    actor = await api.principal(request)
    authz.require(actor, "cti.read", resource_scoped=True)
    key = request.path_params["key"]
    if len(key) > 450 or key.count("|") != 2:
        raise NotVisible()
    record = await run_in_threadpool(cti_operation, api.svc(request).db, actor, "get", request.state.cid, {"key": key})
    missing = ["HISTORICAL_ENVELOPE_UNAVAILABLE"] if record["envelope_digest"] is None else None
    # PRB-CL-11: expose the record revision so clients can make revision-checked transitions.
    view = {**projections.cti_view(record), "revision": record["revision"]}
    readiness = await run_in_threadpool(_readiness, api.svc(request).db, actor, key)
    if readiness is not None and record["state"] != "ACTIVE":
        view["activation"] = readiness  # PRB-CL-18: explicit controlled BLOCKED outcome, never a silent 404
    return api.J(projections.result("partial" if missing else "ok", view, missing_parts=missing))


def _readiness(db, actor, key):
    from .cti_access import activation_readiness

    with db.tenant_tx(actor.tenant_id) as t:
        return activation_readiness(t, key.split("|", 1)[0])


async def grant_request(request):
    from . import api
    from .cti_access import request_grant

    actor = await api.principal(request)
    body = await api.json_body(request)
    collection = require_id(request.path_params["collection"], "collection_id")
    grant = await run_in_threadpool(request_grant, api.svc(request).db, actor, collection, body, request.state.cid)
    return api.J(projections.result("ok", grant), status_code=201)


async def grant_list(request):
    from . import api
    from .cti_access import list_grants

    actor = await api.principal(request)
    collection = require_id(request.path_params["collection"], "collection_id")
    page = await run_in_threadpool(list_grants, api.svc(request).db, actor, collection, request.state.cid)
    return api.J(projections.result("ok", {"entity": "CTI_AUDIENCE_GRANT_LIST", "items": page["items"]}))


async def grant_decision(request):
    from . import api
    from .cti_access import decide_grant

    actor = await api.principal(request)
    body = await api.json_body(request)
    grant_id = api._uuid(request.path_params["grant"])
    grant = await run_in_threadpool(decide_grant, api.svc(request).db, actor, grant_id,
                                    request.path_params["action"], body, request.state.cid)
    return api.J(projections.result("ok", grant))


async def object_list(request):
    """PRB-CL-28: versions of one collection the caller may see (library CtiService.list)."""
    from . import api
    from .cti_browse import list_objects

    actor = await api.principal(request)
    q = request.query_params
    raw = q.get("limit", "50")
    if not raw.isdecimal() or not 1 <= int(raw) <= 100:
        raise BadRequest("limit must be between 1 and 100.")
    collection = require_id(request.path_params["collection"], "collection_id")
    page = await run_in_threadpool(lambda: list_objects(api.svc(request).db, actor, collection,
                                                        state=q.get("state"), limit=int(raw),
                                                        cursor=q.get("cursor"), cid=request.state.cid))
    items = [{**projections.cti_view(r), "revision": r["revision"]} for r in page["items"]]
    return api.J(projections.result("ok", {"entity": "CTI_OBJECT_LIST", "items": items},
                                    next_cursor=page["next_cursor"]))


async def object_versions(request):
    """PRB-CL-28: exact version history of one STIX object inside a visible collection."""
    from . import api
    from .cti_browse import object_versions as versions

    actor = await api.principal(request)
    collection = require_id(request.path_params["collection"], "collection_id")
    rows = await run_in_threadpool(versions, api.svc(request).db, actor, collection, request.path_params["stix"],
                                   request.state.cid)
    return api.J(projections.result("ok", {"entity": "CTI_VERSION_LIST",
                                           "items": [{**projections.cti_view(r), "revision": r["revision"]}
                                                     for r in rows]}))


async def observable_search(request):
    """PRB-CL-28: exact observable search over intelligence the caller may see."""
    from . import api
    from .cti_browse import search_observable

    actor = await api.principal(request)
    q = request.query_params
    if set(q) != {"type", "value"} or len(q["value"]) > 2048:
        raise BadRequest("Supply type and value only.", detail={"reason": "INVALID_QUERY"})
    out = await run_in_threadpool(search_observable, api.svc(request).db, actor, q["type"], q["value"],
                                  request.state.cid)
    return api.J(projections.result("ok", {"entity": "CTI_OBSERVABLE_SEARCH", **out}))


async def transition(request):
    from . import api
    from .cti_matching import cti_transition

    actor = await api.principal(request)
    body = await api.json_body(request)
    record = await run_in_threadpool(cti_transition, api.svc(request).db, actor, request.path_params["key"],
                                     request.path_params["action"], body, request.state.cid)
    return api.J(projections.result("ok", {**projections.cti_view(record), "revision": record["revision"]}))


async def correlations(request):
    from veritrace_soc.common import parse_rfc3339

    from . import api
    from .cti_matching import correlate_window

    actor = await api.principal(request)
    body = await api.json_body(request)
    if set(body) != {"start", "end"}:
        raise BadRequest("Supply exactly start and end (RFC 3339).")
    start, end = parse_rfc3339(body["start"]), parse_rfc3339(body["end"])
    if start is None or end is None or not start < end:
        raise BadRequest("start and end must be RFC 3339 timestamps with start before end.")
    made = await run_in_threadpool(correlate_window, api.svc(request).db, actor, request.path_params["key"],
                                   start, end, request.state.cid)
    return api.J(projections.result("ok", {"entity": "INTELLIGENCE_MATCH_LIST",
                                           "items": [projections.match_view(m) for m in made["items"]],
                                           "withheld": made["withheld"]}))


async def matches(request):
    from . import api
    from .cti_matching import read_matches

    actor = await api.principal(request)
    q = request.query_params
    raw = q.get("limit", "50")
    if not raw.isdecimal() or not 1 <= int(raw) <= 100:
        raise BadRequest("limit must be between 1 and 100.")
    cursor = api._uuid(q["cursor"]) if "cursor" in q else None
    page = await run_in_threadpool(lambda: read_matches(api.svc(request).db, actor,
                                                        classification=q.get("classification"), limit=int(raw),
                                                        cursor=cursor, cid=request.state.cid))
    return api.J(projections.result("ok", {"entity": "INTELLIGENCE_MATCH_LIST",
                                           "items": [projections.match_view(m) for m in page["items"]]},
                                    next_cursor=page["next_cursor"]))


async def match_detail(request):
    from . import api
    from .cti_matching import read_matches

    actor = await api.principal(request)
    match_id = api._uuid(request.path_params["id"])
    record = await run_in_threadpool(lambda: read_matches(api.svc(request).db, actor, match_id=match_id,
                                                          cid=request.state.cid))
    return api.J(projections.result("ok", projections.match_view(record)))


ROUTES = [
    Route("/api/v1/cti/collections", collection, methods=["POST"]),
    Route("/api/v1/cti/sources", source, methods=["POST"]),
    Route("/api/v1/cti/collections/{collection}/objects", receive, methods=["POST"]),
    Route("/api/v1/cti/collections/{collection}/objects", object_list, methods=["GET"]),
    Route("/api/v1/cti/collections/{collection}/objects/{stix}/versions", object_versions, methods=["GET"]),
    Route("/api/v1/cti/observables", observable_search, methods=["GET"]),
    Route("/api/v1/cti/collections/{collection}/audience-grants", grant_request, methods=["POST"]),
    Route("/api/v1/cti/collections/{collection}/audience-grants", grant_list, methods=["GET"]),
    Route("/api/v1/cti/audience-grants/{grant}/actions/{action}", grant_decision, methods=["POST"]),
    Route("/api/v1/cti/objects/{key}/actions/{action}", transition, methods=["POST"]),
    Route("/api/v1/cti/objects/{key}/correlations", correlations, methods=["POST"]),
    Route("/api/v1/cti/objects/{key}", detail, methods=["GET"]),
    Route("/api/v1/cti/matches", matches, methods=["GET"]),
    Route("/api/v1/cti/matches/{id}", match_detail, methods=["GET"]),
]
