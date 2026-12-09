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
    return api.J(projections.result("partial" if missing else "ok", projections.cti_view(record), missing_parts=missing))


ROUTES = [
    Route("/api/v1/cti/collections", collection, methods=["POST"]),
    Route("/api/v1/cti/sources", source, methods=["POST"]),
    Route("/api/v1/cti/collections/{collection}/objects", receive, methods=["POST"]),
    Route("/api/v1/cti/objects/{key}", detail, methods=["GET"]),
]
