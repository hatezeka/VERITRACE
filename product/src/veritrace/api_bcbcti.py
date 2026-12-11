"""Read retained BCBCTI observations through the normal tenant API."""

from starlette.concurrency import run_in_threadpool
from starlette.routing import Route

from veritrace_soc import authz, projections
from veritrace_soc.common import iso

from .errors import BadRequest, NotVisible
from .soc_audit import SocAudit


def _tracking(services, actor, identity, after, cid):
    with services.db.tenant_tx(actor.tenant_id) as t:
        page = t.q(
            "SELECT seq,status_id,upstream_kind,http_status,response_sha256,aggregate,items,observed_at "
            "FROM vt.bcbcti_status_observation WHERE tracking_id=$1 AND seq>$2 ORDER BY seq LIMIT 101",
            identity, after,
        )
        if not page and t.one("SELECT 1 AS present FROM vt.bcbcti_status_observation WHERE tracking_id=$1 LIMIT 1",
                              identity) is None:
            raise NotVisible()
        SocAudit(t).append(tenant_id=actor.tenant_id, principal_id=actor.principal_id, action="bcbcti.status.read",
                           resource_type="bcbcti_status", resource_id=identity, outcome="SUCCESS",
                           correlation_id=cid, detail={"returned": min(len(page), 100)})
        return projections.result(
            "partial",
            {"entity": "BCBCTI_STATUS_TRACKING", "tracking_id": identity,
             "observations": [{**row, "observed_at": iso(row["observed_at"])} for row in page[:100]]},
            missing_parts=["FULL_UPSTREAM_TRACKING_CONTEXT_UNAVAILABLE"],
            next_cursor=str(page[99]["seq"]) if len(page) > 100 else None,
        )


async def tracking(request):
    from . import api

    actor = await api.principal(request)
    authz.require(actor, "bcbcti.read", resource_scoped=True)
    identity = api._uuid(request.path_params["id"])
    raw = request.query_params.get("cursor", "0")
    if len(raw) > 10 or not raw.isascii() or not raw.isdecimal() or int(raw) > 2**31 - 1:
        raise BadRequest("Invalid BCBCTI observation cursor.")
    return api.J(await run_in_threadpool(_tracking, api.svc(request), actor, identity, int(raw), request.state.cid))


async def observe(request):
    from . import api
    from .bcbcti_observation import observe_status

    actor = await api.principal(request)
    body = await api.json_body(request)
    if set(body) - {"status_id", "expected"} or not isinstance(body.get("status_id"), str):
        raise BadRequest("Supply status_id and optional expected [{id, version}].")
    svc = api.svc(request)
    result = await run_in_threadpool(observe_status, svc.db, svc.settings, actor, body["status_id"],
                                     body.get("expected", []), request.state.cid)
    return api.J(projections.result("ok", result))


async def reconciliation(request):
    from . import api
    from .bcbcti_observation import reconcile

    actor = await api.principal(request)
    body = await api.json_body(request)
    if set(body) != {"upstream_collection"} or not isinstance(body["upstream_collection"], str):
        raise BadRequest("Supply upstream_collection.")
    svc = api.svc(request)
    result = await run_in_threadpool(reconcile, svc.db, svc.settings, actor, request.path_params["key"],
                                     body["upstream_collection"], request.state.cid)
    return api.J(projections.result("ok", result))


async def submission_prepare(request):
    from . import api
    from .bcbcti_submission import prepare

    actor = await api.principal(request)
    body = await api.json_body(request)
    if set(body) != {"upstream_collection"} or not isinstance(body["upstream_collection"], str):
        raise BadRequest("Supply upstream_collection.")
    svc = api.svc(request)
    out, created = await run_in_threadpool(prepare, svc.db, svc.settings, actor, request.path_params["key"],
                                           body["upstream_collection"], request.state.cid)
    return api.J(projections.result("ok", out), status_code=201 if created else 200)


async def submission_approve(request):
    from . import api
    from .bcbcti_submission import approve

    actor = await api.principal(request)
    body = await api.json_body(request)
    if set(body) != {"reason", "expected_revision"}:
        raise BadRequest("Supply reason and expected_revision.")
    svc = api.svc(request)
    return api.J(projections.result("ok", await run_in_threadpool(
        approve, svc.db, svc.settings, actor, request.path_params["id"], body["reason"], body["expected_revision"],
        request.state.cid)))


async def submission_dispatch(request):
    from . import api
    from .bcbcti_submission import dispatch

    actor = await api.principal(request)
    body = await api.json_body(request)
    if body:
        raise BadRequest("The dispatch takes no parameters: it sends the frozen, approved envelope once.")
    svc = api.svc(request)
    return api.J(projections.result("ok", await run_in_threadpool(
        dispatch, svc.db, svc.settings, actor, request.path_params["id"], request.state.cid)))


async def submission_track(request):
    from . import api
    from .bcbcti_submission import track

    actor = await api.principal(request)
    body = await api.json_body(request)
    if body:
        raise BadRequest("Status tracking takes no parameters.")
    svc = api.svc(request)
    return api.J(projections.result("ok", await run_in_threadpool(
        track, svc.db, svc.settings, actor, request.path_params["id"], request.state.cid)))


async def submission_read(request):
    from . import api
    from .bcbcti_submission import read

    actor = await api.principal(request)
    svc = api.svc(request)
    return api.J(projections.result("ok", await run_in_threadpool(read, svc.db, actor, request.path_params["id"],
                                                                  request.state.cid)))


ROUTES = [
    Route("/api/v1/cti/objects/{key}/bcbcti-submissions", submission_prepare, methods=["POST"]),
    Route("/api/v1/bcbcti/submissions/{id}", submission_read, methods=["GET"]),
    Route("/api/v1/bcbcti/submissions/{id}/approval", submission_approve, methods=["POST"]),
    Route("/api/v1/bcbcti/submissions/{id}/dispatch", submission_dispatch, methods=["POST"]),
    Route("/api/v1/bcbcti/submissions/{id}/status-tracking", submission_track, methods=["POST"]),
    Route("/api/v1/bcbcti/status-tracking", observe, methods=["POST"]),
    Route("/api/v1/bcbcti/status-tracking/{id}", tracking, methods=["GET"]),
    Route("/api/v1/cti/objects/{key}/bcbcti-reconciliation", reconciliation, methods=["POST"]),
]
