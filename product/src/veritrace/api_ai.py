"""Authenticated F02 ML availability operations."""

from starlette.concurrency import run_in_threadpool
from starlette.routing import Route

from veritrace_ai import authz
from veritrace_ai.audit import ProductAuditSink

from .ai_execution import OPERATION
from .errors import DependencyUnavailable, Forbidden, NotVisible, RateLimited


def audit_denial(services, principal, action, cid):
    with services.db.tenant_tx(principal.tenant_id) as t:
        ProductAuditSink(t, cid).emit(tenant_id=principal.tenant_id, principal_id=principal.principal_id,
                                      action=action, outcome="DENIED", detail={"operation": action, "denied": True})


async def infer(request):
    from . import api

    principal = await api.principal(request)
    services, cid = api.svc(request), request.state.cid
    try:
        if not authz.allowed(principal.roles, OPERATION):
            raise Forbidden()
        if services.ml_execution is None:
            raise DependencyUnavailable(detail={"dependency": "ml_availability_worker"})
        body = await api.json_body(request)
        result = await run_in_threadpool(services.ml_execution.submit, principal, request.path_params["id"],
                                         request.path_params["ver"], body, correlation_id=cid)
    except (Forbidden, NotVisible, RateLimited):
        await run_in_threadpool(audit_denial, services, principal, OPERATION, cid)
        raise
    if "resultDigest" in result:
        return api.J(result)
    return api.J(result, status_code=202, headers={"Location": f"/api/v1/ai/results/{result['jobId']}"})


async def result(request):
    from . import api

    principal = await api.principal(request)
    services, cid = api.svc(request), request.state.cid
    operation = "ai.ml.result.read"
    try:
        if not authz.allowed(principal.roles, operation):
            raise NotVisible()
        identity = api._uuid(request.path_params["job"])
        if services.ml_execution is None:
            raise NotVisible()
        return api.J(await run_in_threadpool(services.ml_execution.read, principal, identity))
    except NotVisible:
        await run_in_threadpool(audit_denial, services, principal, operation, cid)
        raise


ROUTES = [
    Route("/api/v1/ai/ml/models/{id}/{ver}/infer", infer, methods=["POST"]),
    Route("/api/v1/ai/results/{job}", result, methods=["GET"]),
]
