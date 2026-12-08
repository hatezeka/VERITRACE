"""Tenant-scoped reads of persisted SOC revisions through the product API."""

from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.routing import Route

from veritrace_soc import authz, projections
from veritrace_soc.common import iso

from .errors import BadRequest, NotVisible


def _event_view(row):
    source, receipt = row["source_time"], row["receipt_time"]
    skew_ms = None
    if source is not None and row["clock_quality"] in ("SYNCHRONIZED", "SKEWED"):
        skew_ms = int((source - receipt).total_seconds() * 1000)
    event = {
        "event_id": str(row["event_id"]),
        "event_revision": row["event_revision"],
        "state": row["state"],
        "status": row["parse_state"],
        "parse_issues": row["parse_issues"],
        "fields": row["fields"],
        "times": {"source_time": iso(source), "receipt_time": iso(receipt),
                  "effective_time": iso(row["effective_time"]), "effective_basis": row["effective_basis"],
                  "clock_quality": row["clock_quality"], "skew_ms": skew_ms},
        "attribution": row["attribution"],
        "uncertainty": row["uncertainty"],
        "raw": {"digest": row["raw_digest"], "evidence_ref": row["evidence_ref"]},
        "sequence_observation": row["sequence_observation"],
        "digest": row["digest"],
    }
    return projections.event_view(event)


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
            row = t.one("SELECT * FROM vt.soc_event WHERE event_id = $1 "
                        "AND (($2::integer IS NULL AND state = 'CURRENT') OR event_revision = $2) "
                        "ORDER BY event_revision DESC LIMIT 1", event_id, revision)
            if row is None:
                raise NotVisible()
            result = projections.result("ok", _event_view(row))
            audit.append(t, tenant_id=principal.tenant_id, principal_id=principal.principal_id,
                         action="soc.event.read", resource_type="soc_event", resource_id=event_id,
                         outcome="SUCCESS", correlation_id=request.state.cid,
                         purpose="soc.event.read", policy_version=permissions.matrix_version(),
                         detail={"revision": row["event_revision"], "event_digest": row["digest"]})
            return result

    return api.J(await run_in_threadpool(work))


ROUTES = [Route("/api/v1/soc/events/{event_id}", event_detail)]
