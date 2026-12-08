"""MEC06 HTTP routes (IF-04, IF-05, IF-06, IF-08) in the product API conventions.

Bearer session resolved by the product (``veritrace.api.principal``), server-side tenant, canonical matrix
check inside each service, RLS-scoped queries, uniform 404, bounded bodies, product error envelope.
Mounting is the integration step MEC06-INT-03 (``*vt_mec06.http.ROUTES`` in ``create_app``); tests mount the
same list on the unmodified product app.

Collector submission wire format (laboratory transport ``LAB_SIGNED_ENVELOPE_V1``, PD-03 open):

    POST /api/v1/collectors/submissions
    Authorization: Bearer <collector SERVICE session>
    X-VT-Envelope: base64url(JCS envelope bytes)
    X-VT-Signature: base64url(Ed25519 signature)
    body: exact payload bytes (DATA) or empty (HEARTBEAT, RESTART)

    201 admitted · 200 duplicate (same replay identity and digest) · 202 held (PD-03 / pending epoch)
    401 collector authentication · 403 scope · 404 not visible · 409 conflict · 413 bound · 422 rejected
"""

from __future__ import annotations

import datetime as dt

from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from veritrace.errors import BadRequest, PayloadTooLarge

from . import envelope as E
from .collectors import CollectorService
from .context import AssetService
from .policy import LAB_BOUNDS
from .vault import VaultService

API_VERSION = "mec06.v1"


def _api():
    from veritrace import api
    return api


class Mec06:
    """Per-app MEC06 services built from the product ``Services`` (no second pool, store or keyring)."""

    def __init__(self, services):
        s = services.settings
        self.collectors = CollectorService(services.db, services.evidence, services.store,
                                           product_max_bytes=s.max_evidence_bytes)
        self.assets = AssetService(services.db)
        self.vault = VaultService(services.db, s.data_dir)


def mec06(request: Request) -> Mec06:
    services = _api().svc(request)
    m = getattr(services, "mec06", None)
    if m is None:
        m = services.mec06 = Mec06(services)
    return m


def _J(body, status=200):
    return _api().J(dict(body, api_version=API_VERSION) if isinstance(body, dict) else body, status_code=status)


async def _body(request: Request) -> dict:
    return await _api().json_body(request)


def _time(v, name):
    if v is None:
        return None
    try:
        t = dt.datetime.fromisoformat(v)
    except (TypeError, ValueError) as e:
        raise BadRequest(f"{name} must be ISO 8601 with offset") from e
    if t.tzinfo is None:
        raise BadRequest(f"{name} must be ISO 8601 with offset")
    return t


# ------------------------------------------------------------------ collectors
async def submit(request: Request):
    p = await _api().principal(request)
    try:
        canonical = E.unb64u(request.headers.get("x-vt-envelope", ""), max_len=LAB_BOUNDS["envelope_max_bytes"])
        signature = E.unb64u(request.headers.get("x-vt-signature", ""), max_len=64)
    except E.EnvelopeError as e:
        raise BadRequest(e.reason) from e
    m = mec06(request)
    limit = m.collectors.product_max_bytes
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > limit:
        raise PayloadTooLarge(detail={"max_bytes": limit})
    chunks, n = [], 0
    async for c in request.stream():
        n += len(c)
        if n > limit:
            raise PayloadTooLarge(detail={"max_bytes": limit})
        if c:
            chunks.append(c)
    rec = await run_in_threadpool(m.collectors.submit, p, canonical=canonical, signature=signature,
                                  payload=chunks, correlation_id=request.state.cid)
    status = {"ADMIT": 201, "DUPLICATE": 200, "HOLD": 202}.get(rec["disposition"], 200)
    if rec["disposition"] == "ADMIT" and rec.get("product_replayed"):
        status = 200
    _api().svc(request).worker.kick()
    return _J(rec, status)


async def register_source(request: Request):
    p, b = await _api().principal(request), await _body(request)
    return _J(await run_in_threadpool(mec06(request).collectors.register_source, p, source_id=b.get("source_id"),
                                      display_label=b.get("display_label"), correlation_id=request.state.cid), 201)


async def propose_profile(request: Request):
    p, b = await _api().principal(request), await _body(request)
    allowed = {"source_id", "stream_id", "sequence_semantics", "heartbeat_mode", "clock_policy", "max_payload_bytes",
               "initial_sequence", "heartbeat_interval_seconds", "transport"}
    if set(b) - allowed:
        raise BadRequest("unknown profile fields")
    return _J(await run_in_threadpool(mec06(request).collectors.propose_profile, p, correlation_id=request.state.cid,
                                      **b), 201)


async def approve_profile(request: Request):
    p, b = await _api().principal(request), await _body(request)
    return _J(await run_in_threadpool(mec06(request).collectors.approve_profile, p, source_id=b.get("source_id"),
                                      stream_id=b.get("stream_id"), profile_version=b.get("profile_version"),
                                      correlation_id=request.state.cid))


async def request_enrollment(request: Request):
    p, b = await _api().principal(request), await _body(request)
    try:
        key = bytes.fromhex(b.get("public_key_hex", ""))
    except ValueError as e:
        raise BadRequest("public_key_hex is invalid") from e
    try:
        out = await run_in_threadpool(mec06(request).collectors.request_enrollment, p,
                                      collector_principal_id=b.get("collector_principal_id", ""),
                                      source_id=b.get("source_id"), stream_id=b.get("stream_id"), public_key=key,
                                      collector_id=b.get("collector_id"), correlation_id=request.state.cid)
    except E.EnvelopeError as e:
        raise BadRequest(e.reason) from e
    return _J(out, 201)


async def decide_enrollment(request: Request):
    p, b = await _api().principal(request), await _body(request)
    if b.get("decision") not in ("APPROVE", "REJECT"):
        raise BadRequest("decision must be APPROVE or REJECT")
    return _J(await run_in_threadpool(mec06(request).collectors.decide_enrollment, p,
                                      collector_id=request.path_params["collector_id"],
                                      enrollment_version=int(request.path_params["version"]),
                                      approve=b["decision"] == "APPROVE", reason=b.get("reason"),
                                      correlation_id=request.state.cid))


async def revoke_enrollment(request: Request):
    p, b = await _api().principal(request), await _body(request)
    return _J(await run_in_threadpool(mec06(request).collectors.revoke_enrollment, p,
                                      collector_id=request.path_params["collector_id"],
                                      enrollment_version=int(request.path_params["version"]),
                                      reason=b.get("reason", ""), suspend=bool(b.get("suspend")),
                                      correlation_id=request.state.cid))


async def decide_epoch(request: Request):
    p, b = await _api().principal(request), await _body(request)
    if b.get("decision") not in ("APPROVE", "REJECT"):
        raise BadRequest("decision must be APPROVE or REJECT")
    pp = request.path_params
    return _J(await run_in_threadpool(mec06(request).collectors.authorize_epoch, p, source_id=pp["source_id"],
                                      stream_id=pp["stream_id"], epoch_no=int(pp["epoch_no"]),
                                      approve=b["decision"] == "APPROVE", reason=b.get("reason", ""),
                                      correlation_id=request.state.cid))


async def stream_status(request: Request):
    p = await _api().principal(request)
    pp = request.path_params
    return _J(await run_in_threadpool(mec06(request).collectors.stream_status, p, source_id=pp["source_id"],
                                      stream_id=pp["stream_id"]))


async def provenance(request: Request):
    p = await _api().principal(request)
    m = mec06(request)
    return _J(await run_in_threadpool(m.collectors.provenance, p, request.path_params["evidence_id"],
                                      attribution_resolver=AssetService.attribution_at))


# ------------------------------------------------------------------ assets
async def register_asset(request: Request):
    p, b = await _api().principal(request), await _body(request)
    out = await run_in_threadpool(mec06(request).assets.register_asset, p, asset_type=b.get("asset_type"),
                                  display_label=b.get("display_label"), owner_ref=b.get("owner_ref"),
                                  request_key=request.headers.get("idempotency-key", ""),
                                  correlation_id=request.state.cid)
    return _J(out, 200 if out["replayed"] else 201)


async def add_alias(request: Request):
    p, b = await _api().principal(request), await _body(request)
    out = await run_in_threadpool(mec06(request).assets.add_alias, p, asset_id=request.path_params["asset_id"],
                                  kind=b.get("kind"), value=b.get("value"),
                                  valid_from=_time(b.get("valid_from"), "valid_from"),
                                  valid_to=_time(b.get("valid_to"), "valid_to"),
                                  request_key=request.headers.get("idempotency-key", ""),
                                  correlation_id=request.state.cid)
    return _J(out, 200 if out["replayed"] else 201)


async def resolve_alias(request: Request):
    p, q = await _api().principal(request), request.query_params
    return _J(await run_in_threadpool(mec06(request).assets.resolve, p, kind=q.get("kind"), value=q.get("value"),
                                      at=_time(q.get("at"), "at"), known_at=_time(q.get("known_at"), "known_at"),
                                      asset_type=q.get("asset_type"), correlation_id=request.state.cid))


# ------------------------------------------------------------------ vault
async def vault_content(request: Request):
    p, q = await _api().principal(request), request.query_params
    data, meta = await run_in_threadpool(mec06(request).vault.read_original, p, request.path_params["evidence_id"],
                                         purpose=q.get("purpose", ""), expected_sha256=q.get("sha256"),
                                         correlation_id=request.state.cid)
    return Response(data, media_type="application/octet-stream",
                    headers={"X-Evidence-SHA256": meta["sha256"], "X-Evidence-Version": str(meta["evidence_version"]),
                             "X-Encryption-Status": meta["encryption_status"],
                             "Content-Disposition": "attachment; filename=evidence.bin"})


async def vault_register(request: Request):
    p = await _api().principal(request)
    return _J(await run_in_threadpool(mec06(request).vault.register_original, p, request.path_params["evidence_id"],
                                      correlation_id=request.state.cid))


async def vault_inspect(request: Request):
    p = await _api().principal(request)
    return _J(await run_in_threadpool(mec06(request).vault.inspect_archive, p, request.path_params["evidence_id"],
                                      correlation_id=request.state.cid))


async def vault_retention(request: Request):
    p, b = await _api().principal(request), await _body(request)
    return _J(await run_in_threadpool(mec06(request).vault.request_retention_action, p,
                                      vault_object_id=request.path_params["vault_object_id"],
                                      action=b.get("action", ""), reason=b.get("reason", ""),
                                      correlation_id=request.state.cid))


ROUTES = [
    Route("/api/v1/collectors/submissions", submit, methods=["POST"]),
    Route("/api/v1/collectors/sources", register_source, methods=["POST"]),
    Route("/api/v1/collectors/profiles", propose_profile, methods=["POST"]),
    Route("/api/v1/collectors/profiles/approve", approve_profile, methods=["POST"]),
    Route("/api/v1/collectors/enrollments", request_enrollment, methods=["POST"]),
    Route("/api/v1/collectors/enrollments/{collector_id}/{version:int}/decision", decide_enrollment, methods=["POST"]),
    Route("/api/v1/collectors/enrollments/{collector_id}/{version:int}/revocation", revoke_enrollment, methods=["POST"]),
    Route("/api/v1/collectors/streams/{source_id}/{stream_id}/epochs/{epoch_no:int}/decision", decide_epoch,
          methods=["POST"]),
    Route("/api/v1/collectors/streams/{source_id}/{stream_id}", stream_status),
    Route("/api/v1/collectors/provenance/{evidence_id}", provenance),
    Route("/api/v1/assets", register_asset, methods=["POST"]),
    Route("/api/v1/assets/{asset_id}/aliases", add_alias, methods=["POST"]),
    Route("/api/v1/assets/resolve", resolve_alias),
    Route("/api/v1/vault/evidence/{evidence_id}/content", vault_content),
    Route("/api/v1/vault/evidence/{evidence_id}/registration", vault_register, methods=["POST"]),
    Route("/api/v1/vault/evidence/{evidence_id}/archive-inspection", vault_inspect, methods=["POST"]),
    Route("/api/v1/vault/objects/{vault_object_id}/retention-requests", vault_retention, methods=["POST"]),
]
