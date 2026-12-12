"""VERITRACE HTTP API (isolated-laboratory profile).

MEC03 substitution: the approved direction names FastAPI; FastAPI is not installable in
this workspace, so the API is built directly on Starlette, the ASGI toolkit FastAPI
itself is built on. Routes, status codes and JSON shapes are framework-neutral.

Every product route requires a bearer session (no unauthenticated product API), resolves
the tenant server-side, checks the canonical role-capability matrix, and executes data
access under PostgreSQL RLS. Not-visible and nonexistent resources return the same 404.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.middleware import Middleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
from vt_admission.client import AdmissionStore

from . import __version__, api_ai, api_bcbcti, api_cti, api_forensics, api_soc, audit, logs, permissions, strictjson
from .ai_execution import MLExecution
from .ai_inputs import VaultMLInputs
from .config import Settings, load_settings
from .db import migrate, pgwire
from .db.pool import Database
from .errors import (BadRequest, DependencyUnavailable, NotVisible, PayloadTooLarge, RateLimited,
                     UnsupportedMediaType, VeritraceError)
from .evidence import EvidenceService, IntakeRequest
from .identity import IdentityService
from .keys import PURPOSES, KeyNotProvisioned, Keyring
from .nlp_admission import NLPAdmission
from .nlp_execution import NLPExecution
from .ai_models import ModelLifecycle
from .packages import PackageService
from .registry.gateway import RegistryGateway
from .storage import ObjectStore
from .worker import Worker
from veritrace_verify import networks

log = logging.getLogger("veritrace.api")
WEB_DIR = Path(__file__).resolve().parents[2] / "web"
_ALLOWED_HOSTS = {"127.0.0.1", "localhost", "[::1]"}


def _json_default(o):
    if isinstance(o, (dt.datetime, dt.date)):
        return o.isoformat()
    if isinstance(o, bytes):
        return o.hex()
    return str(o)


class J(JSONResponse):
    def render(self, content) -> bytes:
        return json.dumps(content, default=_json_default, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


class Services:
    def __init__(self, s: Settings):
        self.settings = s
        self.db = Database(host=s.db_host, port=s.db_port, name=s.db_name, user=s.db_app_user,
                           password=s.db_app_password.get_secret_value(), size=s.db_pool_size)
        from vt_mec06 import vault_crypt
        vault_crypt.configure(vault_crypt.VaultCipher.from_file(s.vault_key_file) if s.vault_key_file else None,
                              require_encrypted=s.vault_require_encrypted)
        self.store = ObjectStore(s.data_dir)
        from .quota import ApiQuota
        self.admission = AdmissionStore()
        self.nlp_admission = NLPAdmission(self.db, self.store, self.admission)
        self.api_quota = (ApiQuota(self.db, self.admission, s.api_quota_per_minute, s.api_quota_burst)
                          if s.api_quota_per_minute else None)
        self.keyring = Keyring(s.data_dir)
        self.ml_inputs = VaultMLInputs(self.db, self.store, max_bytes=s.max_evidence_bytes)
        self.ml_execution = None
        self.nlp_execution = None
        self.model_lifecycle = ModelLifecycle(self.db)
        if s.ai_admission_worker_user and s.ai_admission_worker_password:
            worker_db = Database(host=s.db_host, port=s.db_port, name=s.db_name, user=s.ai_admission_worker_user,
                                 password=s.ai_admission_worker_password.get_secret_value(), size=1,
                                 application_name="veritrace-ml-availability")
            self.ml_execution = MLExecution(self.db, self.ml_inputs, self.admission, worker_db,
                                            models_dir=s.data_dir / "ai-models")
            self.nlp_execution = NLPExecution(self.db, self.store, self.admission, worker_db)
        self.identity = IdentityService(self.db, session_ttl=s.session_ttl_seconds, max_failures=s.login_max_failures,
                                        lockout_seconds=s.login_lockout_seconds)
        self.evidence = EvidenceService(self.db, self.store, self.keyring)
        self.gateway = RegistryGateway(self.db, s)
        self.packages = PackageService(self.db, self.store, self.keyring, s.verifier_trust_file, s.upstream_kind)
        # MEC05: P19 forensics, P20 provenance (Engine G), P21 custody
        from .custody import CustodyService
        from .forensics import ForensicService
        from .provenance import ProvenanceService
        self.provenance = ProvenanceService(self.db, self.store)
        self.forensics = ForensicService(self.db, self.store, self.provenance)
        self.custody = CustodyService(self.db, self.store, self.provenance)
        self.worker = Worker(self.db, self.evidence, self.gateway, lease_seconds=s.worker_lease_seconds,
                             poll_seconds=s.worker_poll_seconds,
                             registry_auto_anchor_batches=s.registry_configured and s.batch_anchoring,
                             ml_execution=self.ml_execution, nlp_execution=self.nlp_execution)


# ------------------------------------------------------------------ middleware
class Envelope(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        cid = request.headers.get("x-correlation-id", "")
        if not (8 <= len(cid) <= 64 and cid.replace("-", "").isalnum()):
            cid = uuid.uuid4().hex
        token = logs.correlation_id.set(cid)
        request.state.cid = cid
        try:
            host = (request.headers.get("host") or "").rsplit(":", 1)[0]
            if host not in _ALLOWED_HOSTS:  # DNS-rebinding defence for the loopback laboratory
                return J({"error": {"code": "BAD_HOST", "message": "Host not permitted.", "correlation_id": cid}},
                         status_code=421)
            try:
                limited = await run_in_threadpool(_over_quota, request)
                response = await call_next(request) if limited is None else limited
            except VeritraceError as e:
                response = _error_response(e, cid)
            except Exception:
                log.exception("unhandled error")
                response = J({"error": {"code": "INTERNAL_ERROR", "message": "The operation could not be completed.",
                                        "correlation_id": cid}}, status_code=500)
            response.headers["X-Correlation-ID"] = cid
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["Referrer-Policy"] = "no-referrer"
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
            if request.url.path.startswith("/api/"):
                response.headers["Cache-Control"] = "no-store"
            return response
        finally:
            logs.correlation_id.reset(token)


def _over_quota(request: Request):
    """SC-10: return a 429 response when the caller's general API quota is exhausted, else None."""
    path = request.url.path
    if not path.startswith("/api/") or path == "/api/v1/auth/login":
        return None
    services = getattr(request.app.state, "services", None)
    quota = getattr(services, "api_quota", None)
    if quota is None:
        return None
    wait = quota.take(quota.key(request.headers.get("authorization"), request.client.host if request.client else None))
    if wait <= 0:
        return None
    response = _error_response(RateLimited("Request quota exceeded; try again later.",
                                           detail={"reason": "API_QUOTA_EXCEEDED"}), request.state.cid)
    response.headers["Retry-After"] = str(max(1, int(wait + 0.999)))
    return response


def _error_response(e: VeritraceError, cid: str) -> J:
    body = {"error": {"code": e.code, "message": e.message, "correlation_id": cid}}
    safe_detail = {k: v for k, v in e.detail.items() if k in (
        "max_bytes", "quarantined_intake_id", "original_evidence_id", "dependency", "reason", "witness")}
    if safe_detail:
        body["error"]["detail"] = safe_detail
    headers = {"WWW-Authenticate": "Bearer"} if e.status == 401 else None
    return J(body, status_code=e.status, headers=headers)


# ------------------------------------------------------------------ helpers
def svc(request: Request) -> Services:
    return request.app.state.services


async def principal(request: Request):
    auth = request.headers.get("authorization", "")
    token = auth[7:].strip() if auth[:7].lower() == "bearer " else None
    return await run_in_threadpool(svc(request).identity.resolve, token)


async def bounded_body(request: Request, limit: int) -> bytes:
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > limit:
        raise PayloadTooLarge(detail={"max_bytes": limit})
    chunks, size = [], 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            raise PayloadTooLarge(detail={"max_bytes": limit})
        chunks.append(chunk)
    return b"".join(chunks)


async def json_body(request: Request, limit: int = 16 * 1024) -> dict:
    """Bound and strictly parse JSON for product request bodies."""
    body = await bounded_body(request, limit)
    if not body:
        return {}
    if not strictjson.is_json_media_type(request.headers.get("content-type")):
        raise UnsupportedMediaType("Content-Type must be application/json.",
                                   detail={"reason": "UNSUPPORTED_MEDIA_TYPE"})
    try:
        return strictjson.loads_object(body)
    except strictjson.StrictJSONError as e:
        raise BadRequest("Body must be a single strict JSON object.", detail={"reason": e.reason}) from e


def _uuid(value: str) -> str:
    try:
        return str(uuid.UUID(value))
    except (ValueError, TypeError) as e:
        raise NotVisible() from e


# ------------------------------------------------------------------ health
async def live(request: Request):
    return J({"status": "live", "version": __version__})


def _readiness(s: Services) -> dict:
    deps: dict[str, dict] = {}
    try:
        with s.db.connection() as conn:
            conn.execute("SELECT 1")
            st = migrate.status(conn) if conn.execute(
                "SELECT has_schema_privilege('vt_meta', 'USAGE') AS u").one()["u"] else None
        deps["database"] = {"status": "UP"}
    except Exception as e:  # noqa: BLE001 - report dependency state truthfully
        deps["database"] = {"status": "DOWN", "reason": type(e).__name__}
        st = None
    deps["migrations"] = {"status": "UNKNOWN" if st is None else ("CURRENT" if st["current"] else "PENDING")}
    deps["signing_keys"] = {"status": "TENANT_SCOPED", "policy": "LAB_ONLY_NOT_PD04"}
    from vt_mec06 import vault_crypt
    deps["vault_encryption"] = {"status": vault_crypt.status(),
                                "policy": vault_crypt.POLICY if vault_crypt.active() else "PD04_OPEN"}
    from veritrace_math import jcs as _jcs
    deps["jcs_backend"] = {"status": "UP", "backend": _jcs.JCS_BACKEND}
    if s.settings.registry_configured:
        from .registry.transport import Rpc, RpcUnavailable, http_request
        ex = http_request(s.settings.registry_base_url, "GET", "/swagger/v1/swagger.json", timeout=3)
        up = ex.outcome == "RESPONDED" and ex.status and ex.status < 500
        double = bool(ex.headers and ex.headers.get("x-test-double"))
        declared = s.settings.upstream_kind
        if up and double and declared == "GENUINE_LAB":
            status = "UPSTREAM_IDENTITY_CONFLICT"  # PUB-01: declared genuine, self-identifies as a double
        elif up:
            status = "UP_TEST_DOUBLE" if (double or declared == "TEST_DOUBLE") else "UP"
        else:
            status = "DOWN"
        deps["registry"] = {"status": status, "declared_upstream_kind": declared,
                            "test_double_observed": double if up else None,
                            "genuine_compellio": (declared == "GENUINE_LAB" and not double) if up else None,
                            "observed": ex.outcome, "http_status": ex.status,
                            "batch_anchoring": s.settings.batch_anchoring}
        try:
            cid = Rpc(s.settings.rpc_url, timeout=3).chain_id()
            deps["chain_rpc"] = {"status": "UP" if cid == s.settings.chain_id else "WRONG_CHAIN", "chain_id": cid}
        except RpcUnavailable as e:
            deps["chain_rpc"] = {"status": "DOWN", "reason": str(e)[:120]}
        deps["contract_identity_pin"] = {"status": "PINNED" if s.settings.expected_tar_code_sha256 else "UNPINNED"}
        # MEC04: trusted network identity is provisioned configuration, never learned from the endpoint.
        st = s.settings
        pins = {"genesis_hash": bool(st.genesis_hash), "runtime_code_sha256": bool(st.expected_tar_code_sha256),
                "creation_code_sha256": bool(st.expected_creation_code_sha256)}
        trust = {"status": "PINNED" if all(pins.values()) else "INCOMPLETE_PINS", "pins": pins,
                 "confirmation_policy": st.confirmation_policy, "min_confirmations": st.min_confirmations,
                 "policy_scope": networks.policy_scope(st.confirmation_policy),
                 "network": networks.network_name(st.chain_id)}
        if st.genesis_hash:
            try:
                g = Rpc(st.rpc_url, timeout=3).block_at(0)
                observed = (g or {}).get("hash")
                trust["genesis_observed"] = "MATCHES_PIN" if observed == st.genesis_hash else "DIFFERS_FROM_PIN"
            except RpcUnavailable:
                trust["genesis_observed"] = "UNAVAILABLE"
        deps["chain_trust"] = trust
    else:
        deps["registry"] = {"status": "NOT_CONFIGURED"}
        deps["chain_rpc"] = {"status": "NOT_CONFIGURED"}
    ready = deps["database"]["status"] == "UP" and deps["migrations"]["status"] in ("CURRENT", "UNKNOWN")
    return {"ready": ready, "profile": s.settings.profile, "version": __version__, "dependencies": deps}


async def ready(request: Request):
    body = await run_in_threadpool(_readiness, svc(request))
    return J(body, status_code=200 if body["ready"] else 503)


async def system_health(request: Request):
    p = await principal(request)
    permissions.require(p.roles, "health.read")
    s = svc(request)

    def work():
        r = _readiness(s)
        with s.db.tx() as t:
            r["counts"] = t.q("SELECT * FROM vt.health_counts()")
        with s.db.tenant_tx(p.tenant_id) as t:
            r["audit_chain"] = audit.verify_chain(t, p.tenant_id)
            keyring = s.keyring.for_tenant(p.tenant_id)
            try:
                for purpose in PURPOSES:
                    keyring.require_registered(t, purpose)
            except KeyNotProvisioned:
                r["dependencies"]["signing_keys"]["status"] = "UNAVAILABLE"
            else:
                r["dependencies"]["signing_keys"]["status"] = "PROVISIONED"
            r["work_recent"] = t.q("SELECT kind, state, attempts, last_error, updated_at FROM vt.work "
                                   "ORDER BY updated_at DESC LIMIT 25")
        r["metrics_note"] = "Counts are live database aggregates; no synthetic metrics are shown."
        return r
    return J(await run_in_threadpool(work))


# ------------------------------------------------------------------ auth
async def login(request: Request):
    body = await json_body(request)
    tenant, username, password = body.get("tenant"), body.get("username"), body.get("password")
    if not all(isinstance(x, str) and 0 < len(x) <= 256 for x in (tenant, username, password)):
        raise BadRequest("tenant, username and password are required.")
    token, p = await run_in_threadpool(svc(request).identity.login, tenant, username, password,
                                       correlation_id=request.state.cid)
    return J({"token": token, "token_type": "Bearer", "expires_at": p.expires_at, "principal": _me(p)})


def _me(p) -> dict:
    from veritrace_soc import authz as soc_authz

    console_operations = [operation for operation in soc_authz.operations_for(p.roles)
                          if operation.startswith("incident.") or operation in {
                              "soc.event.read", "soc.alert.read", "soc.alert.triage",
                              "cti.read", "cti.activate", "cti.revoke", "cti.match.read",
                              "bcbcti.audience.read", "bcbcti.audience.request", "bcbcti.audience.approve",
                              "bcbcti.read", "bcbcti.status.execute", "bcbcti.share.request",
                              "bcbcti.share.approve", "bcbcti.share.execute",
                          }]
    return {"principal_id": p.principal_id, "username": p.username, "display_name": p.display_name,
            "tenant": p.tenant_slug, "roles": list(p.roles),
            "operations": sorted(set(permissions.operations_for(list(p.roles)) + console_operations))}


async def me(request: Request):
    return J(_me(await principal(request)))


async def logout(request: Request):
    p = await principal(request)
    await run_in_threadpool(svc(request).identity.logout, p, correlation_id=request.state.cid)
    return Response(status_code=204)


# ------------------------------------------------------------------ evidence
async def submit_evidence(request: Request):
    p = await principal(request)
    permissions.require(p.roles, "evidence.submit")
    s = svc(request)
    q = request.query_params
    media = q.get("media_type") or (request.headers.get("content-type") or "application/octet-stream").split(";")[0]
    acquired = q.get("acquired_at")
    try:
        acquired_at = dt.datetime.fromisoformat(acquired) if acquired else None
        if acquired_at is not None and acquired_at.tzinfo is None:
            raise ValueError
    except ValueError as e:
        raise BadRequest("acquired_at must be an ISO 8601 timestamp with offset.") from e
    req = IntakeRequest(source_id=q.get("source_id", ""), replay_key=request.headers.get("idempotency-key", ""),
                        media_type=media.strip().lower(), original_name=q.get("filename"), acquired_at=acquired_at)
    req.validate()
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > s.settings.max_evidence_bytes:
        raise PayloadTooLarge(detail={"max_bytes": s.settings.max_evidence_bytes})
    writer = s.store.writer(s.settings.max_evidence_bytes)
    try:
        async for chunk in request.stream():
            writer.write(chunk)
        staged = writer.finish()
    except BaseException:
        writer.abort()
        raise
    receipt = await run_in_threadpool(s.evidence.accept, p, req, staged, correlation_id=request.state.cid)
    s.worker.kick()
    return J(receipt, status_code=200 if receipt["replayed"] else 201)


async def list_evidence(request: Request):
    p = await principal(request)
    permissions.require(p.roles, "evidence.read")
    return J({"items": await run_in_threadpool(svc(request).evidence.list, p.tenant_id)})


async def evidence_detail(request: Request):
    p = await principal(request)
    permissions.require(p.roles, "evidence.read", resource_scoped=True)
    return J(await run_in_threadpool(svc(request).evidence.detail, p.tenant_id,
                                     _uuid(request.path_params["evidence_id"])))


async def evidence_content(request: Request):
    p = await principal(request)
    permissions.require(p.roles, "evidence.read_original", resource_scoped=True)
    s, eid = svc(request), _uuid(request.path_params["evidence_id"])

    def work():
        with s.db.tenant_tx(p.tenant_id) as t:
            ev = t.one("SELECT storage_ref, raw_sha256, size_bytes, media_type FROM vt.evidence WHERE evidence_id = $1", eid)
            if ev is None:
                raise NotVisible()
            data = s.store.read_verified(ev["storage_ref"], p.tenant_id, ev["raw_sha256"],
                                         expected_size=ev["size_bytes"])
            audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="evidence.read_original",
                         resource_type="evidence", resource_id=eid, outcome="SUCCESS",
                         correlation_id=request.state.cid, detail={})
        return data, ev
    data, ev = await run_in_threadpool(work)
    return Response(data, media_type="application/octet-stream",
                    headers={"X-Content-SHA256": ev["raw_sha256"].hex(),
                             "Content-Disposition": f'attachment; filename="{eid}.bin"'})


# ------------------------------------------------------------------ registry
async def request_commitment(request: Request):
    p = await principal(request)
    permissions.require(p.roles, "registry.request", resource_scoped=True)
    s = svc(request)
    intent = await run_in_threadpool(s.gateway.request_evidence_commitment, p,
                                     _uuid(request.path_params["evidence_id"]), correlation_id=request.state.cid)
    s.worker.kick()
    return J(intent, status_code=202)


async def request_profile_registration(request: Request):
    """Register one canonical VERITRACE TAR profile as a TAR (Getting Started Guide v1.1, p.1: TAR Profiles)."""
    p = await principal(request)
    permissions.require(p.roles, "registry.request")
    s = svc(request)
    intent = await run_in_threadpool(s.gateway.request_profile_registration, p, request.path_params["name"],
                                     correlation_id=request.state.cid)
    s.worker.kick()
    return J(intent, status_code=202)


async def list_intents(request: Request):
    p = await principal(request)
    permissions.require(p.roles, "registry.read")
    return J({"items": await run_in_threadpool(svc(request).gateway.list_intents, p.tenant_id),
              "configured": svc(request).settings.registry_configured})


async def intent_detail(request: Request):
    p = await principal(request)
    permissions.require(p.roles, "registry.read", resource_scoped=True)
    return J(await run_in_threadpool(svc(request).gateway.intent_detail, p.tenant_id,
                                     _uuid(request.path_params["intent_id"])))


async def reconcile_intent(request: Request):
    p = await principal(request)
    permissions.require(p.roles, "registry.reconcile", resource_scoped=True)
    s, iid = svc(request), _uuid(request.path_params["intent_id"])
    await run_in_threadpool(s.gateway.intent_detail, p.tenant_id, iid)  # visibility check
    await run_in_threadpool(s.worker.queue_reconcile, p.tenant_id, iid)

    def note():
        with s.db.tenant_tx(p.tenant_id) as t:
            audit.append(t, tenant_id=p.tenant_id, principal_id=p.principal_id, action="registry.reconcile_request",
                         resource_type="reg_intent", resource_id=iid, outcome="PENDING",
                         correlation_id=request.state.cid, detail={})
    await run_in_threadpool(note)
    return J({"intent_id": iid, "reconciliation": "QUEUED"}, status_code=202)


async def requalify_intent(request: Request):
    """MEC04.02: read-only requalification of a terminal intent (no Registry or chain write)."""
    p = await principal(request)
    permissions.require(p.roles, "registry.requalify", resource_scoped=True)
    s, iid = svc(request), _uuid(request.path_params["intent_id"])
    body = await json_body(request)
    if not isinstance(body.get("reason"), str):
        raise BadRequest("body must be {\"reason\": \"...\"}")
    rec = await run_in_threadpool(s.gateway.requalify, p.tenant_id, p.principal_id, iid, reason=body["reason"],
                                  correlation_id=request.state.cid)
    return J(rec, status_code=201)


async def list_batches(request: Request):
    p = await principal(request)
    permissions.require(p.roles, "batch.read")
    s = svc(request)

    def work():
        with s.db.tenant_tx(p.tenant_id) as t:
            rows = t.q("SELECT batch_id, state, tree_alg, size, root, sealed_at FROM vt.batch "
                       "ORDER BY created_at DESC LIMIT 100")
        for r in rows:
            r["root"] = r["root"].hex() if r["root"] else None
        return rows
    return J({"items": await run_in_threadpool(work)})


# ------------------------------------------------------------------ packages
async def create_package(request: Request):
    p = await principal(request)
    permissions.require(p.roles, "package.request", resource_scoped=True)
    return J(await run_in_threadpool(svc(request).packages.create, p, _uuid(request.path_params["evidence_id"]),
                                     correlation_id=request.state.cid), status_code=201)


async def list_packages(request: Request):
    p = await principal(request)
    permissions.require(p.roles, "package.read")
    eid = request.query_params.get("evidence_id")
    return J({"items": await run_in_threadpool(svc(request).packages.list, p.tenant_id,
                                               _uuid(eid) if eid else None)})


async def package_detail(request: Request):
    p = await principal(request)
    permissions.require(p.roles, "package.read", resource_scoped=True)
    return J(await run_in_threadpool(svc(request).packages.get, p.tenant_id, _uuid(request.path_params["package_id"])))


async def approve_package(request: Request):
    p = await principal(request)
    package_id = _uuid(request.path_params["package_id"])
    packages = svc(request).packages
    if not permissions.allowed(p.roles, "package.approve"):
        await run_in_threadpool(packages.audit_refused_approval, p, package_id, correlation_id=request.state.cid)
        raise NotVisible()
    return J(await run_in_threadpool(packages.approve, p, package_id,
                                     correlation_id=request.state.cid))


async def download_package(request: Request):
    p = await principal(request)
    permissions.require(p.roles, "package.release", resource_scoped=True)
    data, meta = await run_in_threadpool(svc(request).packages.download, p, _uuid(request.path_params["package_id"]),
                                         correlation_id=request.state.cid)
    return Response(data, media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="veritrace-package-{meta["package_id"]}.zip"',
        "X-Content-SHA256": meta["sha256"]})


async def verify_package(request: Request):
    p = await principal(request)
    permissions.require(p.roles, "package.verify", resource_scoped=True)
    return J(await run_in_threadpool(svc(request).packages.verify, p, _uuid(request.path_params["package_id"]),
                                     correlation_id=request.state.cid))


# ------------------------------------------------------------------ audit & identity views
async def list_audit(request: Request):
    from veritrace_soc import authz as soc_authz

    from .cti_access import audit_visibility_sql

    p = await principal(request)
    permissions.require(p.roles, "audit.read")
    s = svc(request)

    q = request.query_params
    # MEC05 (US-M23-001): optional bounded filters and a seq cursor; without parameters the response is unchanged.
    prefix, outcome, resource = q.get("action_prefix"), q.get("outcome"), q.get("resource_id")
    try:
        before = int(q["before_seq"]) if q.get("before_seq") else None
        limit = int(q.get("limit", "200"))
    except ValueError as e:
        raise BadRequest("before_seq and limit must be integers") from e
    if not 1 <= limit <= 200 or (prefix is not None and not 1 <= len(prefix) <= 64) or \
            (outcome is not None and outcome not in ("SUCCESS", "DENIED", "FAILED", "NOT_FOUND", "CONFLICT", "PENDING")) \
            or (resource is not None and not 1 <= len(resource) <= 64):
        raise BadRequest("invalid audit filter")

    def work():
        with s.db.tenant_tx(p.tenant_id) as t:
            rows = t.q("WITH projected AS (SELECT a.*, " + audit_visibility_sql() + " AS visible FROM vt.audit a "
                       "WHERE ($1::text IS NULL OR left(action, length($1))=$1) AND ($2::text IS NULL OR outcome=$2) "
                       "AND ($4::bigint IS NULL OR seq<$4)) "
                       "SELECT seq, occurred_at, CASE WHEN visible THEN principal_id END AS principal_id, action, resource_type, "
                       "CASE WHEN visible THEN resource_id END AS resource_id, outcome, "
                       "CASE WHEN visible THEN correlation_id END AS correlation_id, "
                       "CASE WHEN visible THEN detail ELSE '{\"projection\":\"CTI_SCOPE_WITHHELD\"}'::jsonb END AS detail, entry_hash "
                       "FROM projected WHERE ($3::text IS NULL OR (visible AND resource_id=$3)) ORDER BY seq DESC LIMIT $9",
                       prefix if prefix else None, outcome, resource, before, p.principal_id,
                       soc_authz.allowed(p.roles, "cti.read"), soc_authz.allowed(p.roles, "cti.match.read"),
                       soc_authz.allowed(p.roles, "bcbcti.read"), limit)
            chain = audit.verify_chain(t, p.tenant_id)
        for r in rows:
            r["entry_hash"] = r["entry_hash"].hex()
            detail = r["detail"] if isinstance(r["detail"], dict) else {}
            for key in ("purpose", "policy_version"):
                value = detail.get(key)
                r[key] = value if isinstance(value, str) else None
        out = {"items": rows, "chain": chain}
        if any(x is not None for x in (prefix, outcome, resource, before)) or limit != 200:
            out["next_before_seq"] = rows[-1]["seq"] if len(rows) == limit else None
        return out
    return J(await run_in_threadpool(work))


async def list_users(request: Request):
    p = await principal(request)
    permissions.require(p.roles, "identity.read")
    s = svc(request)

    def work():
        with s.db.tenant_tx(p.tenant_id) as t:
            return t.q("SELECT p.username, p.display_name, p.kind, p.state, m.roles, m.state AS membership_state "
                       "FROM vt.principal p LEFT JOIN vt.membership m ON m.principal_id = p.principal_id "
                       "ORDER BY p.username")
    return J({"items": await run_in_threadpool(work)})


# ------------------------------------------------------------------ app
def create_app(settings: Settings | None = None, *, start_worker: bool | None = None) -> Starlette:
    from vt_mec06.http import ROUTES as collector_asset_vault_routes
    s = settings or load_settings()

    @asynccontextmanager
    async def lifespan(app):
        services = Services(s)
        app.state.services = services
        services.store.sweep_staging()
        if s.worker_enabled if start_worker is None else start_worker:
            services.worker.start()
        logs.log(log, logging.INFO, "VERITRACE started", settings=s.redacted())
        try:
            yield
        finally:
            services.worker.stop()
            if services.ml_execution is not None:
                services.ml_execution.worker_db.close()
            services.db.close()

    api = [
        Route("/health/live", live), Route("/health/ready", ready),
        Route("/api/v1/auth/login", login, methods=["POST"]),
        Route("/api/v1/auth/logout", logout, methods=["POST"]),
        Route("/api/v1/auth/me", me),
        Route("/api/v1/evidence", submit_evidence, methods=["POST"]),
        Route("/api/v1/evidence", list_evidence, methods=["GET"]),
        Route("/api/v1/evidence/{evidence_id}", evidence_detail),
        Route("/api/v1/evidence/{evidence_id}/content", evidence_content),
        Route("/api/v1/evidence/{evidence_id}/commitments", request_commitment, methods=["POST"]),
        Route("/api/v1/evidence/{evidence_id}/packages", create_package, methods=["POST"]),
        Route("/api/v1/registry/profiles/{name}", request_profile_registration, methods=["POST"]),
        Route("/api/v1/registry/intents", list_intents),
        Route("/api/v1/registry/intents/{intent_id}", intent_detail),
        Route("/api/v1/registry/intents/{intent_id}/reconcile", reconcile_intent, methods=["POST"]),
        Route("/api/v1/registry/intents/{intent_id}/requalifications", requalify_intent, methods=["POST"]),
        Route("/api/v1/batches", list_batches),
        Route("/api/v1/packages", list_packages),
        Route("/api/v1/packages/{package_id}", package_detail),
        Route("/api/v1/packages/{package_id}/approve", approve_package, methods=["POST"]),
        Route("/api/v1/packages/{package_id}/download", download_package),
        Route("/api/v1/packages/{package_id}/verify", verify_package, methods=["POST"]),
        Route("/api/v1/audit", list_audit),
        Route("/api/v1/users", list_users),
        Route("/api/v1/system/health", system_health),
        *api_forensics.ROUTES,
        *collector_asset_vault_routes,
        *api_soc.ROUTES,
        *api_ai.ROUTES,
        *api_bcbcti.ROUTES,
        *api_cti.ROUTES,
    ]
    if WEB_DIR.exists():
        api.append(Mount("/", app=StaticFiles(directory=str(WEB_DIR), html=True), name="web"))
    app = Starlette(routes=api, middleware=[Middleware(Envelope)], lifespan=lifespan)

    async def not_found(request, exc):
        return _error_response(NotVisible(), getattr(request.state, "cid", "-"))
    app.add_exception_handler(404, not_found)
    app.add_exception_handler(405, lambda r, e: J({"error": {"code": "METHOD_NOT_ALLOWED",
                                                             "message": "Method not allowed."}}, status_code=405))
    return app


def _unused(*_):  # keep linters quiet about re-exported names
    return pgwire, DependencyUnavailable
