"""Hardened launcher for the published VERITRACE API (no product code is changed).

Order of operations (each step is audited where the audit log is reachable):

1. Re-exec once with MALLOC_ARENA_MAX=2 if the variable was absent (glibc reads it only at start; ENV-REQ-02).
2. As the starting user: read the env file and, if TLS is configured, build the TLS context. Both files may be
   owned by root (read before the drop) or by the service user.
3. Lower resource limits; if root, drop to the service user (bounding set cleared, no_new_privs, root-regain
   probe); set umask 077.
4. Load product settings from the in-memory env values (never from inherited secret variables).
5. Preflight (fail closed, exit 78). The only waiver is the PostgreSQL minimum version via
   VT_DEPLOY_PG_WAIVER="CVE-2026-120154:<reason>", which is written to the audit log.
6. Serve ``veritrace.api.create_app(settings)`` with uvicorn: no server header, no proxy-header trust,
   bounded concurrency and keep-alive, bounded graceful shutdown on SIGTERM/SIGINT.
7. Audit STOP with the exit reason.

Exit codes: 0 clean stop, 77 privilege drop failed, 78 configuration/preflight refused.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time

EX_NOPERM, EX_CONFIG = 77, 78


def _parse(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="vt-launch", description=__doc__.splitlines()[0])
    p.add_argument("--product-root", required=True, help="directory that contains src/veritrace")
    p.add_argument("--env-file", default=os.environ.get("VERITRACE_ENV_FILE"))
    p.add_argument("--audit-log", required=True)
    p.add_argument("--user", help="service account to drop to when started as root")
    p.add_argument("--tls-cert")
    p.add_argument("--tls-key")
    p.add_argument("--tls-client-ca", help="require and verify client certificates (mutual TLS)")
    p.add_argument("--nofile", type=int, default=4096)
    p.add_argument("--nproc", type=int, default=512)
    p.add_argument("--fsize-bytes", type=int, default=4 << 30)
    p.add_argument("--limit-concurrency", type=int, default=64)
    p.add_argument("--keepalive", type=int, default=5)
    p.add_argument("--graceful-timeout", type=int, default=20)
    p.add_argument("--pg-min-version-num", type=int, default=160016)
    p.add_argument("--no-worker", action="store_true", help="do not start the background worker")
    p.add_argument("--preflight-only", action="store_true", help="run checks, audit, exit 0/78")
    a = p.parse_args(argv)
    if bool(a.tls_cert) != bool(a.tls_key):
        p.error("--tls-cert and --tls-key go together")
    return a


def _reexec_with_arena() -> None:
    if os.environ.get("MALLOC_ARENA_MAX") == "2" or os.environ.get("VT_DEPLOY_REEXECED") == "1":
        return
    env = dict(os.environ, MALLOC_ARENA_MAX="2", VT_DEPLOY_REEXECED="1")
    os.execve(sys.executable, [sys.executable, "-I", os.path.abspath(sys.argv[0]), *sys.argv[1:]], env)


def main(argv: list[str] | None = None) -> int:
    _reexec_with_arena()
    arena_at_start = os.environ.get("MALLOC_ARENA_MAX")
    a = _parse(sys.argv[1:] if argv is None else argv)

    root = os.path.abspath(a.product_root)
    for sub in ("src",):
        p = os.path.join(root, sub)
        if p not in sys.path:
            sys.path.insert(0, p)

    from veritrace.config import _read_env_file, load_settings  # product module, unchanged
    from . import preflight, privdrop, tls_policy
    from .deploy_audit import AuditLogError, DeploymentAuditLog

    inherited = {k: True for k in preflight.SECRET_ENV if k in os.environ}

    # (2) privileged reads
    env_values: dict[str, str] = {}
    early_error = None
    try:
        if a.env_file:
            env_values = _read_env_file(a.env_file)
    except OSError as e:
        early_error = f"ENV_FILE_UNREADABLE: {e.strerror}"
    ssl_ctx, tls_desc = None, None
    service_uid = None
    if a.user and os.geteuid() == 0:
        import pwd
        service_uid = pwd.getpwnam(a.user).pw_uid
    if a.tls_cert and early_error is None:
        try:
            allowed = {os.geteuid()} | ({service_uid} if service_uid is not None else set()) | {0}
            ssl_ctx = tls_policy.server_context(
                tls_policy.TLSFiles(a.tls_cert, a.tls_key, a.tls_client_ca), expected_key_uid=allowed)
            tls_desc = tls_policy.describe(ssl_ctx)
        except (tls_policy.TLSPolicyError, OSError) as e:
            early_error = f"TLS_REFUSED: {e}"

    # (3) limits and identity
    try:
        limits = privdrop.apply_limits(privdrop.Limits(nofile=a.nofile, nproc=a.nproc, fsize_bytes=a.fsize_bytes))
        priv = privdrop.drop_privileges(a.user)
    except (PermissionError, OSError, KeyError) as e:
        print(json.dumps({"event": "PRIVDROP_FAILED", "reason": str(e)}), file=sys.stderr)
        return EX_NOPERM
    os.umask(0o077)

    audit = DeploymentAuditLog(a.audit_log)

    def _audit(event: str, **f) -> None:
        try:
            audit.append(event, **f)
        except AuditLogError as e:  # the log itself is a precondition for START (checked below)
            print(json.dumps({"event": event, "audit_error": str(e), **f}, default=str), file=sys.stderr)
            raise

    try:
        _audit("LAUNCH", product_root=root, privdrop=priv, limits=limits, tls=tls_desc,
               arena_at_start=arena_at_start)
    except AuditLogError:
        return EX_CONFIG

    if early_error:
        _audit("REFUSED", reason=early_error)
        return EX_CONFIG

    # (4) settings
    source = {k: v for k, v in os.environ.items() if k != "VERITRACE_ENV_FILE"}
    merged = dict(env_values)
    merged.update({k: v for k, v in source.items() if k.startswith("VERITRACE_")})
    if a.no_worker:
        merged["VERITRACE_WORKER_ENABLED"] = "false"
    try:
        settings = load_settings(merged)
    except Exception as e:  # noqa: BLE001 - pydantic validation detail never contains secret values
        _audit("REFUSED", reason="SETTINGS_INVALID", detail=str(e).splitlines()[0][:300])
        return EX_CONFIG
    for k in preflight.SECRET_ENV:
        os.environ.pop(k, None)

    # (5) preflight
    rep = preflight.run(settings, env_file=a.env_file, tls_keyfile=a.tls_key, nofile_max=a.nofile,
                        pg_min_version_num=a.pg_min_version_num, pg_waiver=os.environ.get("VT_DEPLOY_PG_WAIVER"),
                        arena_env_at_start=arena_at_start, inherited_env=inherited,
                        tls_prevalidated=("key and certificate validated before the privilege drop "
                                          "(0600/0400, root- or service-owned, regular file, unexpired)")
                        if ssl_ctx is not None else None)
    _audit("PREFLIGHT", **rep.as_dict())
    waived = [c.__dict__ for c in rep.checks if c.status == "WAIVED"]
    if waived:
        _audit("WAIVER_IN_EFFECT", waivers=waived)
    if not rep.ok:
        _audit("REFUSED", reason="PREFLIGHT_FAILED", failed=[c.id for c in rep.failed])
        return EX_CONFIG
    if a.preflight_only:
        _audit("STOP", reason="PREFLIGHT_ONLY", exit_code=0)
        return 0

    # (6) serve
    import uvicorn
    from veritrace.api import create_app

    app = create_app(settings, start_worker=False if a.no_worker else None)
    cfg = uvicorn.Config(
        app, host=settings.bind_host, port=settings.bind_port, log_level="info", access_log=False,
        server_header=False, proxy_headers=False, limit_concurrency=a.limit_concurrency,
        timeout_keep_alive=a.keepalive, timeout_graceful_shutdown=a.graceful_timeout, lifespan="on",
        ssl_context_factory=(lambda _cfg, _default: ssl_ctx) if ssl_ctx is not None else None,
    )
    server = uvicorn.Server(cfg)
    started_at = time.monotonic()

    async def _run() -> None:
        async def _watch() -> None:
            while not server.started and not server.should_exit:
                await asyncio.sleep(0.05)
            if server.started:
                _audit("LISTENING", bind=f"{settings.bind_host}:{settings.bind_port}", tls=ssl_ctx is not None,
                       mutual_tls=bool(a.tls_client_ca))
        watcher = asyncio.create_task(_watch())
        try:
            await server.serve()
        finally:
            watcher.cancel()

    # uvicorn restores the previous handlers after shutdown and re-raises the captured signal. Installing
    # recording handlers first turns that re-raise into a recorded, clean exit so STOP is always audited.
    import signal
    received: list[int] = []
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda s, _f: received.append(s))
    reason, code = "EXIT", 0
    try:
        asyncio.run(_run())
        if not server.started:
            reason, code = "STARTUP_FAILED", EX_CONFIG
        elif received:
            reason = "SIGNAL:" + "+".join(signal.Signals(s).name for s in dict.fromkeys(received))
    except BaseException as e:  # noqa: BLE001 - always record the stop
        reason, code = f"EXCEPTION:{type(e).__name__}", 1
    _audit("STOP", reason=reason, exit_code=code, uptime_seconds=round(time.monotonic() - started_at, 3))
    return code


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
