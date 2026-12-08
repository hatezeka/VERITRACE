"""Runtime qualification of the F04.02 launcher against the published product and the isolated lab cluster.

Each test starts a real ``python3 -I bin/vt-launch`` process as root, which drops to the ``veritrace``
account and serves ``veritrace.api.create_app`` over TLS. Observations come from /proc, real HTTPS requests,
signals and the deployment audit log.
"""
from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import ssl
import subprocess
import time
from pathlib import Path

import pytest

from conftest import (WAIVER, audit_records, clean_env, https_get, launcher_cmd, record, wait_port)
from vt_deploy.deploy_audit import verify

RESULTS: dict = {}


def _proc(pid: int, name: str) -> str:
    return Path(f"/proc/{pid}/{name}").read_text()


def _status(pid: int) -> dict:
    return {k: v.strip() for k, _, v in (ln.partition(":") for ln in _proc(pid, "status").splitlines())}


def _limits(pid: int) -> dict:
    out = {}
    for ln in _proc(pid, "limits").splitlines()[1:]:
        parts = ln.split()
        if "core" in ln.lower() and "file size" in ln.lower():
            out["core"] = parts[-3:-1]
        elif ln.startswith("Max open files"):
            out["nofile"] = parts[3:5]
        elif ln.startswith("Max processes"):
            out["nproc"] = parts[2:4]
        elif ln.startswith("Max file size"):
            out["fsize"] = parts[3:5]
    return out


def _start(lab, tls, *extra, env=None, **kw):
    p = subprocess.Popen(launcher_cmd(lab, tls, *extra, **kw),
                         env=env if env is not None else clean_env(VT_DEPLOY_PG_WAIVER=WAIVER),
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return p


def _stop(p, timeout=25, term=True):
    if term and p.poll() is None:
        p.send_signal(signal.SIGTERM)
    try:
        out, _ = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        out, _ = p.communicate()
    return p.returncode, out.decode(errors="replace")


@pytest.fixture()
def fresh_audit(deploy_lab):
    if os.path.exists(deploy_lab["audit"]):
        os.remove(deploy_lab["audit"])
    return deploy_lab["audit"]


def test_minimum_postgresql_version_gate_refuses_16_15_without_waiver(deploy_lab, tls_material, fresh_audit):
    p = _start(deploy_lab, tls_material, env=clean_env())
    rc, out = _stop(p, timeout=60, term=False)
    assert rc == 78, out
    recs = audit_records(fresh_audit)
    pf = next(r for r in recs if r["event"] == "PREFLIGHT")["fields"]["checks"]
    db = next(c for c in pf if c["id"] == "PF-DB-02")
    assert db["status"] == "FAIL" and "160015 < 160016" in db["detail"]
    assert recs[-1]["event"] == "REFUSED" and recs[-1]["fields"]["failed"] == ["PF-DB-02"]
    assert not wait_port(deploy_lab["port"], p, 0.5)
    RESULTS["pg_version_gate"] = {"exit_code": rc, "PF-DB-02": db}


def test_tls_service_runs_unprivileged_with_limits_and_reports_ready(deploy_lab, tls_material, fresh_audit):
    p = _start(deploy_lab, tls_material)
    try:
        assert wait_port(deploy_lab["port"], p), _stop(p)[1]
        st, body = https_get(deploy_lab["port"], "/health/ready", tls_material["ca"])
        assert st == 200 and body["ready"] and body["dependencies"]["database"]["status"] == "UP"
        assert body["dependencies"]["migrations"]["status"] == "CURRENT"
        st_live, _ = https_get(deploy_lab["port"], "/health/live", tls_material["ca"])
        assert st_live == 200
        # The serving process is the re-exec'd launcher itself (same pid).
        s = _status(p.pid)
        uid = s["Uid"].split()
        assert set(uid) == {str(deploy_lab["svc"].pw_uid)}
        assert s["NoNewPrivs"] == "1" and int(s["CapEff"], 16) == 0 and int(s["CapPrm"], 16) == 0
        assert int(s["CapBnd"], 16) == 0 and s["Umask"] == "0077" and s["Groups"] == ""
        lim = _limits(p.pid)
        assert lim["core"] == ["0", "0"] and lim["nofile"] == ["4096", "4096"]
        environ = _proc(p.pid, "environ").split("\0")
        assert "MALLOC_ARENA_MAX=2" in environ
        assert not any(e.startswith("VERITRACE_DB_") for e in environ)
        # Plain HTTP to the TLS port gets no HTTP response.
        with socket.create_connection(("127.0.0.1", deploy_lab["port"]), timeout=5) as raw:
            raw.sendall(b"GET /health/live HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            try:
                data = raw.recv(64)
            except (ConnectionResetError, socket.timeout):
                data = b""
        assert not data.startswith(b"HTTP/")
        # A foreign Host is still refused by the product behind TLS (421).
        ctx = ssl.create_default_context(cafile=tls_material["ca"])
        with socket.create_connection(("127.0.0.1", deploy_lab["port"]), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname="127.0.0.1") as tsock:
                tsock.sendall(b"GET /health/live HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n")
                head = tsock.recv(64)
        assert head.startswith(b"HTTP/1.1 421")
        # Listening sockets: only loopback.
        listen = [ln.split()[1] for ln in Path("/proc/net/tcp").read_text().splitlines()[1:]
                  if ln.split()[3] == "0A" and int(ln.split()[1].split(":")[1], 16) == deploy_lab["port"]]
        assert listen == [f"0100007F:{deploy_lab['port']:04X}"]
        RESULTS["running_service"] = {"ready": body, "status": {k: s[k] for k in (
            "Uid", "Gid", "Groups", "NoNewPrivs", "CapEff", "CapPrm", "CapBnd", "Umask", "Seccomp")},
            "limits": lim, "arena": "MALLOC_ARENA_MAX=2", "secrets_in_environ": False,
            "plaintext_on_tls_port": "no HTTP response", "foreign_host": "421", "listen": listen}
    finally:
        rc, out = _stop(p)
    assert rc == 0, out
    recs = audit_records(fresh_audit)
    assert [r["event"] for r in recs] == ["LAUNCH", "PREFLIGHT", "WAIVER_IN_EFFECT", "LISTENING", "STOP"]
    assert recs[-1]["fields"]["reason"] == "SIGNAL:SIGTERM" and verify(fresh_audit)["ok"]
    RESULTS["audit_sequence"] = [r["event"] for r in recs]
    RESULTS["preflight"] = recs[1]["fields"]


def test_graceful_shutdown_completes_an_in_flight_request(deploy_lab, tls_material, fresh_audit):
    p = _start(deploy_lab, tls_material)
    assert wait_port(deploy_lab["port"], p), _stop(p)[1]
    body = json.dumps({"tenant": "t-alpha", "username": "forensic", "password": "wrong-password-xxxxxxxx"}).encode()
    ctx = ssl.create_default_context(cafile=tls_material["ca"])
    raw = socket.create_connection(("127.0.0.1", deploy_lab["port"]), timeout=15)
    s = ctx.wrap_socket(raw, server_hostname="127.0.0.1")
    s.sendall(b"POST /api/v1/auth/login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
              + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body[:10])
    time.sleep(0.5)
    t0 = time.monotonic()
    p.send_signal(signal.SIGTERM)
    time.sleep(1.0)
    # New connections are refused while the in-flight request drains.
    refused = False
    try:
        socket.create_connection(("127.0.0.1", deploy_lab["port"]), timeout=1).close()
    except OSError:
        refused = True
    s.sendall(body[10:])
    resp = b""
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break
        resp += chunk
    s.close()
    rc, out = _stop(p)
    elapsed = time.monotonic() - t0
    status = int(resp.split()[1]) if resp else None
    assert status == 401, resp[:200]
    assert rc == 0 and refused and elapsed < 15, out
    assert audit_records(fresh_audit)[-1]["fields"]["reason"] == "SIGNAL:SIGTERM"
    RESULTS["graceful_shutdown"] = {"in_flight_status": status, "new_connection_refused_during_drain": refused,
                                    "exit_code": rc, "seconds_from_sigterm_to_exit": round(elapsed, 2)}


def test_mutual_tls_listener(deploy_lab, tls_material, fresh_audit):
    p = _start(deploy_lab, tls_material, "--tls-client-ca", tls_material["client-ca"])
    try:
        assert wait_port(deploy_lab["port"], p), _stop(p)[1]
        with pytest.raises((ssl.SSLError, ConnectionResetError, OSError, IndexError, ValueError)):
            https_get(deploy_lab["port"], "/health/live", tls_material["ca"])
        st, _ = https_get(deploy_lab["port"], "/health/live", tls_material["ca"], cert=tls_material["client"],
                          key=tls_material["client_key"])
        assert st == 200
    finally:
        rc, _ = _stop(p)
    assert rc == 0
    RESULTS["mutual_tls_product"] = {"without_client_cert": "refused", "with_client_cert": 200}


def _refusal(lab, tls, fresh_audit, *extra, env=None, **kw):
    p = _start(lab, tls, *extra, env=env, **kw)
    rc, out = _stop(p, timeout=60, term=False)
    recs = audit_records(fresh_audit) if os.path.exists(fresh_audit) else []
    return rc, out, recs


def test_startup_refusals_fail_closed(deploy_lab, tls_material, fresh_audit, tmp_path):
    res = {}
    # 1. env file readable by others
    bad_env = Path(deploy_lab["env_file"]).with_name("open.env")
    shutil.copy(deploy_lab["env_file"], bad_env)
    os.chmod(bad_env, 0o644)
    rc, out, recs = _refusal(deploy_lab, tls_material, fresh_audit, env_file=str(bad_env))
    assert rc == 78 and "PF-FS-01" in recs[-1]["fields"]["failed"], out
    res["env_file_0644"] = recs[-1]["fields"]
    os.remove(bad_env)
    os.remove(fresh_audit)
    # 2. data directory opened to group/other
    data = deploy_lab["data"]
    os.chmod(data, 0o755)
    try:
        rc, out, recs = _refusal(deploy_lab, tls_material, fresh_audit)
    finally:
        os.chmod(data, 0o700)
    assert rc == 78 and "PF-FS-02" in recs[-1]["fields"]["failed"], out
    res["data_dir_0755"] = recs[-1]["fields"]
    os.remove(fresh_audit)
    # 3. TLS private key readable by others
    key = tmp_path / "server.key"
    shutil.copy(tls_material["server_key"], key)
    os.chmod(key, 0o644)
    tls_bad = dict(tls_material, server_key=str(key))
    rc, out, recs = _refusal(deploy_lab, tls_bad, fresh_audit)
    assert rc == 78 and recs[-1]["event"] == "REFUSED" and "TLS_KEY_MODE_TOO_OPEN" in recs[-1]["fields"]["reason"]
    res["tls_key_0644"] = recs[-1]["fields"]
    os.remove(fresh_audit)
    # 4. secret inherited through the process environment
    env = clean_env(VT_DEPLOY_PG_WAIVER=WAIVER, VERITRACE_DB_APP_PASSWORD=deploy_lab["secrets"][
        "VERITRACE_DB_APP_PASSWORD"])
    rc, out, recs = _refusal(deploy_lab, tls_material, fresh_audit, env=env)
    assert rc == 78 and "PF-SEC-02" in recs[-1]["fields"]["failed"], out
    assert deploy_lab["secrets"]["VERITRACE_DB_APP_PASSWORD"] not in Path(fresh_audit).read_text()
    res["secret_in_environment"] = recs[-1]["fields"]
    os.remove(fresh_audit)
    # 5. root start without a service account
    cmd = [c for c in launcher_cmd(deploy_lab, tls_material)]
    i = cmd.index("--user")
    del cmd[i:i + 2]
    cp = subprocess.run(cmd, env=clean_env(VT_DEPLOY_PG_WAIVER=WAIVER), capture_output=True, timeout=60)
    assert cp.returncode == 77 and b"PRIVDROP_REQUIRED" in cp.stderr
    res["root_without_user"] = {"exit_code": 77, "stderr": cp.stderr.decode().strip()[:200]}
    # 6. non-loopback bind is rejected by the product's own validator (audited as SETTINGS_INVALID)
    env = clean_env(VT_DEPLOY_PG_WAIVER=WAIVER, VERITRACE_BIND_HOST="0.0.0.0")
    rc, out, recs = _refusal(deploy_lab, tls_material, fresh_audit, env=env)
    assert rc == 78 and recs[-1]["fields"]["reason"] == "SETTINGS_INVALID"
    res["non_loopback_bind"] = recs[-1]["fields"]
    RESULTS["refusals"] = res


def test_zz_record():
    record("launcher_runtime.json", RESULTS)
