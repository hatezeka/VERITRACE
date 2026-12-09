"""SC-10 general API quota: per-caller token bucket in front of every /api/ route except login."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from contextlib import ExitStack
from pathlib import Path

import pytest

from conftest import make_settings
from veritrace.quota import ApiQuota


def test_bucket_allows_burst_then_refills_at_rate(services, lab_env):
    q = ApiQuota(services.db, services.admission, per_minute=60, burst=3)
    k = q.key(f"Bearer {uuid.uuid4()}", None)
    assert [q.take(k) for _ in range(3)] == [0.0, 0.0, 0.0]
    wait = q.take(k)
    assert 0.9 < wait <= 1.0
    root = lab_env["owner"]
    root.execute("BEGIN")
    try:
        root.execute("SET LOCAL ROLE veritrace_definer")
        root.execute("UPDATE vt_adm.request_bucket SET observed_at=clock_timestamp() - interval '1 second' "
                     "WHERE caller_hash=$1", (k,))
        root.execute("COMMIT")
    except BaseException:
        root.execute("ROLLBACK")
        raise
    assert q.take(k) == 0.0
    assert q.take(k) > 0


def test_callers_are_isolated_and_keys_do_not_reveal_tokens(services):
    q = ApiQuota(services.db, services.admission, per_minute=1, burst=1)
    a, b, anon = q.key(f"Bearer {uuid.uuid4()}", None), q.key(f"Bearer {uuid.uuid4()}", None), q.key(None, "192.0.2.6")
    assert len({a, b, anon}) == 3 and len(a) == 32  # a digest, never the token itself
    assert q.take(a) == 0.0 and q.take(a) > 0
    assert q.take(b) == 0.0 and q.take(anon) == 0.0


def test_bucket_table_is_bounded(services, lab_env):
    def count():
        root = lab_env["owner"]
        root.execute("BEGIN")
        try:
            root.execute("SET LOCAL ROLE veritrace_definer")
            return root.execute("SELECT count(*) AS n FROM vt_adm.request_bucket").one()["n"]
        finally:
            root.execute("ROLLBACK")

    cap = count() + 100
    q = ApiQuota(services.db, services.admission, per_minute=1, burst=1, max_keys=cap)
    waits = [q.take(q.key(f"Bearer {uuid.uuid4()}", None)) for _ in range(110)]
    assert count() == cap
    assert waits.count(0) >= 100
    assert waits[-1] > 0


def _call(base, path, token=None, method="GET", body=None):
    h = {"Host": "127.0.0.1"}
    if token:
        h["Authorization"] = "Bearer " + token
    data = None
    if body is not None:
        data, h["Content-Type"] = json.dumps(body).encode(), "application/json"
    req = urllib.request.Request(base + path, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


@pytest.fixture(scope="module")
def quota_app(lab_env, double):
    import uvicorn
    from veritrace.api import create_app
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    settings = make_settings(lab_env, double, bind_port=port, api_quota_per_minute=6, api_quota_burst=5)
    server = uvicorn.Server(uvicorn.Config(create_app(settings), host="127.0.0.1", port=port, log_config=None))
    th = threading.Thread(target=server.run, daemon=True)
    th.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    th.join(timeout=10)


def _login(base, lab_env, user):
    creds = lab_env["creds"]["t-alpha"]
    st, _, body = _call(base, "/api/v1/auth/login", method="POST",
                        body={"tenant": "t-alpha", "username": user, "password": f"pw-t-alpha-{user}-0123456789"})
    assert st == 200, (st, body, creds.keys())
    return json.loads(body)["token"]


def test_quota_limits_one_caller_without_affecting_others(quota_app, lab_env):
    a, b = _login(quota_app, lab_env, "auditor"), _login(quota_app, lab_env, "custodian")
    statuses = [_call(quota_app, "/api/v1/auth/me", a)[0] for _ in range(5)]
    assert statuses == [200] * 5
    st, headers, body = _call(quota_app, "/api/v1/auth/me", a)
    assert st == 429
    assert int(headers["retry-after"]) >= 1
    assert json.loads(body)["error"]["detail"]["reason"] == "API_QUOTA_EXCEEDED"
    assert _call(quota_app, "/api/v1/auth/me", b)[0] == 200          # another session is unaffected
    assert _call(quota_app, "/health/ready")[0] == 200               # health is never limited
    assert _call(quota_app, "/api/v1/auth/login", method="POST",     # login keeps its own throttle
                 body={"tenant": "t-alpha", "username": "nobody", "password": "x" * 12})[0] == 401


def test_two_independent_api_processes_share_caller_quota(lab_env, double):
    child = """
import json
import socket
import sys
import uvicorn
from veritrace.api import create_app
from veritrace.config import Settings
payload = json.load(sys.stdin)
listener = socket.socket(fileno=int(sys.argv[1]))
app = create_app(Settings(**payload))
uvicorn.Server(uvicorn.Config(app, log_config=None)).run(sockets=[listener])
"""
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"))

    def stop(proc):
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)

    with ExitStack() as stack:
        urls = []
        for _ in range(2):
            listener = stack.enter_context(socket.socket())
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
            settings = make_settings(lab_env, double, bind_port=port, api_quota_per_minute=6, api_quota_burst=3)
            payload = settings.model_dump()
            payload = {key: value.get_secret_value() if hasattr(value, "get_secret_value") else value
                       for key, value in payload.items()}
            proc = subprocess.Popen([sys.executable, "-B", "-c", child, str(listener.fileno())],
                                    stdin=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, pass_fds=(listener.fileno(),), text=True, env=env)
            stack.callback(stop, proc)
            with proc.stdin:
                json.dump(payload, proc.stdin, default=str)
            address = f"http://127.0.0.1:{port}"
            for _ in range(100):
                try:
                    if _call(address, "/health/ready")[0] == 200:
                        break
                except OSError:
                    pass
                assert proc.poll() is None
                time.sleep(0.05)
            else:
                pytest.fail("independent API process did not become ready")
            urls.append(address)
        token = _login(urls[0], lab_env, "auditor")
        assert [_call(urls[i % 2], "/api/v1/auth/me", token)[0] for i in range(3)] == [200] * 3
        assert [_call(url, "/api/v1/auth/me", token)[0] for url in urls] == [429, 429]
        other = _login(urls[1], lab_env, "custodian")
        assert _call(urls[0], "/api/v1/auth/me", other)[0] == 200
