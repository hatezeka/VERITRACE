"""SC-10 general API quota: per-caller token bucket in front of every /api/ route except login."""

from __future__ import annotations

import json
import socket
import threading
import time
import urllib.error
import urllib.request

import pytest

from conftest import make_settings
from veritrace.quota import ApiQuota


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def test_bucket_allows_burst_then_refills_at_rate():
    c = Clock()
    q = ApiQuota(per_minute=60, burst=3, clock=c)
    k = q.key("Bearer abc", None)
    assert [q.take(k) for _ in range(3)] == [0.0, 0.0, 0.0]
    wait = q.take(k)
    assert 0.9 < wait <= 1.0
    c.t += 1.0
    assert q.take(k) == 0.0
    assert q.take(k) > 0


def test_callers_are_isolated_and_keys_do_not_reveal_tokens():
    q = ApiQuota(per_minute=60, burst=1, clock=Clock())
    a, b, anon = q.key("Bearer A", "127.0.0.1"), q.key("Bearer B", "127.0.0.1"), q.key(None, "127.0.0.1")
    assert len({a, b, anon}) == 3 and len(a) == 32  # a digest, never the token itself
    assert q.take(a) == 0.0 and q.take(a) > 0
    assert q.take(b) == 0.0 and q.take(anon) == 0.0


def test_bucket_table_is_bounded():
    q = ApiQuota(per_minute=60, burst=1, max_keys=100, clock=Clock())
    for i in range(1000):
        q.take(q.key(f"Bearer {i}", None))
    assert len(q) == 100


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
