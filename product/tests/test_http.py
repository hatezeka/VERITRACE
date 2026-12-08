"""HTTP-layer controls against a real uvicorn server (worker enabled, TEST DOUBLE upstream)."""

from __future__ import annotations

import hashlib
import json
import time
import urllib.error
import urllib.request
import uuid

PW = "pw-{t}-{u}-0123456789"


def call(base, method, path, token=None, body=None, headers=None, host="127.0.0.1"):
    h = {"Host": host}
    h.update(headers or {})
    if token:
        h["Authorization"] = "Bearer " + token
    if body is not None and not isinstance(body, bytes):
        body, h["Content-Type"] = json.dumps(body).encode(), "application/json"
    req = urllib.request.Request(base + path, data=body, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read(), {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as e:
        return e.code, e.read(), {k.lower(): v for k, v in e.headers.items()}


def token(base, tenant, user):
    st, body, _ = call(base, "POST", "/api/v1/auth/login", body={"tenant": tenant, "username": user,
                                                                 "password": PW.format(t=tenant, u=user)})
    assert st == 200, body
    return json.loads(body)["token"]


def test_host_header_enforced(http_app):
    st, body, _ = call(http_app["base"], "GET", "/health/live", host="evil.example")
    assert st == 421 and json.loads(body)["error"]["code"] == "BAD_HOST"


def test_security_headers_and_no_store(http_app):
    st, _, h = call(http_app["base"], "GET", "/api/v1/auth/me")
    assert st == 401 and h.get("www-authenticate") == "Bearer"
    for k in ("x-content-type-options", "content-security-policy", "x-frame-options", "referrer-policy",
              "x-correlation-id"):
        assert k in h
    assert h["cache-control"] == "no-store"


def test_every_product_route_requires_authentication(http_app):
    fake = str(uuid.uuid4())
    for method, path in [("GET", "/api/v1/evidence"), ("POST", "/api/v1/evidence"), ("GET", f"/api/v1/evidence/{fake}"),
                         ("GET", f"/api/v1/evidence/{fake}/content"), ("POST", f"/api/v1/evidence/{fake}/commitments"),
                         ("POST", f"/api/v1/evidence/{fake}/packages"), ("GET", "/api/v1/registry/intents"),
                         ("GET", f"/api/v1/packages/{fake}/download"), ("POST", f"/api/v1/packages/{fake}/verify"),
                         ("GET", "/api/v1/audit"), ("GET", "/api/v1/users"), ("GET", "/api/v1/system/health"),
                         ("GET", "/api/v1/batches")]:
        st, _, _ = call(http_app["base"], method, path, body=b"" if method == "POST" else None)
        assert st == 401, (method, path, st)


def test_bounds_and_uniform_not_found(http_app):
    base = http_app["base"]
    tok = token(base, "t-alpha", "forensic")
    st, body, _ = call(base, "POST", "/api/v1/evidence?source_id=s1&media_type=text/plain", tok, b"x" * 5000,
                       {"Idempotency-Key": "oversize-0001"})
    assert st == 413 and json.loads(body)["error"]["detail"]["max_bytes"] == 4096
    st, _, _ = call(base, "POST", "/api/v1/evidence?source_id=s1", tok, b"x", {"Idempotency-Key": "bad"})
    assert st == 400
    st, a, _ = call(base, "GET", f"/api/v1/evidence/{uuid.uuid4()}", tok)
    st2, b, _ = call(base, "GET", "/api/v1/evidence/not-a-uuid", tok)
    assert st == st2 == 404
    assert json.loads(a)["error"]["code"] == json.loads(b)["error"]["code"] == "NOT_FOUND"


def test_login_failures_are_uniform(http_app):
    base = http_app["base"]
    r1 = call(base, "POST", "/api/v1/auth/login", body={"tenant": "t-bravo", "username": "orgadmin", "password": "x" * 12})
    r2 = call(base, "POST", "/api/v1/auth/login", body={"tenant": "t-bravo", "username": "ghost", "password": "x" * 12})
    r3 = call(base, "POST", "/api/v1/auth/login", body={"tenant": "ghost", "username": "ghost", "password": "x" * 12})
    assert r1[0] == r2[0] == r3[0] == 401
    msgs = {json.loads(r[1])["error"]["message"] for r in (r1, r2, r3)}
    assert len(msgs) == 1


def test_full_api_flow_with_producer_hosted_verification(http_app):
    base = http_app["base"]
    f, c, o = token(base, "t-alpha", "forensic"), token(base, "t-alpha", "custodian"), token(base, "t-alpha", "orgadmin")
    data = f"http flow {uuid.uuid4()}".encode()
    st, body, _ = call(base, "POST", "/api/v1/evidence?source_id=s2&media_type=text/plain", f, data,
                       {"Idempotency-Key": f"k-{uuid.uuid4().hex[:12]}"})
    assert st == 201
    eid = json.loads(body)["evidence_id"]
    for _ in range(60):
        if json.loads(call(base, "GET", f"/api/v1/evidence/{eid}", c)[1])["state"] == "PUBLISHED":
            break
        time.sleep(0.25)
    st, body, _ = call(base, "POST", f"/api/v1/evidence/{eid}/commitments", c)
    iid = json.loads(body)["intent_id"]
    for _ in range(80):
        if json.loads(call(base, "GET", f"/api/v1/registry/intents/{iid}", c)[1])["state"] == "VERIFIED":
            break
        time.sleep(0.25)
    pid = json.loads(call(base, "POST", f"/api/v1/evidence/{eid}/packages", c)[1])["package_id"]
    assert call(base, "POST", f"/api/v1/packages/{pid}/approve", o)[0] == 200
    st, zipdata, h = call(base, "GET", f"/api/v1/packages/{pid}/download", c)
    assert st == 200 and h["x-content-sha256"] == hashlib.sha256(zipdata).hexdigest()
    st, body, _ = call(base, "POST", f"/api/v1/packages/{pid}/verify", c)
    v = json.loads(body)
    assert st == 200 and v["disposition"] == "VERIFIED_SIMULATED" and v["exit_code"] == 4
    assert v["genuine_anchoring"] is False and v["profile"] == "simulated-anchor"
    assert v["host_kind"] == "PRODUCER_HOSTED_DIAGNOSTIC"
    assert v["report"]["package"] == {"sha256": hashlib.sha256(zipdata).hexdigest()}
    assert b"vt-verify-" not in body
    trust_path = http_app["trust"]
    original_trust = trust_path.read_bytes()
    assert v["report"]["trust_configuration_sha256"] == hashlib.sha256(original_trust).hexdigest()
    try:
        trust = json.loads(original_trust)
        for key in trust["signing_keys"]:
            key["tenant_scope"] = [str(uuid.uuid4())]
        trust_path.write_text(json.dumps(trust))
        st, body, _ = call(base, "POST", f"/api/v1/packages/{pid}/verify", c)
        scoped = json.loads(body)
        assert st == 200 and scoped["disposition"] == "FAILED" and scoped["exit_code"] == 1
        assert any(check["reason"] == "KEY_OUT_OF_SCOPE" for check in scoped["report"]["checks"])

        trust_path.write_text("{}")
        st, body, _ = call(base, "POST", f"/api/v1/packages/{pid}/verify", c)
        failed = json.loads(body)
        assert st == 200 and failed["state"] == "FAILED" and failed["exit_code"] == 3
        assert failed["report"] == {"error": "verifier produced no structured report", "checks": []}
    finally:
        trust_path.write_bytes(original_trust)
    st, body, _ = call(base, "GET", "/api/v1/audit", token(base, "t-alpha", "auditor"))
    assert st == 200 and json.loads(body)["chain"]["valid"]


def test_readiness_reports_network_trust_pins_without_learning_them(http_app):
    """MEC04: genesis/runtime/creation pins come from provisioning; readiness compares, never adopts."""
    st, body, _ = call(http_app["base"], "GET", "/health/ready")
    assert st == 200
    trust = json.loads(body)["dependencies"]["chain_trust"]
    assert trust["status"] == "PINNED" and all(trust["pins"].values())
    assert trust["genesis_observed"] == "MATCHES_PIN"
    assert trust["confirmation_policy"] == "LAB_ANVIL_INCLUSION" and "not production finality" in trust["policy_scope"]
