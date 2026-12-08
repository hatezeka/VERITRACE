"""End-to-end over real HTTP: a synthetic collector captures into its spool, survives an intake outage and a
lost receipt, retries with the same identity, and the receiver admits each item exactly once. Also covers the
enrollment, asset and vault routes and transport-level refusals. Routes are mounted on the *unmodified*
product application (``create_app``) the way integration patch MEC06-INT-03 would mount them."""
from __future__ import annotations

import hashlib
import json
import socket
import threading
import time
import urllib.error
import urllib.request
import uuid

import pytest

from conftest import cid, make_settings
from vt_mec06 import envelope as E
from vt_mec06 import manifest as M
from vt_mec06 import spool as SP


@pytest.fixture(scope="module")
def app(mec06_env, double):
    import uvicorn
    from veritrace.api import create_app
    from vt_mec06.http import ROUTES
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    settings = make_settings(mec06_env, double, worker_enabled=True, worker_poll_seconds=0.2, bind_port=port,
                             max_evidence_bytes=1 << 20)
    application = create_app(settings)
    for r in reversed(ROUTES):
        application.router.routes.insert(0, r)
    server = uvicorn.Server(uvicorn.Config(application, host="127.0.0.1", port=port, log_config=None))
    th = threading.Thread(target=server.run, daemon=True)
    th.start()
    for _ in range(200):
        if server.started:
            break
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    th.join(timeout=10)


def call(base, method, path, *, token=None, body=None, raw=None, headers=None, timeout=10):
    h = dict(headers or {})
    if token:
        h["Authorization"] = f"Bearer {token}"
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    if body is not None:
        h["Content-Type"] = "application/json"
    req = urllib.request.Request(base + path, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            content = r.read()
            return r.status, (json.loads(content) if r.headers.get("content-type", "").startswith("application/json")
                              else content), dict(r.headers)
    except urllib.error.HTTPError as e:
        content = e.read()
        try:
            return e.code, json.loads(content), dict(e.headers)
        except ValueError:
            return e.code, content, dict(e.headers)


def login(base, user, slug="t-alpha"):
    st, b, _ = call(base, "POST", "/api/v1/auth/login",
                    body={"tenant": slug, "username": user, "password": f"pw-{slug}-{user}-0123456789"})
    assert st == 200, b
    return b["token"], b["principal"]


def deliver(base, token, spool: SP.Spool, *, now=None):
    """The collector's delivery loop for one pass over due entries (same envelope and bytes on every retry)."""
    out = []
    for e in spool.due(now):
        e = spool.begin(e)
        try:
            st, body, hdr = call(base, "POST", "/api/v1/collectors/submissions", token=token, raw=spool.payload(e),
                                 headers={"X-VT-Envelope": E.b64u(e.canonical), "X-VT-Signature": E.b64u(e.signature),
                                          "Content-Type": "application/octet-stream"})
            res = SP.classify_response(st, body if isinstance(body, dict) else None,
                                       retry_after=hdr.get("retry-after"))
        except (urllib.error.URLError, ConnectionError, socket.timeout) as x:
            st, body, res = None, None, SP.classify_response(None, transport_error=type(x).__name__)
        out.append((e.acquisition_id, st, spool.settle(e, res, receipt=body if isinstance(body, dict) else None)))
    return out


def test_collector_end_to_end_over_http(app, mec06_env, tmp_path, svc):
    tenant_id = str(mec06_env["creds"]["t-alpha"]["tenant_id"])
    cust_tok, _ = login(app, "custodian")
    admin_tok, _ = login(app, "orgadmin")
    col_tok, col = login(app, "collector-01")
    src, st = "src.http." + uuid.uuid4().hex[:8], "st.http"
    assert call(app, "POST", "/api/v1/collectors/sources", token=cust_tok,
                body={"source_id": src, "display_label": "synthetic http source"})[0] == 201
    s, prof, _ = call(app, "POST", "/api/v1/collectors/profiles", token=cust_tok,
                      body={"source_id": src, "stream_id": st, "sequence_semantics": "CONTIGUOUS",
                            "heartbeat_mode": "NONE", "clock_policy": "COLLECTOR_CLAIMED_UNVERIFIED",
                            "max_payload_bytes": 4096, "initial_sequence": 0})
    assert s == 201 and prof["profile"]["policy_status"] == "PD-03_OPEN_LAB_FIXTURE"
    assert call(app, "POST", "/api/v1/collectors/profiles/approve", token=admin_tok,
                body={"source_id": src, "stream_id": st, "profile_version": 1})[0] == 200
    key = E.LabCollectorKey()
    s, enr, _ = call(app, "POST", "/api/v1/collectors/enrollments", token=cust_tok,
                     body={"collector_principal_id": col["principal_id"], "source_id": src, "stream_id": st,
                           "public_key_hex": key.public_key.hex()})
    assert s == 201
    assert call(app, "POST", f"/api/v1/collectors/enrollments/{enr['collector_id']}/1/decision", token=cust_tok,
                body={"decision": "APPROVE"})[0] == 403                 # requester cannot approve
    assert call(app, "POST", f"/api/v1/collectors/enrollments/{enr['collector_id']}/1/decision", token=admin_tok,
                body={"decision": "APPROVE"})[0] == 200

    # ---- collector side: capture a run of 6 synthetic records into the spool (interrupted once)
    spool = SP.Spool(tmp_path / "spool")
    ctx = M.RunContext(tenant_id=tenant_id, collector_id=enr["collector_id"], enrollment_version=1,
                       source_id=src, stream_id=st, profile_version=1, epoch_no=1, key=key)
    items = [M.SourceItem(i, f"synthetic event {i}\n".encode(), "text/plain", sequence=i) for i in range(6)]
    with pytest.raises(InterruptedError):
        M.run_collection(ctx, spool, "http-run", items, planned=6, interrupt_after=3)
    M.run_collection(ctx, spool, "http-run", items, planned=6)

    # ---- intake outage: nothing listens; every attempt is RETRYABLE and keeps identity and bytes
    dead = "http://127.0.0.1:9"
    first = deliver(dead, col_tok, spool)
    assert len(first) == 6 and all(e.state == SP.PENDING and e.last_disposition == SP.RETRYABLE for _, _, e in first)

    # ---- intake back: all six admitted once
    later = SP._now() + __import__("datetime").timedelta(hours=1)
    second = deliver(app, col_tok, spool, now=later)
    assert sorted(st for _, st, _ in second) == [201] * 6
    assert all(e.state == SP.ACCEPTED for _, _, e in second)

    # ---- lost receipt: re-sending an accepted entry returns 200 DUPLICATE with the same evidence
    accepted = spool.get(M.acquisition_id_for("http-run", 0))
    st2, again, _ = call(app, "POST", "/api/v1/collectors/submissions", token=col_tok,
                         raw=b"synthetic event 0\n",
                         headers={"X-VT-Envelope": E.b64u(accepted.canonical),
                                  "X-VT-Signature": E.b64u(accepted.signature)})
    assert st2 == 200 and again["disposition"] == "DUPLICATE"
    assert again["evidence_id"] == accepted.receipt["evidence_id"]

    # ---- the signed collection manifest is itself evidence (sequence 6 in the contiguous stream)
    signed, mentry = M.finish_run(ctx, spool, "http-run", started_at_claimed=None, finished_at_claimed=None,
                                  sequence=6)
    third = deliver(app, col_tok, spool, now=later)
    assert [x[1] for x in third] == [201]
    assert M.verify_collection_manifest(signed, key.public_key)["planned"] == 6

    # ---- receiver state: exactly 7 evidence items for this source, contiguous, no gaps
    s, status, _ = call(app, "GET", f"/api/v1/collectors/streams/{src}/{st}", token=cust_tok)
    assert s == 200 and status["epochs"][0]["high_water"] == 6 and status["epochs"][0]["observed_gaps"] == []
    with svc.db.tenant_tx(tenant_id) as t:
        assert t.one("SELECT count(*) AS n FROM vt.evidence WHERE source_id=$1", src)["n"] == 7

    # ---- vault read over HTTP binds the response to the exact digest
    eid = third[0][2].receipt["evidence_id"]
    tok_f, _ = login(app, "forensic")
    s, content, hdr = call(app, "GET", f"/api/v1/vault/evidence/{eid}/content?purpose=manifest%20review", token=tok_f)
    assert s == 200 and content == signed and hdr["x-evidence-sha256"] == hashlib.sha256(signed).hexdigest()
    assert hdr["x-encryption-status"] == "NOT_APPLIED_PD04_OPEN"
    bravo_tok, _ = login(app, "custodian", "t-bravo")
    assert call(app, "GET", f"/api/v1/vault/evidence/{eid}/content?purpose=probe", token=bravo_tok)[0] == 404
    s, prov, _ = call(app, "GET", f"/api/v1/collectors/provenance/{eid}", token=cust_tok)
    assert s == 200 and prov["collector"]["key_fingerprint"] == key.fingerprint

    # ---- the seal worker processes admitted evidence through the product outbox
    for _ in range(100):
        with svc.db.tenant_tx(tenant_id) as t:
            n = t.one("SELECT count(*) AS n FROM vt.evidence WHERE source_id=$1 AND state='PUBLISHED'", src)["n"]
        if n == 7:
            break
        time.sleep(0.1)
    assert n == 7


def test_transport_refusals(app):
    col_tok, col = login(app, "collector-01")
    assert call(app, "POST", "/api/v1/collectors/submissions", raw=b"x",
                headers={"X-VT-Envelope": "e30", "X-VT-Signature": "AA"})[0] == 401         # no session
    s, b, _ = call(app, "POST", "/api/v1/collectors/submissions", token=col_tok, raw=b"",
                   headers={"X-VT-Envelope": "!!!", "X-VT-Signature": "AA"})
    assert s == 400
    s, b, _ = call(app, "POST", "/api/v1/collectors/submissions", token=col_tok, raw=b"",
                   headers={"X-VT-Envelope": E.b64u(b'{"tenant_id":"x"}'), "X-VT-Signature": E.b64u(b"\0" * 64)})
    assert s == 422
    s, b, _ = call(app, "POST", "/api/v1/collectors/submissions", token=col_tok, raw=b"z" * ((1 << 20) + 1),
                   headers={"X-VT-Envelope": E.b64u(b"{}"), "X-VT-Signature": E.b64u(b"\0" * 64)})
    assert s == 413
    tok_f, _ = login(app, "auditor")
    assert call(app, "POST", "/api/v1/collectors/submissions", token=tok_f, raw=b"",
                headers={"X-VT-Envelope": E.b64u(b"{}"), "X-VT-Signature": E.b64u(b"\0" * 64)})[0] == 403


def test_asset_routes(app):
    admin_tok, _ = login(app, "orgadmin")
    an_tok, _ = login(app, "analyst")
    rk = "rk." + uuid.uuid4().hex
    s, a, _ = call(app, "POST", "/api/v1/assets", token=admin_tok, headers={"Idempotency-Key": rk},
                   body={"asset_type": "HOST", "display_label": "web-01", "owner_ref": "ops"})
    assert s == 201
    assert call(app, "POST", "/api/v1/assets", token=admin_tok, headers={"Idempotency-Key": rk},
                body={"asset_type": "HOST", "display_label": "web-01", "owner_ref": "ops"})[0] == 200
    host = "web" + uuid.uuid4().hex[:6]
    assert call(app, "POST", f"/api/v1/assets/{a['asset_id']}/aliases", token=admin_tok,
                headers={"Idempotency-Key": "rk." + uuid.uuid4().hex},
                body={"kind": "HOSTNAME", "value": host, "valid_from": "2026-01-01T00:00:00+00:00"})[0] == 201
    s, r, _ = call(app, "GET", f"/api/v1/assets/resolve?kind=HOSTNAME&value={host}&at=2026-12-01T00:00:00%2B00:00",
                   token=an_tok)
    assert s == 200 and r["status"] == "RESOLVED" and r["asset_id"] == a["asset_id"]
    assert call(app, "GET", f"/api/v1/assets/resolve?kind=HOSTNAME&value={host}&at=2026-12-01T00:00:00",
                token=an_tok)[0] == 400
