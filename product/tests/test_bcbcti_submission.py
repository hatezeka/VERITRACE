"""BCBCTI product submission (CAP-17-01): prepare -> approve -> dispatch once -> track -> reconcile.

Reproduced on the submission tag c4bc920 and on ce8298d (Cloud web, 2026-12-11):

* the product had no submission path at all. The only genuine BCBCTI submission (P04.02.02) was made by a
  laboratory script, outside the product's authorization, audit and tenant boundary;
* ``vt.cti_share`` existed but was never written by the product, and its CHECK forbade any external write;
* ``VERITRACE_BCBCTI_COLLECTIONS`` could not be set from the environment (a list field given a string fails
  validation), so the running product could not be configured with a BCBCTI collection profile at all.

Rules kept: TLP:CLEAR ACTIVE versions only (TLP:RED never); a distinct approver; writes stay disabled unless the
configuration records an explicit write authorization; the dispatch is executed by a service role, never by the
requester or the approver; at most one POST per intent, enforced in the database (a timeout is never resent);
a status success is never VERIFIED (that still needs M12 Registry and chain verification).

TEST DOUBLE notice: the upstream below is a labelled loopback TEST DOUBLE serving the TAXII 2.1 shapes recorded
in P04.02.02 (POST 202 StatusResource, status polling, manifest with x_bcbcti_* extensions). Every outcome
against it is SIMULATED.
"""

from __future__ import annotations

import json
import socket
import threading
import time
import uuid
from urllib.parse import quote

import pytest
import uvicorn

from conftest import make_settings
from test_http import PW, call, token
from veritrace import cli
from veritrace.api import create_app

TAXII = "application/taxii+json;version=2.1"
MEDIA = {"Content-Type": "application/taxii+json; version=2.1"}
AUTH = "TEST DOUBLE fixture authorization (pytest; no genuine write)"
UPCOL = "shared-intel"


from bcbcti_double import WriteDouble  # noqa: E402  (product/lab, TEST DOUBLE)


def _app(lab_env, double, **over):
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    settings = make_settings(lab_env, double, bind_port=port, **over)
    server = uvicorn.Server(uvicorn.Config(create_app(settings), host="127.0.0.1", port=port, log_config=None))
    threading.Thread(target=server.run, daemon=True).start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(.05)
    return server, f"http://127.0.0.1:{port}"


@pytest.fixture(scope="module")
def upstream():
    up = WriteDouble()
    url = up.serve()
    yield up, url
    up.httpd.shutdown()


@pytest.fixture(scope="module")
def enabled(lab_env, double, upstream):
    up, url = upstream
    server, base = _app(lab_env, double, bcbcti_base_url=url, bcbcti_upstream_kind="TEST_DOUBLE",
                        bcbcti_collections=[UPCOL], bcbcti_write_enabled=True, bcbcti_write_authorization=AUTH,
                        bcbcti_timeout_seconds=1.0)
    yield {"base": base, "up": up}
    server.should_exit = True


@pytest.fixture(scope="module")
def disabled(lab_env, double, upstream):
    up, url = upstream
    server, base = _app(lab_env, double, bcbcti_base_url=url, bcbcti_upstream_kind="TEST_DOUBLE",
                        bcbcti_collections=[UPCOL])
    yield {"base": base, "up": up}
    server.should_exit = True


def _setup(lab_env, base, classification="TLP:CLEAR", activate=True, tenant="t-alpha"):
    tid = lab_env["creds"][tenant]["tenant_id"]
    sfx = uuid.uuid4().hex[:8]
    tok = {}
    for k, role in (("cti", "ACT-CTI"), ("custodian", "ACT-CUSTODIAN"), ("worker", "ACT-WORKER"),
                    ("analyst", "ACT-ANALYST")):
        name = f"sub-{k}-{sfx}"
        cli.create_principal(lab_env["owner"], tid, name, name, [role], PW.format(t=tenant, u=name))
        tok[k] = token(base, tenant, name)
    col, src = f"sub-col-{sfx}", f"sub-src-{sfx}"
    assert call(base, "POST", "/api/v1/cti/collections", tok["cti"],
                {"collection_id": col, "name": "Shared", "classification": classification})[0] == 201
    assert call(base, "POST", "/api/v1/cti/sources", tok["cti"],
                {"source_id": src, "name": "Feed", "reliability": "UNKNOWN", "basis": "Fixture"})[0] == 201
    v = "2026-12-01T00:00:00.000Z"
    stix = {"type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.uuid4()}", "created": v,
            "modified": v, "name": "Synthetic reserved domain", "pattern": f"[domain-name:value = '{sfx}.invalid']",
            "pattern_type": "stix", "valid_from": v}
    route = f"/api/v1/cti/collections/{col}/objects?source_id={src}&assertion_kind=REPORTED_INDICATOR"
    status, body, _ = call(base, "POST", route, tok["cti"], json.dumps({"objects": [stix]}).encode(), MEDIA)
    assert status == 200, body
    key = json.loads(body)["data"]["items"][0]["key"]
    obj = f"/api/v1/cti/objects/{quote(key, safe='')}"
    if activate:
        rev = json.loads(call(base, "GET", obj, tok["custodian"])[1])["data"]["revision"]
        status, body, _ = call(base, "POST", obj + "/actions/activate", tok["custodian"],
                               {"expected_revision": rev, "policy_ref": "lab-cti-policy-1", "reason": "Reviewed"})
        assert status == 200, body
    return {"tok": tok, "key": key, "obj": obj, "stix": stix, "col": col, "tenant_id": tid}


def _clone(lab_env, base, f, who):
    """A fresh ACTIVE CLEAR version received by ``who`` in ``f``'s tenant (so ``who`` is its requester)."""
    sfx = uuid.uuid4().hex[:8]
    col, src = f"sub-col-{sfx}", f"sub-src-{sfx}"
    assert call(base, "POST", "/api/v1/cti/collections", f["tok"][who],
                {"collection_id": col, "name": "Shared", "classification": "TLP:CLEAR"})[0] == 201
    assert call(base, "POST", "/api/v1/cti/sources", f["tok"][who],
                {"source_id": src, "name": "Feed", "reliability": "UNKNOWN", "basis": "Fixture"})[0] == 201
    stix = {**f["stix"], "id": f"indicator--{uuid.uuid4()}"}
    route = f"/api/v1/cti/collections/{col}/objects?source_id={src}&assertion_kind=REPORTED_INDICATOR"
    status, body, _ = call(base, "POST", route, f["tok"][who], json.dumps({"objects": [stix]}).encode(), MEDIA)
    key = json.loads(body)["data"]["items"][0]["key"]
    obj = f"/api/v1/cti/objects/{quote(key, safe='')}"
    rev = json.loads(call(base, "GET", obj, f["tok"]["custodian"])[1])["data"]["revision"]
    assert call(base, "POST", obj + "/actions/activate", f["tok"]["custodian"],
                {"expected_revision": rev, "policy_ref": "lab-cti-policy-1", "reason": "Reviewed"})[0] == 200
    return {**f, "obj": obj, "key": key, "stix": stix, "col": col}


def _prepare(base, f, who="cti", collection=UPCOL):
    return call(base, "POST", f["obj"] + "/bcbcti-submissions", f["tok"][who], {"upstream_collection": collection})


def _data(resp):
    return json.loads(resp)["data"]


def _approve(base, f, sub, who="custodian"):
    return call(base, "POST", f"/api/v1/bcbcti/submissions/{sub['intent_id']}/approval", f["tok"][who],
                {"reason": "Reviewed CLEAR synthetic indicator", "expected_revision": sub["revision"]})


def _dispatch(base, f, sub, who="worker"):
    return call(base, "POST", f"/api/v1/bcbcti/submissions/{sub['intent_id']}/dispatch", f["tok"][who], {})


# ---------------------------------------------------------------------------------------------- configuration
def test_bcbcti_collections_can_be_configured_from_the_environment():
    from veritrace.config import load_settings

    env = {"VERITRACE_DB_APP_PASSWORD": "a" * 24, "VERITRACE_DB_OWNER_PASSWORD": "b" * 24,
           "VERITRACE_DATA_DIR": "/tmp", "VERITRACE_BCBCTI_BASE_URL": "http://127.0.0.1:18080",
           "VERITRACE_BCBCTI_COLLECTIONS": "1e9a75e0-0a6b-412f-a445-fb050f3523b7, second"}
    assert load_settings(env).bcbcti_collections == ["1e9a75e0-0a6b-412f-a445-fb050f3523b7", "second"]


def test_writes_need_a_recorded_authorization_and_a_writable_upstream(lab_env, double):
    with pytest.raises(ValueError):
        make_settings(lab_env, double, bcbcti_base_url="http://127.0.0.1:9", bcbcti_write_enabled=True)
    with pytest.raises(ValueError):
        make_settings(lab_env, double, bcbcti_write_enabled=True, bcbcti_write_authorization=AUTH)
    with pytest.raises(ValueError):
        make_settings(lab_env, double, bcbcti_base_url="http://127.0.0.1:9", bcbcti_write_enabled=True,
                      bcbcti_write_authorization=AUTH, bcbcti_upstream_kind="RECORDED_GENUINE_REPLAY")


# ---------------------------------------------------------------------------------------------- prepare
def test_prepare_freezes_the_exact_clear_active_version(lab_env, enabled):
    base = enabled["base"]
    f = _setup(lab_env, base)
    assert _prepare(base, f, "analyst")[0] in (403, 404)
    status, body, _ = _prepare(base, f)
    assert status == 201, body
    sub = _data(body)
    from veritrace_math import jcs
    frozen = jcs.canonicalize_value({"objects": [f["stix"]]})
    import hashlib
    assert sub["state"] == "PREPARED" and sub["envelope_digest"] == "sha256:" + hashlib.sha256(frozen).hexdigest()
    assert sub["items"] == [{"stix_id": f["stix"]["id"], "version": f["stix"]["modified"], "collection_id": f["col"],
                             "local_class": "ADMISSIBLE", "state": "PREPARED", "reason": None,
                             "object_digest": sub["items"][0]["object_digest"]}]
    assert sub["external_writes"] == 0 and sub["upstream_kind"] == "TEST_DOUBLE"
    again = _data(_prepare(base, f)[1])
    assert again["intent_id"] == sub["intent_id"]          # one intent per exact object version


@pytest.mark.parametrize("classification,reason", [("TLP:AMBER", "TLP_NOT_CLEAR"), ("TLP:RED", "TLP_RED_NEVER_SUBMITTED")])
def test_prepare_blocks_restricted_classifications(lab_env, enabled, classification, reason):
    f = _setup(lab_env, enabled["base"], classification=classification, activate=False)
    status, body, _ = _prepare(enabled["base"], f)
    assert status == 201, body
    sub = _data(body)
    assert (sub["state"], sub["reason"]) == ("BLOCKED", reason) and sub["envelope_digest"] is None


def test_prepare_blocks_inactive_versions_and_unprofiled_collections(lab_env, enabled):
    base = enabled["base"]
    f = _setup(lab_env, base, activate=False)
    sub = _data(_prepare(base, f)[1])
    assert (sub["state"], sub["items"][0]["reason"]) == ("BLOCKED", "LOCAL_STATE_ACCEPTED")
    g = _setup(lab_env, base)
    sub = _data(_prepare(base, g, collection="not-in-profile")[1])
    assert (sub["state"], sub["items"][0]["reason"]) == ("BLOCKED", "COLLECTION_NOT_IN_VERIFIED_PROFILE")


# ---------------------------------------------------------------------------------------------- approve
def test_requester_cannot_approve_and_disabled_writes_block_after_approval(lab_env, disabled):
    base, up = disabled["base"], disabled["up"]
    f = _setup(lab_env, base)
    sub = _data(_prepare(base, f)[1])
    posts = len(up.posts)
    assert _approve(base, f, sub, "cti")[0] in (403, 404)      # the requester holds no approval grant
    # a principal holding both grants still cannot approve its own request (separation of duties)
    name = f"sub-both-{uuid.uuid4().hex[:8]}"
    cli.create_principal(lab_env["owner"], f["tenant_id"], name, name, ["ACT-CTI", "ACT-CUSTODIAN"],
                         PW.format(t="t-alpha", u=name))
    f["tok"]["both"] = token(base, "t-alpha", name)
    own = _data(_prepare(base, _clone(lab_env, base, f, "both"), "both")[1])
    status, body, _ = call(base, "POST", f"/api/v1/bcbcti/submissions/{own['intent_id']}/approval",
                           f["tok"]["both"], {"reason": "self", "expected_revision": own["revision"]})
    assert status == 403 and json.loads(body)["error"]["detail"]["reason"] == "SEPARATION_OF_DUTIES"
    status, body, _ = _approve(base, f, sub)
    assert status == 200, body
    out = _data(body)
    assert (out["state"], out["reason"]) == ("BLOCKED", "GENUINE_WRITE_NOT_AUTHORIZED")
    assert out["approved_by"] and out["external_writes"] == 0
    assert _dispatch(base, f, out)[0] == 409 and len(up.posts) == posts


# ---------------------------------------------------------------------------------------------- dispatch
def test_one_write_of_the_frozen_bytes_then_status_then_reconciliation(lab_env, enabled):
    base, up = enabled["base"], enabled["up"]
    up.mode = "accept"
    f = _setup(lab_env, base)
    sub = _data(_prepare(base, f)[1])
    queued = _data(_approve(base, f, sub)[1])
    assert (queued["state"], queued["write_authorization"]) == ("QUEUED", AUTH)
    posts = len(up.posts)
    for who in ("cti", "custodian", "analyst"):          # requester, approver and readers never execute
        assert _dispatch(base, f, queued, who)[0] in (403, 404)
    status, body, _ = _dispatch(base, f, queued)
    assert status == 200, body
    sent = _data(body)
    assert len(up.posts) == posts + 1
    post = up.posts[-1]
    from veritrace_math import jcs
    assert post["path"] == f"/api/collections/{UPCOL}/objects"
    assert post["body"] == jcs.canonicalize_value({"objects": [f["stix"]]})
    assert post["content_type"] == TAXII and post["accept"] == TAXII
    assert sent["state"] == "STATUS_PENDING" and sent["external_writes"] == 1 and sent["status_id"]
    assert sent["dispatch"]["http_status"] == 202
    assert _dispatch(base, f, sent)[0] == 409 and len(up.posts) == posts + 1      # never resent
    status, body, _ = call(base, "POST", f"/api/v1/bcbcti/submissions/{sub['intent_id']}/status-tracking",
                           f["tok"]["worker"], {})
    assert status == 200, body
    tracked = _data(body)
    assert tracked["state"] == "MANIFEST_PENDING" and tracked["items"][0]["state"] == "MANIFEST_PENDING"
    status, body, _ = call(base, "POST", f["obj"] + "/bcbcti-reconciliation", f["tok"]["cti"],
                           {"upstream_collection": UPCOL})
    rec = _data(body)
    assert rec["binding"]["binding"] == "INDETERMINATE"      # never VERIFIED without M12
    status, body, _ = call(base, "GET", f"/api/v1/bcbcti/submissions/{sub['intent_id']}", f["tok"]["cti"])
    assert status == 200 and _data(body)["state"] == "MANIFEST_PENDING"
    # CAP-17-02 read is granted to ACT-CTI/ACT-AUDITOR; the analyst holds no BCBCTI read grant
    assert call(base, "GET", f"/api/v1/bcbcti/submissions/{sub['intent_id']}", f["tok"]["analyst"])[0] == 404


def test_upstream_reconciliation_cycle_is_pending_not_missing(lab_env, enabled):
    """AUTH-05 (11 December 2026, genuine BCBCTI): after the single 202, BCBCTI's status stayed ``pending`` (with a
    registry receipt id) and its manifest was ``{}`` until its reconciliation pass (Production: every 5 minutes).
    The product then reported the exact version as MISSING / NO_MANIFEST_ENTRY from a "COMPLETE" manifest, a claim
    of absence, although the product's own submission record says the upstream is still processing it."""
    base, up = enabled["base"], enabled["up"]
    f = _setup(lab_env, base)
    sub = _data(_prepare(base, f)[1])
    queued = _data(_approve(base, f, sub)[1])
    up.reconcile_after = 8.0        # longer than one bounded status-tracking call (10 polls x 0.5 s)
    try:
        t0 = time.monotonic()
        sent = _data(_dispatch(base, f, queued)[1])
        assert sent["state"] == "STATUS_PENDING" and sent["external_writes"] == 1
        track = f"/api/v1/bcbcti/submissions/{sub['intent_id']}/status-tracking"
        assert _data(call(base, "POST", track, f["tok"]["worker"], {})[1])["state"] == "STATUS_PENDING"
        rec = _data(call(base, "POST", f["obj"] + "/bcbcti-reconciliation", f["tok"]["cti"],
                         {"upstream_collection": UPCOL})[1])
        assert (rec["binding"]["binding"], rec["binding"]["reason"]) == ("INDETERMINATE",
                                                                         "UPSTREAM_SUBMISSION_PENDING"), rec
        assert rec["binding"]["submission"] == {"intent_id": sub["intent_id"], "state": "STATUS_PENDING"}
        time.sleep(max(0.0, t0 + 8.5 - time.monotonic()))     # the upstream's reconciliation pass
        assert _data(call(base, "POST", track, f["tok"]["worker"], {})[1])["state"] == "MANIFEST_PENDING"
        rec = _data(call(base, "POST", f["obj"] + "/bcbcti-reconciliation", f["tok"]["cti"],
                         {"upstream_collection": UPCOL})[1])
        assert (rec["binding"]["binding"], rec["binding"]["reason"]) == (
            "INDETERMINATE", "OBSERVED_PENDING_M12_REGISTRY_AND_CHAIN_VERIFICATION")
        assert len([p for p in up.posts if p["path"] == f"/api/collections/{UPCOL}/objects"]) >= 1
    finally:
        up.reconcile_after = 0.0


def test_absence_without_a_pending_submission_is_still_missing(lab_env, enabled):
    """The pending exception is narrow: a version never submitted, absent from a complete manifest, stays MISSING."""
    base = enabled["base"]
    f = _setup(lab_env, base)
    rec = _data(call(base, "POST", f["obj"] + "/bcbcti-reconciliation", f["tok"]["cti"],
                     {"upstream_collection": UPCOL})[1])
    assert (rec["binding"]["binding"], rec["binding"]["reason"]) == ("MISSING", "NO_MANIFEST_ENTRY"), rec


def test_timeout_is_ambiguous_and_never_resent(lab_env, enabled):
    base, up = enabled["base"], enabled["up"]
    f = _setup(lab_env, base)
    sub = _data(_prepare(base, f)[1])
    queued = _data(_approve(base, f, sub)[1])
    up.mode = "timeout"
    try:
        posts = len(up.posts)
        out = _data(_dispatch(base, f, queued)[1])
        assert (out["state"], out["reason"]) == ("AMBIGUOUS", "DISPATCH_OUTCOME_UNKNOWN_NO_RESEND")
        assert out["external_writes"] == 1 and out["status_id"] is None
        assert _dispatch(base, f, out)[0] == 409 and len(up.posts) == posts + 1
    finally:
        up.mode = "accept"


def test_upstream_rejection_and_duplicate_are_rejected_not_verified(lab_env, enabled):
    base, up = enabled["base"], enabled["up"]
    for mode, reason in (("reject", "REQUEST_REJECTED_AS_INVALID"), ("duplicate", "DUPLICATE_OBJECT_UPSTREAM")):
        f = _setup(lab_env, base)
        sub = _data(_prepare(base, f)[1])
        queued = _data(_approve(base, f, sub)[1])
        up.mode = mode
        try:
            out = _data(_dispatch(base, f, queued)[1])
        finally:
            up.mode = "accept"
        assert out["state"] == "REJECTED", out
        assert reason in (out["reason"], out["items"][0]["reason"])


def test_tenant_isolation_and_database_write_boundary(lab_env, enabled, services):
    base = enabled["base"]
    f = _setup(lab_env, base)
    sub = _data(_prepare(base, f)[1])
    other = _setup(lab_env, base, tenant="t-bravo")
    assert call(base, "GET", f"/api/v1/bcbcti/submissions/{sub['intent_id']}", other["tok"]["cti"])[0] == 404
    assert call(base, "POST", f"/api/v1/bcbcti/submissions/{sub['intent_id']}/approval", other["tok"]["custodian"],
                {"reason": "x", "expected_revision": sub["revision"]})[0] == 404
    for stmt in ("UPDATE vt.cti_share SET external_writes = 1 WHERE intent_id = $1",                  # no authorization
                 "UPDATE vt.cti_share SET state = 'VERIFIED' WHERE intent_id = $1",
                 "UPDATE vt.cti_share SET state = 'STATUS_PENDING' WHERE intent_id = $1"):
        with pytest.raises(Exception):
            with services.db.tenant_tx(f["tenant_id"]) as t:
                t.run(stmt, sub["intent_id"])
    queued = _data(_approve(base, f, sub)[1])
    _dispatch(base, f, queued)
    for stmt in ("UPDATE vt.cti_share SET external_writes = 2 WHERE intent_id = $1",
                 "UPDATE vt.cti_share SET external_writes = 0 WHERE intent_id = $1",
                 "UPDATE vt.cti_share SET write_authorization = 'other' WHERE intent_id = $1",
                 "UPDATE vt.cti_share SET status_id = 'other' WHERE intent_id = $1"):
        with pytest.raises(Exception):
            with services.db.tenant_tx(f["tenant_id"]) as t:
                t.run(stmt, sub["intent_id"])
