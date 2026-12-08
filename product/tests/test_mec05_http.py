"""MEC05 HTTP contracts: authentication, canonical authorization, tenant isolation, revocation, idempotency,
validation and bounded audit projection over the real uvicorn server and PostgreSQL."""

from __future__ import annotations

import json
import time
import uuid

import pytest

from test_http import call, token
from test_mec05_provenance import _edge, _nodes
from test_workflow_services import login


def _ev(base, tok, data=None):
    data = data or f"http mec05 {uuid.uuid4()}".encode()
    st, body, _ = call(base, "POST", "/api/v1/evidence?source_id=lab-host&media_type=text/plain", tok, data,
                       {"Idempotency-Key": uuid.uuid4().hex[:16], "Content-Type": "text/plain"})
    assert st in (200, 201), body
    eid = json.loads(body)["evidence_id"]
    for _ in range(100):
        st, b, _ = call(base, "GET", f"/api/v1/evidence/{eid}", tok)
        if json.loads(b).get("state") == "PUBLISHED":
            break
        time.sleep(0.1)
    return eid


def _j(r):
    st, body, h = r
    return st, (json.loads(body) if body else None)


@pytest.fixture(scope="module")
def toks(http_app):
    base = http_app["base"]
    return {u: token(base, "t-alpha", u) for u in ("forensic", "forensic-2", "custodian", "custodian-2", "auditor",
                                                   "orgadmin")} | {"bravo": token(base, "t-bravo", "forensic")}


def test_unauthenticated_requests_are_refused(http_app):
    base = http_app["base"]
    for m, path in (("GET", "/api/v1/forensics/examinations"), ("POST", "/api/v1/provenance/edges"),
                    ("GET", f"/api/v1/evidence/{uuid.uuid4()}/custody"), ("GET", "/api/v1/custody/actions")):
        assert call(base, m, path, None, body={} if m == "POST" else None)[0] == 401


def test_package_self_approval_http_denial_is_durable_without_disclosure(http_app, toks):
    base = http_app["base"]
    custodian = toks["custodian"]
    eid = _ev(base, toks["forensic"])
    status, package = _j(call(base, "POST", f"/api/v1/evidence/{eid}/packages", custodian))
    assert status == 201
    pid = package["package_id"]
    denied = _j(call(base, "POST", f"/api/v1/packages/{pid}/approve", custodian))
    missing = _j(call(base, "POST", f"/api/v1/packages/{uuid.uuid4()}/approve", custodian))
    assert denied[0] == missing[0] == 404
    assert denied[1]["error"]["code"] == missing[1]["error"]["code"] == "NOT_FOUND"
    assert _j(call(base, "GET", f"/api/v1/packages/{pid}", custodian))[1]["state"] == "APPROVAL_PENDING"
    status, audit = _j(call(base, "GET", "/api/v1/audit", toks["auditor"]))
    assert status == 200 and audit["chain"]["valid"]
    events = [r for r in audit["items"] if r["resource_id"] == pid and r["action"] == "package.approve"]
    assert [(r["outcome"], r["detail"]["reason"]) for r in events] == [("DENIED", "SELF_APPROVAL")]


def test_authenticated_package_approval_refusals_are_audited_without_disclosing_scope(http_app, toks):
    base = http_app["base"]
    eid = _ev(base, toks["forensic"])
    status, package = _j(call(base, "POST", f"/api/v1/evidence/{eid}/packages", toks["custodian"]))
    assert status == 201
    package_id = package["package_id"]
    missing_id = str(uuid.uuid4())
    route = f"/api/v1/packages/{package_id}/approve"
    calls = [
        (route, toks["forensic"], 404, "ROLE_DENIED", None),
        (f"/api/v1/packages/{missing_id}/approve", toks["forensic"], 404, "ROLE_DENIED", None),
        (f"/api/v1/packages/{missing_id}/approve", toks["orgadmin"], 404, "NOT_VISIBLE", None),
    ]
    assert call(base, "POST", route, toks["orgadmin"])[0] == 200
    calls.append((route, toks["orgadmin"], 409, "STATE_NOT_READY", package_id))
    expected = {}
    for path, bearer, want_status, reason, resource_id in calls:
        correlation_id = str(uuid.uuid4())
        status, body = _j(call(base, "POST", path, bearer, headers={"X-Correlation-ID": correlation_id}))
        assert status == want_status
        assert body["error"]["code"] == ("NOT_FOUND" if status == 404 else "STATE_NOT_READY")
        expected[correlation_id] = ("DENIED", reason, resource_id)
    status, audit = _j(call(base, "GET", "/api/v1/audit?action=package.approve", toks["auditor"]))
    assert status == 200 and audit["chain"]["valid"]
    observed = {row["correlation_id"]: (row["outcome"], row["detail"]["reason"], row["resource_id"])
                for row in audit["items"] if row["correlation_id"] in expected}
    assert observed == expected


@pytest.mark.parametrize("body,reason", [
    (b'{"kind":"ESTABLISH","reason":"synthetic \\ud800 sample"}', "INVALID_UNICODE"),
    (b'{"kind":"ESTABLISH","reason":"synthetic \xff sample"}', "INVALID_UTF8"),
    (b'{"kind":"ESTABLISH","reason":"synthetic sample","reason":"ambiguous sample"}', "DUPLICATE_KEY"),
    (b'{"kind":"ESTABLISH","reason":"synthetic sample","extra":NaN}', "NON_FINITE_NUMBER"),
    (b'{"kind":"ESTABLISH","reason":"synthetic sample","extra":1e1000}', "NON_FINITE_NUMBER"),
    (b'{"kind":"ESTABLISH","reason":"synthetic sample","extra":' + b"[" * 33 + b"]" * 33 + b"}", "TOO_DEEP"),
])
def test_custody_rejects_unsupported_json_before_persistence(http_app, toks, body, reason):
    base = http_app["base"]
    eid = _ev(base, toks["forensic"])
    route = f"/api/v1/evidence/{eid}/custody"
    custodian = toks["custodian"]
    before = _j(call(base, "GET", route, custodian))
    status, reply = _j(call(base, "POST", route, custodian, body, {
        "Idempotency-Key": uuid.uuid4().hex, "Content-Type": "application/json",
    }))
    assert status == 400 and reply["error"]["detail"]["reason"] == reason
    assert _j(call(base, "GET", route, custodian)) == before
    status, reply = _j(call(base, "POST", route, custodian,
                            {"kind": "ESTABLISH", "reason": "Synthetic café 🔍 sample"},
                            {"Idempotency-Key": uuid.uuid4().hex}))
    assert status == 201 and reply["state"] == "PROPOSED"


def test_login_rejects_duplicate_identity_before_credential_processing(http_app):
    base = http_app["base"]
    status, reply = _j(call(base, "POST", "/api/v1/auth/login", body=(
        b'{"tenant":"t-alpha","username":"sample-a","username":"sample-b","password":"invalid-placeholder"}'
    ), headers={"Content-Type": "application/json"}))
    assert status == 400 and reply["error"]["detail"]["reason"] == "DUPLICATE_KEY"
    assert "token" not in reply
    assert token(base, "t-alpha", "auditor")


def test_forensic_workflow_over_http(http_app, toks):
    base = http_app["base"]
    f = toks["forensic"]
    eid = _ev(base, f)
    key = uuid.uuid4().hex
    st, ex = _j(call(base, "POST", "/api/v1/forensics/examinations", f, {"title": "HTTP", "purpose": "contract"},
                     {"Idempotency-Key": key}))
    assert st == 201 and ex["api_version"] == "mec05.v1" and ex["status"] == "PROPOSED"
    st2, ex2 = _j(call(base, "POST", "/api/v1/forensics/examinations", f, {"title": "HTTP", "purpose": "contract"},
                       {"Idempotency-Key": key}))
    assert st2 == 200 and ex2["examination_id"] == ex["examination_id"]
    assert call(base, "POST", "/api/v1/forensics/examinations", f, {"title": "HTTP", "purpose": "x"})[0] == 400
    xid = ex["examination_id"]
    assert _j(call(base, "POST", f"/api/v1/forensics/examinations/{xid}/evidence", f, {"evidence_id": eid}))[0] == 200
    st, d = _j(call(base, "POST", f"/api/v1/forensics/examinations/{xid}/transitions", f,
                    {"to_status": "RUNNING", "expected_revision": 1}))
    assert st == 200 and d["status"] == "RUNNING"
    st, run = _j(call(base, "POST", f"/api/v1/forensics/examinations/{xid}/runs", f, {}))
    assert st == 201 and run["observations"][1]["kind"] == "SHA256_VERIFICATION"
    st, fi = _j(call(base, "POST", f"/api/v1/forensics/examinations/{xid}/findings", f,
                     {"statement": "s", "uncertainty": "u", "supporting_refs": [f"evidence:{eid}"]}))
    assert st == 201 and fi["support_status"] == "DECLARED"
    st, tl = _j(call(base, "POST", f"/api/v1/forensics/examinations/{xid}/timeline", f, {}))
    assert st == 201 and tl["published"]
    st, b, h = call(base, "POST", f"/api/v1/forensics/examinations/{xid}/derived?parents=EVIDENCE:{eid}"
                    "&transformation=t&tool_name=x&tool_version=1&purpose=p&media_type=text/plain", f, b"derived")
    assert st == 201
    did = json.loads(b)["derived_id"]
    st, content, h = call(base, "GET", f"/api/v1/forensics/derived/{did}/content", f)
    assert st == 200 and content == b"derived" and h["x-content-sha256"] == json.loads(b)["sha256"]
    # independent reads: auditor sees, unassigned examiner and other tenant do not
    assert _j(call(base, "GET", f"/api/v1/forensics/examinations/{xid}", toks["auditor"]))[0] == 200
    assert call(base, "GET", f"/api/v1/forensics/examinations/{xid}", toks["forensic-2"])[0] == 404
    assert call(base, "GET", f"/api/v1/forensics/examinations/{xid}", toks["bravo"])[0] == 404
    assert call(base, "GET", f"/api/v1/forensics/derived/{did}/content", toks["bravo"])[0] == 404
    # roles without a matrix grant
    assert call(base, "POST", "/api/v1/forensics/examinations", toks["auditor"], {"title": "a", "purpose": "b"},
                {"Idempotency-Key": "k"})[0] == 403
    assert call(base, "GET", "/api/v1/forensics/examinations", toks["orgadmin"])[0] == 403
    assert call(base, "POST", f"/api/v1/forensics/examinations/{xid}/runs", toks["custodian"], {})[0] == 404
    # export and history
    st, ex = _j(call(base, "GET", f"/api/v1/forensics/examinations/{xid}/export", toks["auditor"]))
    assert st == 200 and len(ex["export_sha256"]) == 64
    st, hist = _j(call(base, "GET", f"/api/v1/forensics/examinations/{xid}/history", f))
    assert st == 200 and {"forensic.create", "forensic.run"} <= {h["action"] for h in hist["items"]}


def test_examination_filter_and_last_examiner_refusal_over_http(http_app, toks):
    base, examiner = http_app["base"], toks["forensic"]
    eid = _ev(base, examiner)
    collection = "/api/v1/forensics/examinations"
    exams = []
    for title in ("Matches evidence", "Different scope"):
        status, exam = _j(call(base, "POST", collection, examiner, {"title": title, "purpose": "contract"},
                               {"Idempotency-Key": uuid.uuid4().hex}))
        assert status == 201
        exams.append(exam["examination_id"])
    assert call(base, "POST", f"{collection}/{exams[0]}/evidence", examiner, {"evidence_id": eid})[0] == 200
    filtered = f"{collection}?evidence_id={eid}"
    status, listing = _j(call(base, "GET", filtered, examiner))
    assert status == 200 and listing["evidence_filter"] == eid and listing["limit_reached"] is False
    assert [item["examination_id"] for item in listing["items"]] == [exams[0]]
    assert _j(call(base, "GET", filtered, toks["forensic-2"]))[1]["items"] == []
    assert _j(call(base, "GET", filtered, toks["bravo"]))[1]["items"] == []
    status, refusal = _j(call(base, "POST", f"{collection}/{exams[0]}/assignments", examiner,
                             {"username": "forensic", "revoke": True}))
    assert status == 409 and refusal["error"]["detail"]["reason"] == "LAST_EXAMINER"


def test_custody_and_provenance_over_http(http_app, toks):
    base = http_app["base"]
    eid = _ev(base, toks["forensic"])
    c1, c2, f = toks["custodian"], toks["custodian-2"], toks["forensic"]
    path = f"/api/v1/evidence/{eid}/custody"
    status, summary = _j(call(base, "GET", path + "/summary", toks["auditor"]))
    assert status == 200 and summary["chain_state"] == "UNESTABLISHED" and summary["action_counts"] == {}
    assert call(base, "POST", path, c1, {"kind": "ESTABLISH", "reason": "initial custody over http"})[0] == 400  # key
    st, a = _j(call(base, "POST", path, c1, {"kind": "ESTABLISH", "reason": "initial custody over http"},
                    {"Idempotency-Key": uuid.uuid4().hex}))
    assert st == 201 and a["state"] == "PROPOSED"
    aid = a["action_id"]
    assert call(base, "POST", f"/api/v1/custody/actions/{aid}/decision", c1,
                {"decision": "APPROVED", "reason": "self approval attempt"})[0] == 403
    assert call(base, "POST", f"/api/v1/custody/actions/{aid}/decision", f,
                {"decision": "APPROVED", "reason": "forensic has no approve grant"})[0] == 404
    assert call(base, "POST", f"/api/v1/custody/actions/{aid}/decision", c2,
                {"decision": "APPROVED", "reason": "bad expiry", "valid_until": "2026-01-01"})[0] == 400
    st, d = _j(call(base, "POST", f"/api/v1/custody/actions/{aid}/decision", c2,
                    {"decision": "APPROVED", "reason": "independent approval"}))
    assert st == 200 and d["state"] == "AUTHORIZED"
    st, r = _j(call(base, "POST", f"/api/v1/custody/actions/{aid}/record", c1, {}))
    assert st == 200 and r["state"] == "RECORDED"
    st, tl = _j(call(base, "GET", path, toks["auditor"]))
    assert st == 200 and tl["schema"] == "veritrace.custody-timeline/v1" and tl["recorded_chain"] == [aid]
    st, summary = _j(call(base, "GET", path + "/summary", toks["auditor"]))
    assert st == 200 and summary["chain_state"] == "OPEN" and summary["head_action_id"] == aid
    assert summary["head_revision"] == 1 and summary["action_counts"] == {"RECORDED": 1}
    assert call(base, "GET", path + "/summary", toks["bravo"])[0] == 404
    assert call(base, "GET", path, toks["bravo"])[0] == 404
    assert call(base, "GET", path, toks["orgadmin"])[0] == 404
    # stale predecessor over HTTP is a typed conflict
    st, err = _j(call(base, "POST", path, c1, {"kind": "TRANSFER", "expected_predecessor_id": str(uuid.uuid4()),
                                              "recipient": "forensic", "reason": "stale transfer attempt"},
                      {"Idempotency-Key": uuid.uuid4().hex}))
    assert st == 409 and err["error"]["code"] == "CUSTODY_CONFLICT"
    # provenance projection, lookup and denied assertions
    st, node = _j(call(base, "GET", f"/api/v1/provenance/lookup?type=CUSTODY_ACTION&key={aid}", toks["auditor"]))
    assert st == 200 and node["type"] == "CUSTODY_ACTION"
    st, g = _j(call(base, "GET", f"/api/v1/provenance/nodes/{node['node_id']}/graph?edge_types=custody_successor",
                    toks["auditor"]))
    assert st == 200 and g["schema"] == "veritrace.provenance-projection/v1" and g["completeness"] == "COMPLETE"
    assert call(base, "GET", f"/api/v1/provenance/nodes/{node['node_id']}/graph", toks["bravo"])[0] == 404
    assert call(base, "GET", f"/api/v1/provenance/nodes/{node['node_id']}/graph?max_depth=999", f)[0] == 400
    assert call(base, "POST", "/api/v1/provenance/edges", toks["auditor"], {"edge_type": "reports"})[0] == 403
    st, err = _j(call(base, "POST", "/api/v1/provenance/edges", f, {
        "edge_type": "custody_successor", "source_node_id": node["node_id"], "target_node_id": node["node_id"]}))
    assert st == 400  # custody authority belongs to M11
    st, err = _j(call(base, "POST", "/api/v1/provenance/edges", f, {
        "edge_type": "derived_from", "source_node_id": node["node_id"], "target_node_id": str(uuid.uuid4())}))
    assert st == 422 and err["error"]["detail"]["reason"] == "NOT_VISIBLE"
    st, cons = _j(call(base, "GET", "/api/v1/provenance/consistency", toks["auditor"]))
    assert st == 200 and cons["status"] in ("VALID", "INVALID")


def test_provenance_receipt_scope_applies_before_traversal(http_app, toks, services):
    actor = login(services, "t-alpha", "forensic")
    root, early, inside, unreachable = _nodes(services, actor, 4, kind="ACTIVITY")
    first = _edge(services, actor, "correlates_with", root, early, receipt_time_ms=100)
    current = _edge(services, actor, "correlates_with", root, inside, receipt_time_ms=200)
    _edge(services, actor, "correlates_with", early, unreachable, receipt_time_ms=200)
    _edge(services, actor, "correlates_with", root, inside, receipt_time_ms=300,
          edge_id=current["edge_id"], assertion_version=2, basis="EVIDENCE_SUPPORTED")

    base, token_a = http_app["base"], toks["auditor"]
    route = f"/api/v1/provenance/nodes/{root}/graph?edge_types=correlates_with"
    status, latest = _j(call(base, "GET", route, token_a))
    assert status == 200
    assert {e["edge_id"]: e["assertion_version"] for e in latest["edges"]}[current["edge_id"]] == 2
    status, filtered = _j(call(base, "GET", route + "&receipt_from_ms=200&receipt_to_ms=300", token_a))
    assert status == 200
    assert {n["node_id"] for n in filtered["nodes"]} == {root, inside}
    assert [(e["edge_id"], e["receipt_time_ms"]) for e in filtered["edges"]] == [(current["edge_id"], 300)]
    assert filtered["receipt_scope"] == {"from_ms": 200, "to_ms": 300}
    assert filtered["projection_sha256"] != latest["projection_sha256"]
    status, exact = _j(call(base, "GET", route + "&receipt_to_ms=100", token_a))
    assert status == 200
    assert [e["edge_id"] for e in exact["edges"]] == [first["edge_id"]]
    assert call(base, "GET", route + "&receipt_to_ms=100", toks["bravo"])[0] == 404
    for query in ("receipt_from_ms=300&receipt_to_ms=299", "receipt_from_ms=-1", "receipt_to_ms=1e4",
                  "receipt_to_ms=9007199254740992", "receipt_from_ms=1&receipt_from_ms=2"):
        assert call(base, "GET", route + "&" + query, token_a)[0] == 400


def test_session_revocation_stops_access(http_app):
    base = http_app["base"]
    tok = token(base, "t-alpha", "forensic-2")
    assert call(base, "GET", "/api/v1/forensics/examinations", tok)[0] == 200
    assert call(base, "POST", "/api/v1/auth/logout", tok)[0] == 204
    assert call(base, "GET", "/api/v1/forensics/examinations", tok)[0] == 401


def test_audit_projection_filters_and_pagination(http_app, toks):
    base = http_app["base"]
    aud = toks["auditor"]
    st, all_ = _j(call(base, "GET", "/api/v1/audit", aud))
    assert st == 200 and "next_before_seq" not in all_  # unchanged default contract
    st, page = _j(call(base, "GET", "/api/v1/audit?action_prefix=custody.&limit=2", aud))
    assert st == 200 and len(page["items"]) <= 2 and all(i["action"].startswith("custody.") for i in page["items"])
    if page["next_before_seq"]:
        st, nxt = _j(call(base, "GET", f"/api/v1/audit?action_prefix=custody.&limit=2&before_seq={page['next_before_seq']}",
                          aud))
        assert all(i["seq"] < page["next_before_seq"] for i in nxt["items"])
    st, denied = _j(call(base, "GET", "/api/v1/audit?outcome=DENIED", aud))
    assert st == 200 and all(i["outcome"] == "DENIED" for i in denied["items"])
    assert any(i["action"] == "custody.decide" for i in denied["items"])  # the self-approval attempt above
    assert call(base, "GET", "/api/v1/audit?limit=500", aud)[0] == 400
    assert call(base, "GET", "/api/v1/audit?outcome=MAYBE", aud)[0] == 400
    assert call(base, "GET", "/api/v1/audit", toks["forensic"])[0] == 403
