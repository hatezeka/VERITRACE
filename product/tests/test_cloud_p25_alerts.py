"""P25 SOC alert lifecycle (SM-08) — reproduction tests for PRB-CL-01..05 (docs/problems/CLOUD_PROBLEM_REGISTER.json).

Each test states the required behaviour. They were run against feature/veritrace-cloud-phases@ea1f408 before any
correction (evidence: docs/evidence/CLOUD_PHASES/P25/before.txt) and after it (after.txt).
"""

from __future__ import annotations

import json
import uuid

from soc_flow_helpers import soc_alert
from test_http import PW, call, token
from veritrace import cli
from test_workflow_services import login
from veritrace.soc_detection import detection_services
from veritrace.soc_incidents import open_incident


def _triage_body(alert, revision):
    return {"expected_revision": revision, "category": "AUTHENTICATION", "priority": "P3",
            "reason": "Synthetic triage", "scope_evidence": [alert["events"][0]]}


def test_prb_cl_01_durable_alert_transition_persists_state(lab_env, http_app, services):
    """PRB-CL-01: a triaged alert must be stored as TRIAGED with its triage record, not only in history."""
    flow = soc_alert(lab_env, http_app, services)
    alert = flow["alert"]
    manager = login(services, "t-alpha", flow["users"]["manager"])
    with services.db.tenant_tx(flow["tenant"]) as t:
        _r, _d, alerts = detection_services(t, flow["tenant"], "prb-cl-01")
        body = _triage_body(alert, alert["revision"])
        alerts.triage(manager, alert["alert_id"], category=body["category"], priority=body["priority"],
                      reason=body["reason"], scope_evidence=body["scope_evidence"],
                      expected_revision=alert["revision"], correlation_id="prb-cl-01")
    with services.db.tenant_tx(flow["tenant"]) as t:
        row = t.one("SELECT state, triage, revision FROM vt.soc_alert WHERE alert_id=$1", alert["alert_id"])
        hist = t.q("SELECT to_state FROM vt.soc_lifecycle_history WHERE entity='ALERT' AND entity_key=$1 ORDER BY seq",
                   alert["alert_id"])
    assert [h["to_state"] for h in hist][-1] == "TRIAGED"
    assert row["state"] == "TRIAGED", f"stored state {row['state']} disagrees with history"
    assert row["triage"]["priority"] == "P3" and row["revision"] == alert["revision"] + 1


def test_prb_cl_02_alerts_can_be_listed(lab_env, http_app, services):
    """PRB-CL-02: GET /api/v1/soc/alerts lists the tenant's alerts with a state filter and cursor."""
    flow = soc_alert(lab_env, http_app, services)
    base, tok = flow["base"], flow["tokens"]
    from veritrace_soc import authz

    console_ops = {"soc.event.read", "soc.alert.read", "soc.alert.triage"}
    for role in ("manager", "analyst", "auditor"):
        status, body, _ = call(base, "GET", "/api/v1/auth/me", tok[role])
        assert status == 200
        principal = json.loads(body)
        assert set(principal["operations"]) & console_ops == console_ops & set(authz.operations_for(principal["roles"]))
    status, body, _ = call(base, "GET", "/api/v1/soc/alerts?state=OPEN&limit=100", tok["manager"])
    assert status == 200, (status, body[:200])
    data = json.loads(body)["data"]
    assert data["entity"] == "ALERT_LIST" and flow["alert"]["alert_id"] in [a["alert_id"] for a in data["items"]]
    assert call(base, "GET", "/api/v1/soc/alerts", tok["auditor"])[0] == 403  # ACT-AUDITOR has no CAP-14-01 grant
    bravo = f"bravo-soc-{uuid.uuid4().hex[:8]}"
    cli.create_principal(lab_env["owner"], lab_env["creds"]["t-bravo"]["tenant_id"], bravo, bravo,
                         ["ACT-SOC-MANAGER"], PW.format(t="t-bravo", u=bravo))
    status, body, _ = call(base, "GET", "/api/v1/soc/alerts?limit=100", token(base, "t-bravo", bravo))
    assert status == 200 and flow["alert"]["alert_id"] not in [a["alert_id"] for a in json.loads(body)["data"]["items"]]
    assert call(base, "GET", "/api/v1/soc/alerts?state=NOPE", tok["manager"])[0] == 400


def test_prb_cl_03_alert_lifecycle_is_reachable_over_http(lab_env, http_app, services):
    """PRB-CL-03: triage, close (with disposition), reopen and retriage are API actions with revision checks."""
    flow = soc_alert(lab_env, http_app, services)
    base, tok, alert = flow["base"], flow["tokens"], flow["alert"]
    path = f"/api/v1/soc/alerts/{alert['alert_id']}/actions/"
    status, body, _ = call(base, "POST", path + "triage", tok["manager"], _triage_body(alert, alert["revision"]))
    assert status == 200, (status, body[:300])
    a = json.loads(body)["data"]
    assert a["state"] == "TRIAGED"
    assert call(base, "POST", path + "triage", tok["manager"], _triage_body(alert, alert["revision"]))[0] == 409
    assert call(base, "POST", path + "triage", tok["auditor"], _triage_body(alert, a["revision"]))[0] in (403, 404)
    status, body, _ = call(base, "POST", path + "close", tok["manager"],
                           {"expected_revision": a["revision"], "disposition": "FALSE_POSITIVE",
                            "reason": "Synthetic benign activity"})
    assert status == 200 and json.loads(body)["data"]["state"] == "CLOSED"
    a = json.loads(body)["data"]
    status, body, _ = call(base, "POST", path + "reopen", tok["manager"],
                           {"expected_revision": a["revision"], "grounds": [alert["detections"][0]],
                            "reason": "Repeated activity"})
    assert status == 200 and json.loads(body)["data"]["state"] == "REOPENED", body[:300]
    a = json.loads(body)["data"]
    status, body, _ = call(base, "POST", path + "retriage", tok["manager"],
                           {"expected_revision": a["revision"], "reason": "Re-assess"})
    assert status == 200 and json.loads(body)["data"]["state"] == "TRIAGED"
    assert [h["to"] for h in json.loads(body)["data"]["history"]] == ["OPEN", "TRIAGED", "CLOSED", "REOPENED",
                                                                       "TRIAGED"]
    assert call(base, "POST", path + "delete", tok["manager"], {"expected_revision": 1})[0] == 404


def test_prb_cl_04_alert_escalates_to_an_existing_incident(lab_env, http_app, services):
    """PRB-CL-04: escalation must link a visible incident (the durable service had no incident lookup)."""
    flow = soc_alert(lab_env, http_app, services)
    base, tok, alert = flow["base"], flow["tokens"], flow["alert"]
    handler = login(services, "t-alpha", flow["users"]["handler"])
    inc = open_incident(services.db, handler, "Escalation target", [alert["events"][0]], [], "prb-cl-04")
    path = f"/api/v1/soc/alerts/{alert['alert_id']}/actions/"
    status, body, _ = call(base, "POST", path + "triage", tok["manager"], _triage_body(alert, alert["revision"]))
    a = json.loads(body)["data"]
    status, body, _ = call(base, "POST", path + "escalate", tok["manager"],
                           {"expected_revision": a["revision"], "incident_id": inc["incident_id"],
                            "reason": "Part of the incident"})
    assert status == 200, (status, body[:300])
    a = json.loads(body)["data"]
    assert a["state"] == "ESCALATED" and a["incident_id"] == inc["incident_id"]
    status, body, _ = call(base, "POST", path + "escalate", tok["manager"],
                           {"expected_revision": a["revision"], "incident_id": str(uuid.uuid4()), "reason": "x"})
    assert status in (404, 409)


def test_prb_cl_05_events_can_be_listed_by_source(lab_env, http_app, services):
    """PRB-CL-05: GET /api/v1/soc/events lists current event revisions of one source, tenant-scoped."""
    flow = soc_alert(lab_env, http_app, services)
    base, tok = flow["base"], flow["tokens"]
    status, body, _ = call(base, "GET", f"/api/v1/soc/events?source_id={flow['source']}&limit=50", tok["analyst"])
    assert status == 200, (status, body[:200])
    data = json.loads(body)["data"]
    assert data["entity"] == "EVENT_LIST" and sorted(e["event_id"] for e in data["items"]) == sorted(flow["events"])
    status, body, _ = call(base, "GET", f"/api/v1/soc/events?source_id={flow['source']}", tok["foreign"])
    assert status == 200 and json.loads(body)["data"]["items"] == []
    assert call(base, "GET", "/api/v1/soc/events", tok["analyst"])[0] == 400
