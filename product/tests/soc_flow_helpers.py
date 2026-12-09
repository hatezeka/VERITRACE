"""Shared synthetic SOC flow: approved profile, active rule, two ingested events, one durable alert."""

from __future__ import annotations

import base64
import json
import time
import uuid

from test_http import PW, call, token
from veritrace import cli
from veritrace_soc.events import SourceProfile


def soc_alert(lab_env, http_app, services, suffix=None):
    """Return a dict with tokens, ids and the persisted alert (state OPEN) for a fresh synthetic source."""
    base, owner = http_app["base"], lab_env["owner"]
    tenant = lab_env["creds"]["t-alpha"]["tenant_id"]
    suffix = suffix or uuid.uuid4().hex[:10]
    source = f"soc-flow-{suffix}"
    users = {}
    for key, role in (("manager", "ACT-SOC-MANAGER"), ("worker", "ACT-WORKER"), ("analyst", "ACT-ANALYST"),
                      ("handler", "ACT-INCIDENT")):
        name = f"flow-{key}-{suffix}"
        cli.create_principal(owner, tenant, name, name, [role], PW.format(t="t-alpha", u=name))
        users[key] = name
    tok = {k: token(base, "t-alpha", v) for k, v in users.items()}
    tok["auditor"] = token(base, "t-alpha", "auditor")
    tok["foreign"] = token(base, "t-bravo", "auditor")
    profile = SourceProfile(tenant, source, "soc-flow", "1", {"event.action": "evt.action"}, None,
                            "rfc3339", "RECEIPT_ONLY", 0).to_dict()
    profile.pop("tenant_id")
    assert call(base, "POST", "/api/v1/soc/profiles", tok["manager"], profile)[0] == 200
    rule_id = f"flow-read-{suffix}"
    rule = {"rule_id": rule_id, "version": 1, "title": "Synthetic read", "family": "EVENT_SIGNATURE",
            "severity": "LOW", "severity_basis": "Synthetic observation", "scope": {"source_ids": [source]},
            "condition": {"field": "event.action", "op": "eq", "value": "read"},
            "dedup": {"key_fields": ["@source"], "window_seconds": 3600}}
    path = f"/api/v1/soc/rules/{rule_id}/versions/1"
    assert call(base, "POST", "/api/v1/soc/rules", tok["analyst"], rule)[0] == 201
    assert call(base, "POST", path + ":approve", tok["manager"], {"expected_revision": 1})[0] == 200
    assert call(base, "POST", path + ":activate", tok["manager"], {"expected_revision": 2})[0] == 200
    events = []
    for n in (1, 2):
        intake = {"source_id": source, "observation_id": f"flow-{suffix}-{n}",
                  "receipt_time": f"2026-12-08T12:0{n}:00Z",
                  "payload_b64": base64.b64encode(b'{"evt":{"action":"Read"}}').decode()}
        status, body, _ = call(base, "POST", "/api/v1/soc/events:ingest", tok["worker"], intake)
        assert status == 201, body
        events.append(json.loads(body)["data"]["event"]["event_id"])
    alert = None
    for _ in range(150):
        with services.db.tenant_tx(tenant) as t:
            alert = t.one("SELECT alert_id, occurrences FROM vt.soc_alert WHERE rule_id=$1", rule_id)
        if alert and alert["occurrences"] == 2:
            break
        time.sleep(.1)
    assert alert and alert["occurrences"] == 2
    status, body, _ = call(base, "GET", f"/api/v1/soc/alerts/{alert['alert_id']}", tok["manager"])
    assert status == 200
    return {"base": base, "tenant": tenant, "source": source, "rule_id": rule_id, "tokens": tok, "users": users,
            "events": events, "alert": json.loads(body)["data"]}
