"""P25 windowed aggregate detection (PRB-CL-06): threshold rules over [start, end) must run on durable data.

Before the correction the durable repository could not scan events or source profiles, and no route exposed the
evaluation, so aggregate rules were accepted, approved and activated but could never produce a detection.
"""

from __future__ import annotations

import base64
import json
import uuid

from test_http import PW, call, token
from test_workflow_services import login
from veritrace import cli
from veritrace.soc_detection import detection_services
from veritrace_soc.events import SourceProfile


def _aggregate_rule_with_events(lab_env, http_app, threshold, users_count):
    base, owner = http_app["base"], lab_env["owner"]
    tenant = lab_env["creds"]["t-alpha"]["tenant_id"]
    sfx = uuid.uuid4().hex[:10]
    source = f"win-{sfx}"
    names = {}
    for key, role in (("manager", "ACT-SOC-MANAGER"), ("worker", "ACT-WORKER"), ("analyst", "ACT-ANALYST")):
        names[key] = f"win-{key}-{sfx}"
        cli.create_principal(owner, tenant, names[key], names[key], [role], PW.format(t="t-alpha", u=names[key]))
    tok = {k: token(base, "t-alpha", v) for k, v in names.items()}
    profile = SourceProfile(tenant, source, "win", "1", {"event.action": "evt.action", "user.name": "evt.user"},
                            None, "rfc3339", "RECEIPT_ONLY", 0).to_dict()
    profile.pop("tenant_id")
    assert call(base, "POST", "/api/v1/soc/profiles", tok["manager"], profile)[0] == 200
    rule_id = f"brute-{sfx}"
    rule = {"rule_id": rule_id, "version": 1, "title": "Many failed logins", "family": "BEHAVIOR",
            "severity": "MEDIUM", "severity_basis": "Synthetic threshold", "scope": {"source_ids": [source]},
            "condition": {"field": "event.action", "op": "eq", "value": "login_failed"},
            "aggregate": {"group_by": ["@source"], "window_seconds": 3600, "threshold": threshold,
                          "distinct_field": "user.name"},
            "dedup": {"key_fields": ["@source"], "window_seconds": 3600}}
    path = f"/api/v1/soc/rules/{rule_id}/versions/1"
    assert call(base, "POST", "/api/v1/soc/rules", tok["analyst"], rule)[0] == 201
    assert call(base, "POST", path + ":approve", tok["manager"], {"expected_revision": 1})[0] == 200
    assert call(base, "POST", path + ":activate", tok["manager"], {"expected_revision": 2})[0] == 200
    for n in range(users_count):
        payload = json.dumps({"evt": {"action": "LOGIN_FAILED", "user": f"user{n}"}}).encode()
        intake = {"source_id": source, "observation_id": f"win-{sfx}-{n}", "receipt_time": f"2026-12-08T10:1{n}:00Z",
                  "payload_b64": base64.b64encode(payload).decode()}
        assert call(base, "POST", "/api/v1/soc/events:ingest", tok["worker"], intake)[0] == 201
    return {"base": base, "tenant": tenant, "rule_id": rule_id, "path": path, "tok": tok, "names": names}


WINDOW = {"start": "2026-12-08T10:00:00Z", "end": "2026-12-08T11:00:00Z"}


def test_prb_cl_06_window_evaluation_runs_on_durable_events(lab_env, http_app, services):
    f = _aggregate_rule_with_events(lab_env, http_app, threshold=3, users_count=3)
    worker = login(services, "t-alpha", f["names"]["worker"])
    from datetime import datetime, timezone
    with services.db.tenant_tx(f["tenant"]) as t:
        start, end = datetime(2026, 12, 8, 10, tzinfo=timezone.utc), datetime(2026, 12, 8, 11, tzinfo=timezone.utc)
        _r, detector, _a = detection_services(t, f["tenant"], "prb-cl-06", writing=True, event_window=(start, end))
        out = detector.evaluate_window(worker, f["rule_id"], 1, start, end, correlation_id="prb-cl-06")
    assert [g["outcome"] for g in out["groups"]] == ["MATCHED"] and out["groups"][0]["count"] == 3
    assert len(out["detections"]) == 1 and len(out["alerts"]) == 1


def test_prb_cl_06_window_route_matches_threshold_and_is_idempotent(lab_env, http_app, services):
    f = _aggregate_rule_with_events(lab_env, http_app, threshold=3, users_count=3)
    base, tok, route = f["base"], f["tok"], f["path"] + "/windows"
    status, body, _ = call(base, "POST", route, tok["worker"], WINDOW)
    assert status == 200, (status, body[:300])
    data = json.loads(body)["data"]
    assert data["entity"] == "WINDOW_EVALUATION" and [g["outcome"] for g in data["groups"]] == ["MATCHED"]
    assert data["groups"][0]["count"] == 3 and len(data["detections"]) == 1 and len(data["alerts"]) == 1
    # coverage is not claimed: no Engine H stream is configured for this source
    assert data["coverage"][next(iter(data["coverage"]))]["status"] != "COMPLETE"
    status, body, _ = call(base, "POST", route, tok["worker"], WINDOW)  # same window again: no new detection
    assert status == 200 and json.loads(body)["data"]["detections"] == []
    assert call(base, "POST", route, tok["manager"], WINDOW)[0] == 403       # execute capability only
    assert call(base, "POST", route, tok["worker"], {"start": WINDOW["start"],
                                                    "end": "2026-12-08T12:00:01Z"})[0] == 400  # wider than rule


def test_prb_cl_06_below_threshold_without_coverage_is_indeterminate_not_negative(lab_env, http_app, services):
    f = _aggregate_rule_with_events(lab_env, http_app, threshold=5, users_count=2)
    status, body, _ = call(f["base"], "POST", f["path"] + "/windows", f["tok"]["worker"], WINDOW)
    assert status == 200, body[:300]
    data = json.loads(body)["data"]
    assert [g["outcome"] for g in data["groups"]] == ["INDETERMINATE"] and data["alerts"] == []
