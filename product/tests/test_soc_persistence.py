"""SOC/CTI migration and persisted event projection against disposable PostgreSQL."""

import base64
from datetime import datetime, timezone
import hashlib
import json
import re
import time
import uuid
from pathlib import Path
from urllib.parse import quote

from test_http import PW, call, token
from test_mec05_database import _owner_db
from veritrace import cli, permissions
from veritrace.db import migrate
from veritrace_soc.events import RawRecord, SourceProfile, normalize


def test_soc_schema_upgrades_from_collector_vault_with_forced_rls(lab_env, monkeypatch):
    conn = _owner_db(lab_env)
    migrations = migrate.discover()
    with monkeypatch.context() as stage:
        stage.setattr(migrate, "discover", lambda: [item for item in migrations if item.version <= 8])
        assert migrate.upgrade(conn) == list(range(1, 9))
        tenant = cli.create_tenant(conn, "soc-retained", "Retained tenant")
    monkeypatch.setattr(migrate, "discover", lambda: [item for item in migrations if item.version <= 9])
    assert migrate.upgrade(conn) == [9]
    assert migrate.upgrade(conn) == []
    assert str(conn.execute("SELECT vt.admin_tenant_by_slug('soc-retained') AS id").one()["id"]) == tenant
    sql = Path(__file__).resolve().parents[1] / "src/veritrace/migrations/0009_soc_cti.sql"
    expected = set(re.findall(r"^CREATE TABLE vt\.([a-z_]+)", sql.read_text(), re.M))
    assert len(expected) == 30
    roles = conn.execute(
        "SELECT relname, relrowsecurity, relforcerowsecurity, "
        "has_table_privilege('veritrace_app', oid, 'DELETE') AS can_delete "
        "FROM pg_class WHERE relnamespace = 'vt'::regnamespace AND relname = ANY($1::text[])",
        (tuple(sorted(expected)),),
    ).dicts()
    assert {row["relname"] for row in roles} == expected
    assert all(row["relrowsecurity"] and row["relforcerowsecurity"] and not row["can_delete"] for row in roles)
    conn.close()


def test_persisted_soc_event_uses_published_projection_and_tenant_scope(lab_env, http_app):
    base = http_app["base"]
    alpha = lab_env["creds"]["t-alpha"]
    tenant_id = alpha["tenant_id"]
    eid, source_id = str(uuid.uuid4()), "synthetic-source"
    profile = SourceProfile(tenant_id, source_id, "test-profile", "1", {"event.action": "action"},
                            None, "rfc3339", "RECEIPT_ONLY", 0)
    profile.validate()
    when = datetime(2026, 12, 8, tzinfo=timezone.utc)
    raw = RawRecord(tenant_id, source_id, "synthetic-observation", when, b'{"action":"sample"}')
    event = normalize(profile, raw)
    digest = "sha256:" + hashlib.sha256(raw.payload).hexdigest()
    owner = lab_env["owner"]
    cli._tx(owner, tenant_id)
    owner.execute(
        "INSERT INTO vt.soc_source_profile (tenant_id, source_id, version, profile, digest, state, approved_by) "
        "VALUES ($1,$2,'1',$3,$4,'ACTIVE',$5)",
        (tenant_id, source_id, profile.to_dict(), digest, alpha["orgadmin"]),
    )
    owner.execute(
        "INSERT INTO vt.soc_event (tenant_id,event_id,event_revision,observation_id,source_id,profile_version,"
        "state,parse_state,fields,parse_issues,receipt_time,effective_time,effective_basis,clock_quality,"
        "attribution,uncertainty,raw_digest,digest) "
        "VALUES ($1,$2,1,$3,$4,'1','CURRENT',$5,$6,$7,$8,$8,'RECEIPT','RECEIPT_ONLY',$9,$10,$11,$11)",
        (tenant_id, eid, raw.observation_id, source_id, event["status"], event["fields"], event["parse_issues"], when,
         event["attribution"], event["uncertainty"], digest),
    )
    owner.execute("COMMIT")
    route = f"/api/v1/soc/events/{eid}"
    auditor = token(base, "t-alpha", "auditor")
    status, body, _ = call(base, "GET", route + "?revision=1", auditor)
    assert status == 200
    doc = json.loads(body)
    assert doc["contract"] == "veritrace.soc-cti.view/v1" and doc["status"] == "ok"
    view = doc["data"]
    assert view["entity"] == "EVENT" and view["event_id"] == eid and view["revision"] == 1
    assert view["fields"]["event.action"] == {"value": "sample", "render": "TEXT_ONLY"}
    assert view["raw_evidence"]["digest"] == digest and view["times"]["effective_basis"] == "RECEIPT"
    assert call(base, "GET", route + "?revision=2", auditor)[0] == 404
    assert call(base, "GET", route, token(base, "t-bravo", "auditor"))[0] == 404
    assert call(base, "GET", route)[0] == 401
    status, body, _ = call(base, "GET", f"/api/v1/audit?resource_id={eid}", auditor)
    assert status == 200
    audit = json.loads(body)
    assert audit["chain"]["valid"] and [row["action"] for row in audit["items"]] == ["soc.event.read"]
    entry = audit["items"][0]
    assert entry["purpose"] == entry["detail"]["purpose"] == "soc.event.read"
    assert entry["policy_version"] == entry["detail"]["policy_version"] == permissions.matrix_version()


def test_soc_http_normalization_persists_revisions_audit_and_work(lab_env, http_app, services):
    base, owner = http_app["base"], lab_env["owner"]
    tenant = lab_env["creds"]["t-alpha"]["tenant_id"]
    source = "soc-qualification-" + uuid.uuid4().hex[:12]
    for username, role in (("soc-fixture-manager", "ACT-SOC-MANAGER"), ("soc-fixture-worker", "ACT-WORKER"),
                           ("soc-fixture-analyst", "ACT-ANALYST")):
        cli.create_principal(owner, tenant, username, username, [role], PW.format(t="t-alpha", u=username))
    manager = token(base, "t-alpha", "soc-fixture-manager")
    worker = token(base, "t-alpha", "soc-fixture-worker")
    analyst = token(base, "t-alpha", "soc-fixture-analyst")
    auditor = token(base, "t-alpha", "auditor")
    foreign = token(base, "t-bravo", "auditor")
    profile = SourceProfile(tenant, source, "soc-test", "1", {"event.action": "evt.action"}, None,
                            "rfc3339", "RECEIPT_ONLY", 0).to_dict()
    profile.pop("tenant_id")
    intake = {
        "source_id": source, "observation_id": "fixture-event-1", "receipt_time": "2026-12-08T12:00:00Z",
        "payload_b64": base64.b64encode(b'{"evt":{"action":"Read"}}').decode(),
    }
    path = "/api/v1/soc/events:ingest"
    assert call(base, "POST", path, manager, intake)[0] == 403
    status, denied, _ = call(base, "POST", path, worker, intake)
    assert status == 409 and json.loads(denied)["error"]["detail"]["reason"] == "NO_APPROVED_PROFILE"
    assert call(base, "POST", "/api/v1/soc/profiles", manager, profile)[0] == 200
    assert call(base, "POST", "/api/v1/soc/profiles", auditor, profile)[0] == 403
    rule_id = "sample-read"
    rule = {"rule_id": rule_id, "version": 1, "title": "Synthetic read",
            "family": "EVENT_SIGNATURE", "severity": "LOW", "severity_basis": "Synthetic observation",
            "scope": {"source_ids": [source]}, "condition": {"field": "event.action", "op": "eq", "value": "read"},
            "dedup": {"key_fields": ["@source"], "window_seconds": 60}}
    rule_path = f"/api/v1/soc/rules/{rule_id}/versions/1"
    status, data, _ = call(base, "POST", "/api/v1/soc/rules", analyst, rule)
    assert status == 201 and json.loads(data)["data"]["state"] == "DRAFT", data
    assert call(base, "POST", rule_path + ":approve", analyst, {"expected_revision": 1})[0] == 403
    assert call(base, "POST", rule_path + ":approve", manager, {"expected_revision": 1})[0] == 200
    assert call(base, "POST", rule_path + ":activate", manager, {"expected_revision": 2})[0] == 200
    status, response, _ = call(base, "POST", path, worker, intake)
    created = json.loads(response)["data"]
    assert status == 201 and created["outcome"] == "ACCEPTED"
    eid = created["event"]["event_id"]
    assert created["event"]["fields"]["event.action"]["value"] == "read"
    status, repeat, _ = call(base, "POST", path, worker, intake)
    assert status == 200 and json.loads(repeat)["data"]["outcome"] == "DUPLICATE"
    changed = {**intake, "payload_b64": base64.b64encode(b'{"evt":{"action":"write"}}').decode()}
    status, conflict, _ = call(base, "POST", path, worker, changed)
    assert status == 200 and json.loads(conflict)["data"]["outcome"] == "CONFLICT"
    assert call(base, "POST", "/api/v1/soc/profiles", manager, {**profile, "version": "2"})[0] == 200
    status, next_revision, _ = call(base, "POST", path, worker, intake)
    assert status == 201 and json.loads(next_revision)["data"]["outcome"] == "NEW_REVISION"
    status, history, _ = call(base, "GET", f"/api/v1/soc/events/{eid}?revision=1", auditor)
    assert status == 200 and json.loads(history)["data"]["state"] == "SUPERSEDED"
    assert call(base, "GET", f"/api/v1/soc/events/{eid}", foreign)[0] == 404
    for _ in range(100):
        with services.db.tenant_tx(tenant) as t:
            alert = t.one("SELECT alert_id,occurrences FROM vt.soc_alert WHERE rule_id=$1", rule_id)
        if alert and alert["occurrences"] == 2:
            break
        time.sleep(.1)
    assert alert and alert["occurrences"] == 2
    alert_path = f"/api/v1/soc/alerts/{alert['alert_id']}"
    status, response, _ = call(base, "GET", alert_path, manager)
    assert status == 200
    actual_alert = json.loads(response)["data"]
    assert actual_alert["state"] == "OPEN" and actual_alert["occurrences"] == 2
    assert len(actual_alert["detections"]) == 2 and len(actual_alert["history"]) == 1
    assert call(base, "GET", alert_path, foreign)[0] == 404
    detection_path = f"/api/v1/soc/detections/{actual_alert['detections'][0]['ref_id']}"
    status, response, _ = call(base, "GET", detection_path, analyst)
    assert status == 200 and json.loads(response)["data"]["result"] == "MATCHED"
    trigger = actual_alert["events"][0]
    request = {"title": "Synthetic incident", "trigger": [trigger], "alert_ids": [actual_alert["alert_id"]]}
    stale = {**request, "trigger": [{**trigger, "digest": "sha256:" + "0" * 64}]}
    assert call(base, "POST", "/api/v1/incidents", analyst, stale)[0] == 400
    status, response, _ = call(base, "POST", "/api/v1/incidents", analyst, request)
    assert status == 201, response
    incident = json.loads(response)["data"]
    assert incident["state"] == "OPEN" and incident["alert_ids"] == [actual_alert["alert_id"]]
    assert incident["evidence"] == [trigger]
    incident_path = f"/api/v1/incidents/{incident['incident_id']}"
    assert json.loads(call(base, "GET", incident_path, auditor)[1])["data"] == incident
    assert call(base, "GET", incident_path, foreign)[0] == 404
    with services.db.tenant_tx(tenant) as t:
        assert t.one("SELECT count(*) AS n FROM vt.soc_event_conflict WHERE event_id=$1", eid)["n"] == 1
        assert t.one("SELECT count(*) AS n FROM vt.work w JOIN vt.soc_event e ON e.work_subject_id=w.subject_id "
                     "WHERE w.kind='SOC_DETECT_EVALUATE' AND e.event_id=$1", eid)["n"] == 2
        events = t.q("SELECT outcome,detail FROM vt.audit WHERE action='soc.event.ingest' AND resource_id=$1 ORDER BY seq", eid)
        assert [row["outcome"] for row in events] == ["SUCCESS", "SUCCESS", "CONFLICT", "SUCCESS"]
        assert [row["detail"].get("domain_outcome", row["outcome"]) for row in events] == [
            "ACCEPTED", "DUPLICATE", "CONFLICT", "NEW_REVISION",
        ]
        assert t.one("SELECT count(*) AS n FROM vt.soc_evaluation WHERE event_id=$1", eid)["n"] == 2


def test_retained_bcbcti_status_read_preserves_scope_and_upstream_kind(lab_env, http_app):
    base, owner = http_app["base"], lab_env["owner"]
    tenant = lab_env["creds"]["t-alpha"]["tenant_id"]
    identity = str(uuid.uuid4())
    digest = hashlib.sha256(b"synthetic-status-observation").hexdigest()
    cli._tx(owner, tenant)
    owner.execute(
        "INSERT INTO vt.bcbcti_status_observation (tenant_id,tracking_id,seq,status_id,upstream_kind,"
        "http_status,response_sha256,aggregate,items,observed_at) "
        "VALUES ($1,$2,1,'synthetic-existing-status','TEST_DOUBLE',200,$3,'PENDING','[]',now())",
        (tenant, identity, digest),
    )
    owner.execute("COMMIT")
    route = f"/api/v1/bcbcti/status-tracking/{identity}"
    auditor = token(base, "t-alpha", "auditor")
    assert call(base, "GET", route)[0] == 401
    assert call(base, "GET", route, token(base, "t-bravo", "auditor"))[0] == 404
    status, data, _ = call(base, "GET", route, auditor)
    body = json.loads(data)
    assert status == 200 and body["status"] == "partial"
    assert body["data"]["observations"][0]["upstream_kind"] == "TEST_DOUBLE"
    assert body["data"]["observations"][0]["response_sha256"] == digest
    assert json.loads(call(base, "GET", route + "?cursor=1", auditor)[1])["data"]["observations"] == []
    assert call(base, "POST", route, auditor, {})[0] == 405


def test_cti_intake_persists_exact_version_and_quarantines_conflicts(lab_env, http_app, services):
    base, owner = http_app["base"], lab_env["owner"]
    for slug in ("t-alpha", "t-bravo"):
        tenant = lab_env["creds"][slug]["tenant_id"]
        cli.create_principal(owner, tenant, "cti-qualification", "Synthetic CTI custodian", ["ACT-CTI"],
                             PW.format(t=slug, u="cti-qualification"))
    creator = token(base, "t-alpha", "cti-qualification")
    foreign = token(base, "t-bravo", "cti-qualification")
    cli.create_principal(owner, lab_env["creds"]["t-alpha"]["tenant_id"], "cti-reader", "Unassigned CTI reader",
                         ["ACT-ANALYST"], PW.format(t="t-alpha", u="cti-reader"))
    unassigned = token(base, "t-alpha", "cti-reader")
    suffix = uuid.uuid4().hex[:10]
    collection, source = f"fixture-{suffix}", f"source-{suffix}"
    assert call(base, "POST", "/api/v1/cti/collections", creator,
                {"collection_id": collection, "name": "Scoped CTI collection", "classification": "TLP:RED"})[0] == 201
    assert call(base, "POST", "/api/v1/cti/sources", creator,
                {"source_id": source, "name": "Synthetic source", "reliability": "UNKNOWN", "basis": "Fixture"})[0] == 201
    version = "2026-12-08T12:00:00.000Z"
    stix = {"type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.uuid4()}", "created": version,
            "modified": version, "name": "Synthetic record", "pattern": "[domain-name:value = 'qualify.invalid']",
            "pattern_type": "stix", "valid_from": version}
    raw = json.dumps({"objects": [stix]}, indent=2).encode()
    media = {"Content-Type": "application/taxii+json; version=2.1"}
    route = f"/api/v1/cti/collections/{collection}/objects?source_id={source}&assertion_kind=REPORTED_INDICATOR"
    assert call(base, "POST", route, creator, raw, {"Content-Type": "application/json"})[0] == 415
    assert call(base, "POST", route, creator, b'{"objects":[],"objects":[]}', media)[0] == 400
    assert call(base, "POST", route, foreign, raw, media)[0] == 404
    status, response, _ = call(base, "POST", route, creator, raw, media)
    assert status == 200, response
    accepted = json.loads(response)["data"]["items"][0]
    assert accepted["outcome"] == "ACCEPTED"
    assert json.loads(call(base, "POST", route, creator, raw, media)[1])["data"]["items"][0]["outcome"] == "DUPLICATE"
    conflicting = json.dumps({"objects": [{**stix, "name": "Competing version"}]}).encode()
    response = json.loads(call(base, "POST", route, creator, conflicting, media)[1])
    assert response["data"]["items"][0]["outcome"] == "CONFLICT_QUARANTINED"
    detail = f"/api/v1/cti/objects/{quote(accepted['key'], safe='')}"
    status, response, _ = call(base, "GET", detail, creator)
    view = json.loads(response)["data"]
    assert status == 200 and view["state"] == "ACCEPTED"
    assert view["observables"][0]["value"] == {"value": "qualify.invalid", "render": "TEXT_ONLY"}
    assert call(base, "GET", detail, foreign)[0] == 404
    assert call(base, "GET", detail, unassigned)[0] == 404
    with services.db.tenant_tx(lab_env["creds"]["t-alpha"]["tenant_id"]) as t:
        persisted = t.one("SELECT digest,envelope_digest FROM vt.cti_object WHERE collection_id=$1", collection)
        assert persisted["digest"] == view["digest"]
        assert persisted["envelope_digest"] == "sha256:" + hashlib.sha256(raw).hexdigest()
        quarantined = t.one("SELECT original_digest,reasons FROM vt.cti_quarantine WHERE collection_id=$1", collection)
        assert quarantined == {"original_digest": view["digest"], "reasons": ["SAME_VERSION_DIFFERENT_DIGEST"]}
