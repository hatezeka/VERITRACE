"""SOC/CTI migration and persisted event projection against disposable PostgreSQL."""

from datetime import datetime, timezone
import hashlib
import json
import re
import uuid
from pathlib import Path

from test_http import call, token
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
