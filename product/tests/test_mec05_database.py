"""MEC05 database acceptance on real PostgreSQL: forward-only 0006, historical preservation, FORCE RLS,
least-privilege grants, append-only and SM-07 guards enforced below the service layer."""

from __future__ import annotations

import hashlib
import uuid
from pathlib import Path

import pytest

from mec05_helpers import REASON, approved, established, evidence
from test_workflow_services import login
from veritrace.db import pgwire

ROOT = Path(__file__).resolve().parents[1]
MEC05_TABLES = ("forensic_examination", "forensic_status_event", "forensic_assignment", "forensic_scope_item",
                "forensic_run", "forensic_observation", "forensic_finding", "forensic_timeline", "derived_artifact",
                "prov_node", "prov_edge", "prov_conflict", "prov_conflict_review", "custody_action", "custody_chain",
                "custody_approval")
# Published MEC04.02 (b70c1af) bytes of every historical migration.
HISTORICAL = {
    "0001_foundation.sql": "8e0491185d3b9e0c58c6ae5c9cc61225e2653950af22f7c58da988919550c75c",
    "0002_upstream_kind.sql": "0e4e89b82c628ec59595e832e09298cd130ba673d0a050d6577bad331f6c5ac9",
    "0003_chain_binding.sql": "d4a56ee52833cc2855adee17545ddad9816e38a716da31e1d11e7b2656b160ba",
    "0004_admin_lookup_grant.sql": "ab04bec1832b1b21e3eadef972b4610e8fe20fd89e432fec7fca35ee1920d2d3",
    "0005_registry_requalification.sql": "57f5aa1cec6801e9fe327ba85713ae0d35d7dd38d44fbef8f2987b454f70952e",
}


def test_migrations_0001_to_0005_are_byte_identical_to_mec04_02():
    for name, digest in HISTORICAL.items():
        assert hashlib.sha256((ROOT / "src/veritrace/migrations" / name).read_bytes()).hexdigest() == digest, name
    names = sorted(p.name for p in (ROOT / "src/veritrace/migrations").glob("0*.sql"))
    assert names[:6] == sorted(HISTORICAL) + ["0006_forensics_provenance_custody.sql"]
    assert hashlib.sha256((ROOT / "src/veritrace/migrations" / names[5]).read_bytes()).hexdigest() == \
        "b0dc5e0a44f5d557ef55911994a6fea872ad29670629a065069a40ab088d3360"


def _owner_db(lab_env):
    from conftest import _psql
    _psql("postgres", "DROP DATABASE IF EXISTS veritrace_upgrade WITH (FORCE)",
          "CREATE DATABASE veritrace_upgrade OWNER veritrace_owner TEMPLATE template0",
          "GRANT CONNECT ON DATABASE veritrace_upgrade TO veritrace_app")
    return pgwire.connect(host="127.0.0.1", port=55432, user="veritrace_owner", database="veritrace_upgrade",
                          password=lab_env["secrets"]["VERITRACE_DB_OWNER_PASSWORD"])


def test_upgrade_from_published_mec04_02_applies_0006_only(lab_env, monkeypatch):
    from conftest import _psql
    from veritrace.db import migrate
    conn = _owner_db(lab_env)
    published = migrate.discover()
    with monkeypatch.context() as stage:
        stage.setattr(migrate, "discover", lambda: [m for m in published if m.version <= 5])
        assert migrate.upgrade(conn) == [1, 2, 3, 4, 5]
    monkeypatch.setattr(migrate, "discover", lambda: [m for m in published if m.version <= 6])
    tid, pid, eid = str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4())
    conn.execute("BEGIN")
    conn.execute("SELECT set_config('veritrace.tenant_id', $1, true)", (tid,))
    conn.execute("INSERT INTO vt.tenant (tenant_id, slug, display_name) VALUES ($1,'kept6','kept6')", (tid,))
    conn.execute("COMMIT")
    assert migrate.upgrade(conn) == [6]
    assert migrate.upgrade(conn) == []
    st = migrate.status(conn)
    assert st["current"] and st["head"] == 6 and st["applied"] == [1, 2, 3, 4, 5, 6] and not st["drift"]
    assert str(conn.execute("SELECT vt.admin_tenant_by_slug('kept6') AS t").one()["t"]) == tid  # data preserved
    forced = conn.execute("SELECT count(*) AS n FROM pg_class WHERE relnamespace = 'vt'::regnamespace AND "
                          "relname = ANY($1::text[]) AND relrowsecurity AND relforcerowsecurity", (MEC05_TABLES,)).one()
    assert forced["n"] == len(MEC05_TABLES)
    for t in MEC05_TABLES:
        p = conn.execute("SELECT has_table_privilege('veritrace_app', $1, 'DELETE') AS d, "
                         "has_table_privilege('veritrace_app', $1, 'TRUNCATE') AS tr, "
                         "has_table_privilege('veritrace_app', $1, 'REFERENCES') AS rf, "
                         "has_table_privilege('veritrace_app', $1, 'SELECT') AS s", (f"vt.{t}",)).one()
        assert p["s"] and not (p["d"] or p["tr"] or p["rf"]), t
    cols = {(r["table_name"], r["column_name"]) for r in conn.execute(
        "SELECT table_name, column_name FROM information_schema.column_privileges WHERE grantee = 'veritrace_app' "
        "AND privilege_type = 'UPDATE' AND table_schema = 'vt' AND table_name = ANY($1::text[])",
        (MEC05_TABLES,)).dicts()}
    assert cols == {("forensic_examination", "status"), ("forensic_examination", "revision"),
                    ("forensic_assignment", "revoked_by"), ("forensic_assignment", "revoked_at"),
                    ("custody_action", "state"), ("custody_action", "authorized_at"), ("custody_action", "recorded_by"),
                    ("custody_action", "recorded_at"), ("custody_action", "disputed_at"),
                    ("custody_action", "dispute_conflict_id"), ("custody_chain", "head_action_id"),
                    ("custody_chain", "head_revision"), ("custody_chain", "holder_id"),
                    ("custody_chain", "storage_location"), ("custody_chain", "closed"), ("custody_chain", "updated_at")}
    for fn in ("append_only_guard", "forensic_examination_guard", "forensic_assignment_guard", "custody_action_guard",
               "custody_chain_guard"):
        assert not conn.execute(f"SELECT has_function_privilege('public', 'vt.{fn}()', 'EXECUTE') AS x").one()["x"]
    definers = conn.execute("SELECT count(*) AS n FROM pg_proc WHERE pronamespace = 'vt'::regnamespace AND prosecdef "
                            "AND proname IN ('append_only_guard','forensic_examination_guard','forensic_assignment_guard',"
                            "'custody_action_guard','custody_chain_guard')").one()
    assert definers["n"] == 0  # no new SECURITY DEFINER boundary
    unguarded = conn.execute("SELECT c.relname FROM pg_class c WHERE c.relnamespace = 'vt'::regnamespace AND "
                             "c.relname = ANY($1::text[]) AND NOT EXISTS (SELECT 1 FROM pg_trigger g WHERE "
                             "g.tgrelid = c.oid AND NOT g.tgisinternal)", (MEC05_TABLES,)).dicts()
    assert unguarded == []  # every MEC05 table has a guard below the privilege layer (append-only or SM-07)
    role = conn.execute("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = 'veritrace_app'").one()
    assert not role["rolsuper"] and not role["rolbypassrls"]
    conn.execute("UPDATE vt_meta.schema_migration SET sha256 = 'tampered' WHERE version = 6")
    with pytest.raises(migrate.MigrationError, match="drift"):
        migrate.upgrade(conn)
    conn.close()
    _psql("postgres", "DROP DATABASE IF EXISTS veritrace_upgrade WITH (FORCE)")


def test_upgrade_from_mec05_preserves_legacy_records_and_applies_tenant_binding(lab_env, monkeypatch, tmp_path):
    from veritrace import cli
    from veritrace.db import migrate
    from veritrace.keys import PURPOSES, Keyring

    conn = _owner_db(lab_env)
    published = migrate.discover()
    with monkeypatch.context() as stage:
        stage.setattr(migrate, "discover", lambda: [m for m in published if m.version <= 6])
        assert migrate.upgrade(conn) == list(range(1, 7))
        tenant_id = cli.create_tenant(conn, "retained", "Retained tenant")
        _, legacy = cli.provision_lab_keys(conn, tmp_path, None)
    monkeypatch.setattr(migrate, "discover", lambda: [m for m in published if m.version <= 7])
    assert migrate.upgrade(conn) == [7]
    assert migrate.upgrade(conn) == []
    assert migrate.status(conn)["current"]
    assert str(conn.execute("SELECT vt.admin_tenant_by_slug('retained') AS id").one()["id"]) == tenant_id
    _, tenant_keys = cli.provision_lab_keys(conn, tmp_path, tenant_id)
    assert len(legacy) == len(tenant_keys) == len(PURPOSES)
    assert not {k["key_id"] for k in legacy} & {k["key_id"] for k in tenant_keys}
    assert Keyring(tmp_path).public_trust_entries() == legacy
    cli._tx(conn, tenant_id)
    assert conn.execute("SELECT count(*) AS n FROM vt.keyref").one()["n"] == 2 * len(PURPOSES)
    assert conn.execute("SELECT count(*) AS n FROM vt.key_tenant_binding").one()["n"] == len(PURPOSES)
    meta = conn.execute("SELECT relrowsecurity, relforcerowsecurity FROM pg_class "
                        "WHERE oid = 'vt.key_tenant_binding'::regclass").one()
    assert all(meta.values())
    conn.execute("ROLLBACK")
    conn.close()


def _sqlstate(services, tenant_id, sql, *args) -> str:
    with pytest.raises(pgwire.DatabaseError) as ei:
        with services.db.tenant_tx(tenant_id) as t:
            t.run(sql, *args)
    return ei.value.sqlstate


def test_runtime_role_cannot_rewrite_or_delete_history(lab_env, services):
    s = services
    eid = evidence(s)
    a = established(s, eid)
    c1 = login(s, "t-alpha", "custodian")
    tid = c1.tenant_id
    # immutable custody facts, SM-07 transitions and deletes are refused by the database itself
    assert _sqlstate(s, tid, "UPDATE vt.custody_action SET reason = 'rewritten history here' WHERE action_id = $1", a) == "42501"
    assert _sqlstate(s, tid, "UPDATE vt.custody_action SET state = 'PROPOSED' WHERE action_id = $1", a) == "23514"
    assert _sqlstate(s, tid, "UPDATE vt.custody_action SET recorded_at = now() - interval '1 day' WHERE action_id = $1",
                     a) == "42501"
    assert _sqlstate(s, tid, "DELETE FROM vt.custody_action WHERE action_id = $1", a) == "42501"
    assert _sqlstate(s, tid, "DELETE FROM vt.custody_approval WHERE action_id = $1", a) == "42501"
    # the custody head moves only to a recorded successor, one revision at a time
    assert _sqlstate(s, tid, "UPDATE vt.custody_chain SET head_revision = head_revision + 5 WHERE evidence_id = $1",
                     eid) == "40001"
    b = approved(s, c1, eid, "TRANSFER", a, recipient_username="forensic")  # AUTHORIZED, not recorded
    assert _sqlstate(s, tid, "UPDATE vt.custody_chain SET head_action_id = $2, head_revision = head_revision + 1 "
                             "WHERE evidence_id = $1", eid, b) == "23514"
    # two recorded successors of one predecessor are impossible even if a writer bypasses the service
    with s.db.tenant_tx(tid) as t:
        other = t.one("SELECT principal_id FROM vt.principal WHERE username = 'forensic'")["principal_id"]
        x = str(uuid.uuid4())
        t.run("INSERT INTO vt.custody_action (action_id, tenant_id, evidence_id, evidence_sha256, action_kind, "
              "predecessor_id, requested_by, recipient_id, reason, idempotency_key, request_sha256, correlation_id, "
              "state) SELECT $1, tenant_id, evidence_id, evidence_sha256, 'TRANSFER', predecessor_id, requested_by, $3, "
              "reason, $4, request_sha256, 't', 'AUTHORIZED' FROM vt.custody_action WHERE action_id = $2",
              x, b, other, uuid.uuid4().hex)
    s.custody.record(login(s, "t-alpha", "forensic"), b, correlation_id="t")
    assert _sqlstate(s, tid, "UPDATE vt.custody_action SET state = 'RECORDED', recorded_by = requested_by, "
                             "recorded_at = now() WHERE action_id = $1", x) == "23505"
    # append-only provenance, forensic observations and findings
    with s.db.tenant_tx(tid) as t:
        n = s.provenance.find_node(t, "CUSTODY_ACTION", b, 1)
    for sql in ("UPDATE vt.prov_node SET version = 9 WHERE node_id = $1", "DELETE FROM vt.prov_node WHERE node_id = $1",
                "UPDATE vt.prov_edge SET disposition = 'APPENDED' WHERE source_node_id = $1"):
        assert _sqlstate(s, tid, sql, n) in ("42501",)


def test_rls_hides_other_tenants_and_tenant_foreign_keys_hold(lab_env, services):
    s = services
    eid = evidence(s)
    a = established(s, eid)
    bravo = login(s, "t-bravo", "custodian")
    with s.db.tenant_tx(bravo.tenant_id) as t:
        for tbl in MEC05_TABLES:
            assert t.one(f"SELECT count(*) AS n FROM vt.{tbl} WHERE tenant_id <> $1", bravo.tenant_id)["n"] == 0
        assert t.one("SELECT count(*) AS n FROM vt.custody_action WHERE action_id = $1", a)["n"] == 0
    # writing a row for another tenant is refused by the RLS WITH CHECK clause
    alpha = login(s, "t-alpha", "custodian")
    assert _sqlstate(s, bravo.tenant_id, "INSERT INTO vt.prov_conflict (conflict_id, tenant_id, category, refs, detail, "
                                         "raised_by, correlation_id) VALUES ($1,$2,'X_TEST','[]','x',$3,'t')",
                     str(uuid.uuid4()), alpha.tenant_id, bravo.principal_id) == "42501"
    # an edge cannot reference a node of another tenant (composite tenant foreign keys)
    with s.db.tenant_tx(alpha.tenant_id) as t:
        an = s.provenance.find_node(t, "CUSTODY_ACTION", a, 1)
    with s.db.tenant_tx(bravo.tenant_id) as t:
        bn = s.provenance.ensure_node(t, bravo.tenant_id, bravo.principal_id, "AGENT", f"x-{uuid.uuid4()}", 1)
    assert _sqlstate(s, bravo.tenant_id, "INSERT INTO vt.prov_edge (edge_id, assertion_version, tenant_id, edge_type, "
                                         "source_node_id, target_node_id, asserting_actor, confidence_basis, "
                                         "receipt_time_ms, disposition, engine_reason, correlation_id) VALUES "
                                         "($1,1,$2,'correlates_with',$3,$4,$5,'DECLARED',0,'APPENDED','OK','t')",
                     str(uuid.uuid4()), bravo.tenant_id, bn, an, bravo.principal_id) == "23503"


def test_examination_guard_enforces_lifecycle_and_identity(lab_env, services):
    from mec05_helpers import examination
    s = services
    f, xid = examination(s, evidence_ids=[evidence(s)])
    tid = f.tenant_id
    assert _sqlstate(s, tid, "UPDATE vt.forensic_examination SET status = 'REVIEWED', revision = revision + 1 "
                             "WHERE examination_id = $1", xid) == "23514"  # RUNNING -> REVIEWED skips completion
    assert _sqlstate(s, tid, "UPDATE vt.forensic_examination SET status = 'PAUSED' WHERE examination_id = $1",
                     xid) == "40001"  # revision must advance
    assert _sqlstate(s, tid, "DELETE FROM vt.forensic_examination WHERE examination_id = $1", xid) == "42501"
    assert _sqlstate(s, tid, "DELETE FROM vt.forensic_scope_item WHERE examination_id = $1", xid) == "42501"
