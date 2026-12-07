"""Database-enforced tenant isolation and immutability (runs as the runtime role, not the app code)."""

from __future__ import annotations

import hashlib
import uuid
from pathlib import Path

import pytest

from veritrace.db import pgwire

ROOT = Path(__file__).resolve().parents[1]


def app_conn(lab_env):
    return pgwire.connect(host="127.0.0.1", port=55432, user="veritrace_app", database="veritrace_test",
                          password=lab_env["secrets"]["VERITRACE_DB_APP_PASSWORD"])


def in_tenant(conn, tenant_id):
    conn.execute("BEGIN")
    conn.execute("SELECT set_config('veritrace.tenant_id', $1, true)", (str(tenant_id) if tenant_id else "",))


def test_rls_hides_other_tenants_and_fails_closed(lab_env, services):
    a, b = lab_env["creds"]["t-alpha"]["tenant_id"], lab_env["creds"]["t-bravo"]["tenant_id"]
    c = app_conn(lab_env)
    in_tenant(c, a)
    names = {r["username"] for r in c.execute("SELECT username, tenant_id FROM vt.principal").dicts()}
    tenants = {r["tenant_id"] for r in c.execute("SELECT tenant_id FROM vt.principal").dicts()}
    assert names and tenants == {a}
    assert c.execute("SELECT count(*) AS n FROM vt.tenant").one()["n"] == 1
    c.execute("COMMIT")
    in_tenant(c, None)  # no tenant context: every tenant table is empty
    for table in ("principal", "membership", "evidence", "reg_intent", "audit", "work", "tenant", "session"):
        assert c.execute(f"SELECT count(*) AS n FROM vt.{table}").one()["n"] == 0, table
    c.execute("COMMIT")
    in_tenant(c, a)
    with pytest.raises(pgwire.DatabaseError) as ei:  # WITH CHECK refuses writes into another tenant
        c.execute("INSERT INTO vt.work (work_id, tenant_id, kind, subject_id, state) VALUES ($1,$2,'SEAL_BATCH',$1,"
                  "'QUEUED')", (str(uuid.uuid4()), b))
    assert ei.value.sqlstate == "42501"
    c.execute("ROLLBACK")
    c.close()


def test_runtime_role_cannot_alter_immutable_columns_or_audit(lab_env, services):
    c = app_conn(lab_env)
    in_tenant(c, lab_env["creds"]["t-alpha"]["tenant_id"])
    for sql, params in [
        ("UPDATE vt.evidence SET raw_sha256 = $1", (hashlib.sha256(b"x").digest(),)),
        ("UPDATE vt.manifest SET signature = $1", (bytes(64),)),
        ("UPDATE vt.reg_intent SET payload = $1", (b"{}",)),
        ("DELETE FROM vt.evidence", ()),
        ("UPDATE vt.audit SET outcome = 'SUCCESS'", ()),
        ("DELETE FROM vt.audit", ()),
        ("CREATE TABLE vt.x (a int)", ()),
        ("SELECT vt.admin_tenant_by_slug('t-alpha')", ()),
    ]:
        with pytest.raises(pgwire.DatabaseError) as ei:
            c.execute(sql, params)
        assert ei.value.sqlstate == "42501", sql
        c.execute("ROLLBACK")
        in_tenant(c, lab_env["creds"]["t-alpha"]["tenant_id"])
    c.execute("ROLLBACK")
    c.close()


def test_audit_is_append_only_even_for_owner(lab_env):
    owner = lab_env["owner"]
    owner.execute("BEGIN")
    owner.execute("SELECT set_config('veritrace.tenant_id', $1, true)", (lab_env["creds"]["t-alpha"]["tenant_id"],))
    owner.execute("INSERT INTO vt.audit (tenant_id, seq, principal_id, action, outcome, correlation_id, prev_hash, "
                  "entry_hash) VALUES ($1, 999999, NULL, 'test', 'SUCCESS', 't', $2, $2)",
                  (lab_env["creds"]["t-alpha"]["tenant_id"], bytes(32)))
    try:
        # FORCE RLS defines no UPDATE/DELETE policy: even the owner matches zero rows ...
        assert owner.execute("UPDATE vt.audit SET action = 'x' WHERE seq = 999999").rowcount == 0
        assert owner.execute("DELETE FROM vt.audit WHERE seq = 999999").rowcount == 0
        # ... and with RLS lifted for the owner's own session the trigger still refuses the change.
        owner.execute("ALTER TABLE vt.audit NO FORCE ROW LEVEL SECURITY")
        with pytest.raises(pgwire.DatabaseError) as ei:
            owner.execute("UPDATE vt.audit SET action = 'x' WHERE seq = 999999")
        assert "append-only" in str(ei.value)
    finally:
        owner.execute("ROLLBACK")


def test_role_capability_snapshot_matches_canonical_matrix():
    canonical = (ROOT.parent / "docs" / "product" / "ROLE_CAPABILITY_MATRIX.csv").read_bytes()
    snapshot = (ROOT / "src" / "veritrace" / "data" / "ROLE_CAPABILITY_MATRIX.csv").read_bytes()
    assert hashlib.sha256(snapshot).hexdigest() == hashlib.sha256(canonical).hexdigest()


def test_operations_follow_matrix():
    from veritrace import permissions as P
    assert P.allowed(["ACT-COLLECTOR"], "evidence.submit")
    assert not P.allowed(["ACT-CUSTODIAN"], "evidence.submit")
    assert P.allowed(["ACT-CUSTODIAN"], "registry.request")
    assert not P.allowed(["ACT-CUSTODIAN"], "package.approve")
    assert P.allowed(["ACT-ORG-ADMIN"], "package.approve")
    assert not P.allowed(["ACT-AUDITOR"], "evidence.submit")
    assert not P.allowed(["ACT-STAKEHOLDER"], "evidence.read")


def test_definer_functions_are_not_public(lab_env):
    """Regression: ownership transfer must not leave SECURITY DEFINER functions executable by PUBLIC."""
    rows = lab_env["owner"].execute(
        "SELECT p.proname, p.prosecdef, coalesce(array_to_string(p.proacl, ','), '') AS acl "
        "FROM pg_proc p WHERE p.pronamespace = 'vt'::regnamespace").dicts()
    assert rows
    for r in rows:
        entries = [e for e in r["acl"].split(",") if e]
        assert entries, f"{r['proname']} has default (PUBLIC) execute"
        assert not any(e.startswith("=") for e in entries), f"{r['proname']} executable by PUBLIC: {r['acl']}"
    acl = {r["proname"]: r["acl"] for r in rows}
    assert "veritrace_app=X" in acl["auth_session_resolve"] and "veritrace_app" not in acl["admin_tenant_by_slug"]
