"""Database-enforced tenant isolation and immutability (runs as the runtime role, not the app code)."""

from __future__ import annotations

import hashlib
import json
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


def test_migration_0003_columns_keep_runtime_role_and_rls_restrictions(lab_env, services):
    """MEC04.PUBLICATION: 0003 adds columns without widening the runtime role or weakening RLS."""
    from test_workflow_services import commit
    a, b = lab_env["creds"]["t-alpha"]["tenant_id"], lab_env["creds"]["t-bravo"]["tenant_id"]
    commit(services)  # at least one alpha binding row
    owner = lab_env["owner"]
    forced = {r["relname"]: (r["relrowsecurity"], r["relforcerowsecurity"]) for r in owner.execute(
        "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class WHERE relnamespace = 'vt'::regnamespace "
        "AND relname IN ('ext_bind', 'reg_intent', 'verify_run')").dicts()}
    assert forced == {k: (True, True) for k in ("ext_bind", "reg_intent", "verify_run")}
    c = app_conn(lab_env)
    in_tenant(c, b)  # another tenant sees and changes nothing of alpha's bindings
    assert c.execute("SELECT count(*) AS n FROM vt.ext_bind WHERE tenant_id = $1", (a,)).one()["n"] == 0
    assert c.execute("UPDATE vt.ext_bind SET tx_hash = NULL WHERE tenant_id = $1", (a,)).rowcount == 0
    c.execute("ROLLBACK")
    for sql, params, state in [
        ("UPDATE vt.ext_bind SET contract_address = '0x' || repeat('0', 40)", (), "42501"),  # not granted
        ("UPDATE vt.ext_bind SET tenant_id = $1", (b,), "42501"),
        ("DELETE FROM vt.ext_bind", (), "42501"),
        ("ALTER TABLE vt.ext_bind DROP COLUMN tx_hash", (), "42501"),
        ("UPDATE vt.reg_intent SET payload = '{}'::bytea", (), "42501"),
        ("UPDATE vt.ext_bind SET tx_hash = 'not-a-hash'", (), "23514"),  # granted column, constraint holds
        ("UPDATE vt.reg_intent SET evidence_profile = 'GENUINE'", (), "23514"),
    ]:
        in_tenant(c, a)
        with pytest.raises(pgwire.DatabaseError) as ei:
            c.execute(sql, params)
        assert ei.value.sqlstate == state, sql
        c.execute("ROLLBACK")
    c.close()


# ------------------------------------------------------------------ MEC04.01: DEF-PUB-01 database authority
DEFINER_FUNCTIONS = ("auth_login_lookup(text,text)", "auth_session_resolve(bytea)", "work_claim(text[],text,integer)",
                     "health_counts()", "admin_tenant_by_slug(text)")


def _psql_as(db: str, role: str, sql: str) -> tuple[int, str]:
    """Run one statement as a SET ROLE target through the superuser socket (real PostgreSQL, no mocks)."""
    import subprocess
    from conftest import LAB
    script = f"SET ROLE {role};\n{sql};\n"
    proc = subprocess.run(["su", "-s", "/bin/bash", "postgres", "-c",
                           f"/usr/lib/postgresql/16/bin/psql -h {LAB / 'pgsock'} -p 55432 -U postgres -q "
                           f"-v ON_ERROR_STOP=1 -d {db} -At"], input=script, capture_output=True, text=True)
    return proc.returncode, proc.stdout + proc.stderr


def test_admin_lookup_authority_model(lab_env):
    """Intended caller (veritrace_owner) succeeds; runtime role, PUBLIC and other roles stay denied."""
    owner = lab_env["owner"]
    alpha = str(lab_env["creds"]["t-alpha"]["tenant_id"])
    assert str(owner.execute("SELECT vt.admin_tenant_by_slug($1) AS t", ("t-alpha",)).one()["t"]) == alpha
    assert owner.execute("SELECT vt.admin_tenant_by_slug($1) AS t", ("no-such-tenant",)).one()["t"] is None
    fn = owner.execute(
        "SELECT p.proowner::regrole::text AS owner, p.prosecdef, p.proconfig, p.prosrc, "
        "array_to_string(p.proacl, ',') AS acl FROM pg_proc p "
        "WHERE p.oid = 'vt.admin_tenant_by_slug(text)'::regprocedure").one()
    assert fn["owner"] == "veritrace_definer" and fn["prosecdef"] is True
    assert fn["proconfig"] == ["search_path=pg_catalog, vt"]
    assert fn["prosrc"].strip() == "SELECT tenant_id FROM vt.tenant WHERE slug = p_slug"  # body unchanged
    assert sorted(fn["acl"].split(",")) == ["veritrace_definer=X/veritrace_definer", "veritrace_owner=X/veritrace_definer"]
    for role, allowed in (("veritrace_owner", True), ("veritrace_app", False), ("public", False)):
        assert owner.execute("SELECT has_function_privilege($1, 'vt.admin_tenant_by_slug(text)', 'EXECUTE') AS ok",
                             (role,)).one()["ok"] is allowed, role
    # The ordinary runtime role, on its own connection, is refused.
    c = app_conn(lab_env)
    with pytest.raises(pgwire.DatabaseError) as ei:
        c.execute("SELECT vt.admin_tenant_by_slug('t-alpha')")
    assert ei.value.sqlstate == "42501"
    c.close()
    # An unrelated role with schema usage but no grant is refused (real PostgreSQL ACL check).
    from conftest import TEST_DB, _psql
    _psql(TEST_DB, "DROP ROLE IF EXISTS vt_probe", "CREATE ROLE vt_probe NOLOGIN", "GRANT USAGE ON SCHEMA vt TO vt_probe")
    try:
        code, out = _psql_as(TEST_DB, "vt_probe", "SELECT vt.admin_tenant_by_slug(NULL)")
        assert code != 0 and "permission denied for function admin_tenant_by_slug" in out
    finally:
        _psql(TEST_DB, "REVOKE USAGE ON SCHEMA vt FROM vt_probe", "DROP ROLE vt_probe")


def test_public_cannot_execute_any_security_definer_function(lab_env):
    owner = lab_env["owner"]
    for f in DEFINER_FUNCTIONS:
        row = owner.execute("SELECT p.prosecdef, p.proowner::regrole::text AS owner, "
                            "has_function_privilege('public', p.oid, 'EXECUTE') AS pub FROM pg_proc p "
                            "WHERE p.oid = $1::regprocedure", (f"vt.{f}",)).one()
        assert row == {"prosecdef": True, "owner": "veritrace_definer", "pub": False}, f
    # The runtime role keeps exactly its four runtime functions; it never gains the administrative lookup.
    granted = [f for f in DEFINER_FUNCTIONS if owner.execute(
        "SELECT has_function_privilege('veritrace_app', $1::regprocedure, 'EXECUTE') AS ok", (f"vt.{f}",)).one()["ok"]]
    assert granted == list(DEFINER_FUNCTIONS[:4])


def test_admin_lookup_does_not_bypass_the_tenant_boundary(lab_env, services):
    """The lookup yields an identifier only; the owner still sees tenant data solely under that tenant's RLS."""
    from test_workflow_services import commit
    commit(services)
    owner = lab_env["owner"]
    alpha = owner.execute("SELECT vt.admin_tenant_by_slug('t-alpha') AS t").one()["t"]
    bravo = str(lab_env["creds"]["t-bravo"]["tenant_id"])
    owner.execute("BEGIN")
    owner.execute("SELECT set_config('veritrace.tenant_id', '', true)")
    for table in ("evidence", "reg_intent", "ext_bind", "principal", "tenant"):
        assert owner.execute(f"SELECT count(*) AS n FROM vt.{table}").one()["n"] == 0, table
    owner.execute("SELECT set_config('veritrace.tenant_id', $1, true)", (str(alpha),))
    assert owner.execute("SELECT count(*) AS n FROM vt.evidence").one()["n"] >= 1
    assert owner.execute("SELECT count(*) AS n FROM vt.evidence WHERE tenant_id = $1", (bravo,)).one()["n"] == 0
    assert owner.execute("SELECT count(*) AS n FROM vt.tenant").one()["n"] == 1
    owner.execute("ROLLBACK")
    forced = owner.execute("SELECT bool_and(relforcerowsecurity AND relrowsecurity) AS ok FROM pg_class "
                           "WHERE relnamespace = 'vt'::regnamespace AND relkind = 'r' AND relname <> 'keyref'").one()
    assert forced["ok"] is True


def test_admin_cli_commands_using_the_lookup_now_work(lab_env, double, monkeypatch, capsys):
    from veritrace import cli
    from test_mec04_binding import _cli_env
    _cli_env(monkeypatch, lab_env, double)
    assert cli.main(["audit", "verify", "--tenant", "t-alpha"]) == 0
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert out["valid"] is True
    with pytest.raises(SystemExit, match="unknown tenant"):
        cli.main(["audit", "verify", "--tenant", "no-such-tenant"])


def test_upgrade_from_published_mec04_applies_0004_only(lab_env):
    """Published MEC04 schema (0001-0003) plus records -> 0004 only; reapply no-op; drift refused; ACL fixed."""
    import uuid as _uuid
    from conftest import _psql
    from veritrace.db import migrate
    _psql("postgres", "DROP DATABASE IF EXISTS veritrace_upgrade WITH (FORCE)",
          "CREATE DATABASE veritrace_upgrade OWNER veritrace_owner TEMPLATE template0",
          "GRANT CONNECT ON DATABASE veritrace_upgrade TO veritrace_app")
    conn = pgwire.connect(host="127.0.0.1", port=55432, user="veritrace_owner", database="veritrace_upgrade",
                          password=lab_env["secrets"]["VERITRACE_DB_OWNER_PASSWORD"])
    real = migrate.discover
    try:
        migrate.discover = lambda: [m for m in real() if m.version <= 3]
        assert migrate.upgrade(conn) == [1, 2, 3]
    finally:
        migrate.discover = real
    with pytest.raises(pgwire.DatabaseError) as ei:  # the published MEC04 defect, reproduced
        conn.execute("SELECT vt.admin_tenant_by_slug('x')")
    assert ei.value.sqlstate == "42501"
    tid = str(_uuid.uuid4())
    conn.execute("BEGIN")
    conn.execute("SELECT set_config('veritrace.tenant_id', $1, true)", (tid,))
    conn.execute("INSERT INTO vt.tenant (tenant_id, slug, display_name) VALUES ($1,'kept','kept')", (tid,))
    conn.execute("COMMIT")
    # MEC04.02: this test pins the MEC04 -> 0004 step; 0005 is covered by
    # test_registry_requalification.test_upgrade_from_published_mec04_01_applies_0005_only.
    migrate.discover = lambda: [m for m in real() if m.version <= 4]
    try:
        assert migrate.upgrade(conn) == [4]
        assert migrate.upgrade(conn) == []
        st = migrate.status(conn)
        assert st["current"] and st["head"] == 4 and st["applied"] == [1, 2, 3, 4]
        assert str(conn.execute("SELECT vt.admin_tenant_by_slug('kept') AS t").one()["t"]) == tid  # record kept
        acl = conn.execute("SELECT array_to_string(proacl, ',') AS a, proowner::regrole::text AS o FROM pg_proc "
                           "WHERE oid = 'vt.admin_tenant_by_slug(text)'::regprocedure").one()
        assert acl["o"] == "veritrace_definer" and not any(e.startswith("=") for e in acl["a"].split(","))
        assert conn.execute("SELECT current_user AS u").one()["u"] == "veritrace_owner"  # RESET ROLE took effect
        conn.execute("UPDATE vt_meta.schema_migration SET sha256 = 'tampered' WHERE version = 4")
        with pytest.raises(migrate.MigrationError, match="drift"):
            migrate.upgrade(conn)
    finally:
        migrate.discover = real
    conn.close()
