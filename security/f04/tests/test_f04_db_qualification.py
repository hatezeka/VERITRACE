"""F04 PostgreSQL security qualification (SC-04, SC-05, SC-20) on the isolated laboratory cluster.

Catalog-wide checks enumerate every object in schema ``vt`` so a future table, policy or function that
breaks the rule is caught without a new test. Nothing here broadens a privilege; a check that would need a
broader privilege to pass is reported as a finding instead.
"""
from __future__ import annotations

import json
import re
import uuid

import pytest


def app_conn(lab_env):
    from veritrace.db import pgwire
    from vt_product_conftest import TEST_DB
    return pgwire.connect(host="127.0.0.1", port=55432, user="veritrace_app", database=TEST_DB,
                          password=lab_env["secrets"]["VERITRACE_DB_APP_PASSWORD"])


def q(conn, sql, *a):
    return conn.execute(sql, a).dicts()


def test_runtime_role_attributes_are_least_privilege(lab_env):
    owner = lab_env["owner"]
    r = q(owner, "SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, rolreplication, rolinherit "
                 "FROM pg_roles WHERE rolname = 'veritrace_app'")[0]
    assert not any((r["rolsuper"], r["rolbypassrls"], r["rolcreaterole"], r["rolcreatedb"], r["rolreplication"]))
    memberships = q(owner, "SELECT b.rolname FROM pg_auth_members m JOIN pg_roles a ON a.oid = m.member "
                           "JOIN pg_roles b ON b.oid = m.roleid WHERE a.rolname = 'veritrace_app'")
    assert memberships == []  # cannot SET ROLE to the owner or the BYPASSRLS definer
    definer = q(owner, "SELECT rolcanlogin, rolbypassrls FROM pg_roles WHERE rolname = 'veritrace_definer'")[0]
    assert definer == {"rolcanlogin": False, "rolbypassrls": True}


def test_runtime_role_cannot_create_temp_objects_or_schema_objects(lab_env):
    """Compensating control for pg_temp search-path attacks on SECURITY DEFINER functions
    (incl. CVE-2026-116316 class): no TEMP on the database and no CREATE on any schema."""
    from vt_product_conftest import TEST_DB
    owner = lab_env["owner"]
    r = q(owner, "SELECT has_database_privilege('veritrace_app', $1, 'TEMP') AS t, "
                 "has_database_privilege('veritrace_app', $1, 'CREATE') AS c", TEST_DB)[0]
    assert r == {"t": False, "c": False}
    schemas = q(owner, "SELECT nspname FROM pg_namespace WHERE has_schema_privilege('veritrace_app', oid, 'CREATE')")
    assert schemas == []
    conn = app_conn(lab_env)
    try:
        from veritrace.db import pgwire
        with pytest.raises(pgwire.DatabaseError):
            conn.execute("CREATE TEMP TABLE f04_probe (x int)")
    finally:
        conn.close()


def test_every_security_definer_function_is_pinned_and_schema_qualified(lab_env):
    owner = lab_env["owner"]
    fns = q(owner, "SELECT p.proname, p.proconfig, p.prosrc, pg_get_userbyid(p.proowner) AS owner, "
                   "has_function_privilege('public', p.oid, 'EXECUTE') AS public_exec "
                   "FROM pg_proc p WHERE p.pronamespace = 'vt'::regnamespace AND p.prosecdef")
    assert len(fns) >= 5
    for f in fns:
        assert f["proconfig"] and any(c.startswith("search_path=pg_catalog") for c in f["proconfig"]), f["proname"]
        assert f["owner"] == "veritrace_definer", f["proname"]
        assert f["public_exec"] is False, f["proname"]
        # every relation after FROM/JOIN/UPDATE/INTO is schema-qualified, so a same-named object in a
        # temporary or caller-controlled schema cannot be substituted
        for m in re.finditer(r"(?<!FOR )\b(FROM|JOIN|UPDATE|INTO)\s+([A-Za-z_][A-Za-z0-9_.]*)", f["prosrc"], re.I):
            target = m.group(2)
            if target.lower() in ("r", "now"):  # plpgsql "SELECT ... INTO r" record variable
                continue
            assert target.startswith("vt."), (f["proname"], target)


def test_every_vt_table_forces_rls_and_every_policy_is_tenant_bound(lab_env):
    owner = lab_env["owner"]
    tables = q(owner, "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class "
                      "WHERE relnamespace = 'vt'::regnamespace AND relkind = 'r'")
    exempt = set()
    for t in tables:
        assert t["relrowsecurity"] and t["relforcerowsecurity"], t["relname"]
    pols = q(owner, "SELECT tablename, policyname, permissive, roles, cmd, qual, with_check FROM pg_policies "
                    "WHERE schemaname = 'vt'")
    by_table = {}
    for p in pols:
        by_table.setdefault(p["tablename"], []).append(p)
        assert p["permissive"] == "PERMISSIVE", p  # CVE-2026-116311 concerns RESTRICTIVE policies only
        expr = " ".join(x for x in (p["qual"], p["with_check"]) if x)
        if p["tablename"] == "keyref":
            exempt.add(p["policyname"])  # global public-key registry: read-all, insert by owner only
            continue
        assert "current_tenant()" in expr, p
    for t in tables:
        assert t["relname"] in by_table, f"table without any policy: {t['relname']}"
    assert exempt == {"keyref_public_read", "keyref_owner_register"}
    app_targeted = [p for p in pols if "veritrace_app" in str(p["roles"])]
    assert app_targeted == []  # no policy names the runtime role, so DROP OWNED cannot detach it from one


def test_cross_tenant_insert_is_rejected_on_every_insertable_table(lab_env):
    """For each vt table the runtime role may INSERT into, a row stamped with the other tenant is refused
    by WITH CHECK (42501) before any constraint is evaluated."""
    from veritrace.db import pgwire
    owner = lab_env["owner"]
    alpha, bravo = lab_env["creds"]["t-alpha"]["tenant_id"], lab_env["creds"]["t-bravo"]["tenant_id"]
    tables = [r["table_name"] for r in q(owner, "SELECT table_name FROM information_schema.role_table_grants "
                                                "WHERE grantee='veritrace_app' AND privilege_type='INSERT' "
                                                "AND table_schema='vt'")]
    assert len(tables) >= 14
    conn = app_conn(lab_env)
    refused = {}
    try:
        for t in sorted(set(tables)):
            conn.execute("BEGIN")
            conn.execute("SELECT set_config('veritrace.tenant_id', $1, true)", (alpha,))
            try:
                conn.execute(f"INSERT INTO vt.{t} (tenant_id) VALUES ($1)", (bravo,))
                refused[t] = "ACCEPTED"
            except pgwire.DatabaseError as e:
                refused[t] = getattr(e, "sqlstate", None) or getattr(e, "code", None) or str(e)[:40]
            finally:
                conn.execute("ROLLBACK")
    finally:
        conn.close()
    bad = {t: v for t, v in refused.items() if "42501" not in str(v) and "row-level security" not in str(v)}
    assert not bad, bad


def test_pool_does_not_leak_tenant_context_and_rolls_back(lab_env):
    from veritrace.db.pool import Database
    from vt_product_conftest import TEST_DB
    alpha = lab_env["creds"]["t-alpha"]["tenant_id"]
    db = Database(host="127.0.0.1", port=55432, name=TEST_DB, user="veritrace_app",
                  password=lab_env["secrets"]["VERITRACE_DB_APP_PASSWORD"], size=1)
    try:
        with db.tenant_tx(alpha) as t:
            assert str(t.one("SELECT vt.current_tenant() AS c")["c"]) == str(alpha)
        with db.tx() as t:  # same physical connection (size=1)
            assert t.one("SELECT vt.current_tenant() AS c")["c"] is None
            assert t.one("SELECT count(*) AS n FROM vt.evidence")["n"] == 0
        marker = str(uuid.uuid4())
        with pytest.raises(RuntimeError):
            with db.tenant_tx(alpha) as t:
                t.run("INSERT INTO vt.work (work_id, tenant_id, kind, subject_id, state) "
                      "VALUES ($1, $2, 'SEAL_EVIDENCE', $1, 'CANCELLED')", marker, alpha)
                assert t.one("SELECT count(*) AS n FROM vt.work WHERE work_id = $1", marker)["n"] == 1
                raise RuntimeError("abort")
        with db.tx() as t:
            assert t.one("SELECT vt.current_tenant() AS c")["c"] is None
        with db.tenant_tx(alpha) as t:
            assert t.one("SELECT count(*) AS n FROM vt.work WHERE work_id = $1", marker)["n"] == 0
    finally:
        db.close()


def test_session_level_tenant_setting_cannot_survive_a_pooled_transaction(lab_env):
    """If code ever used a session-level set_config, the next pooled transaction must still start clean,
    because Database.tx() re-sets the tenant (transaction-local) at every BEGIN."""
    from veritrace.db.pool import Database
    from vt_product_conftest import TEST_DB
    alpha = lab_env["creds"]["t-alpha"]["tenant_id"]
    db = Database(host="127.0.0.1", port=55432, name=TEST_DB, user="veritrace_app",
                  password=lab_env["secrets"]["VERITRACE_DB_APP_PASSWORD"], size=1)
    try:
        with db.tx() as t:
            t.one("SELECT set_config('veritrace.tenant_id', $1, false) AS s", alpha)  # misuse: session scope
        with db.tx() as t:
            assert t.one("SELECT vt.current_tenant() AS c")["c"] is None
    finally:
        db.close()


# ------------------------------------------------------------------ component advisories, observed on this cluster
def _server_version(owner) -> tuple[int, int]:
    v = q(owner, "SHOW server_version")[0]["server_version"].split()[0]
    major, minor = v.split(".")[:2]
    return int(major), int(minor)


def test_record_cve_2026_120154_exposure(lab_env, record_property):
    """CVE-2026-120154: user ON CONFLICT DO UPDATE WHERE quals are evaluated on the conflicting row before
    its RLS check (fixed in 16.16). Observation: if a true and a false predicate over a hidden bravo row
    give different SQLSTATEs, the predicate was evaluated on a row the alpha session cannot see.
    Path A conflicts on (tenant_id, kind, subject_id) with a bravo-stamped proposed row.
    Path B conflicts on the primary key work_id with an alpha-stamped proposed row (key without tenant_id).
    Requires raw SQL as the runtime role; no product route issues user-supplied ON CONFLICT predicates."""
    from veritrace.db import pgwire
    owner = lab_env["owner"]
    alpha, bravo = lab_env["creds"]["t-alpha"]["tenant_id"], lab_env["creds"]["t-bravo"]["tenant_id"]
    subj, wid = str(uuid.uuid4()), str(uuid.uuid4())
    owner.execute("BEGIN")
    owner.execute("SELECT set_config('veritrace.tenant_id', $1, true)", (bravo,))
    owner.execute("INSERT INTO vt.work (work_id, tenant_id, kind, subject_id, state, attempts) "
                  "VALUES ($1, $2, 'SEAL_EVIDENCE', $3, 'CANCELLED', 7)", (wid, bravo, subj))
    owner.execute("COMMIT")
    paths = {
        "A_tenant_key_bravo_stamped": ("INSERT INTO vt.work (work_id, tenant_id, kind, subject_id, state) "
                                       "VALUES ($1, $2, 'SEAL_EVIDENCE', $3, 'QUEUED') "
                                       "ON CONFLICT (tenant_id, kind, subject_id) DO UPDATE SET attempts = vt.work.attempts ",
                                       lambda: (str(uuid.uuid4()), bravo, subj)),
        "B_primary_key_alpha_stamped": ("INSERT INTO vt.work (work_id, tenant_id, kind, subject_id, state) "
                                        "VALUES ($1, $2, 'SEAL_EVIDENCE', $3, 'QUEUED') "
                                        "ON CONFLICT (work_id) DO UPDATE SET attempts = vt.work.attempts ",
                                        lambda: (wid, alpha, str(uuid.uuid4()))),
    }
    conn = app_conn(lab_env)
    results = {}
    try:
        for name, (sql, params) in paths.items():
            outcomes = {}
            for guess in (7, 8):
                conn.execute("BEGIN")
                conn.execute("SELECT set_config('veritrace.tenant_id', $1, true)", (alpha,))
                try:
                    conn.execute(sql + f"WHERE 1 / (CASE WHEN vt.work.attempts = {guess} THEN 0 ELSE 1 END) = 1",
                                 params())
                    outcomes[guess] = "NO_ERROR"
                except pgwire.DatabaseError as e:
                    outcomes[guess] = str(e)[:110]
                finally:
                    conn.execute("ROLLBACK")
            results[name] = {"outcomes": outcomes,
                             "side_channel_observed": ("division by zero" in outcomes[7]) != ("division by zero" in outcomes[8])}
    finally:
        conn.close()
    major, minor = _server_version(owner)
    record_property("cve_2026_120154", {"server": f"{major}.{minor}", "paths": results})
    print("CVE-2026-120154 observation:", f"{major}.{minor}", json.dumps(results, sort_keys=True))
    if (major, minor) >= (16, 16):
        assert not any(r["side_channel_observed"] for r in results.values())
