"""MEC05.PUBLICATION database qualification on the real laboratory PostgreSQL cluster.

Reads only catalog state of a throwaway database (``veritrace_upgrade``, the only scratch name the laboratory
pg_hba admits; it must not run concurrently with pytest), created and dropped twice:

* clean install of 0001..0006, then reapplication;
* MEC04.02 schema (0001..0005) with a retained tenant row, upgraded to 0006, reapplied,
  then a deliberately tampered ledger row to prove drift detection.

It writes a JSON inventory (FORCE RLS, policies, runtime-role privileges, PUBLIC privileges, column UPDATE grants,
foreign keys and their tenant binding, triggers, guard-function boundaries, vt.keyref policies) and exits non-zero
if any gate fails. Behavioural guards (SM-07 transitions, append-only refusals, cross-tenant writes) are exercised by
``tests/test_mec05_database.py`` and the MEC05 test suites; this script records the structure they rely on.

Usage: python scripts/mec05_db_qualification.py OUT.json
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from veritrace.db import migrate, pgwire  # noqa: E402

LAB = Path(os.environ.get("LAB_DIR", "/var/tmp/veritrace-lab"))
SCRATCH = "veritrace_upgrade"
TABLES = ("forensic_examination", "forensic_status_event", "forensic_assignment", "forensic_scope_item",
          "forensic_run", "forensic_observation", "forensic_finding", "forensic_timeline", "derived_artifact",
          "prov_node", "prov_edge", "prov_conflict", "prov_conflict_review", "custody_action", "custody_chain",
          "custody_approval")
GUARDS = ("append_only_guard", "forensic_examination_guard", "forensic_assignment_guard", "custody_action_guard",
          "custody_chain_guard")
EXPECTED_UPDATE_COLUMNS = {
    "forensic_examination": ["revision", "status"],
    "forensic_assignment": ["revoked_at", "revoked_by"],
    "custody_action": ["authorized_at", "dispute_conflict_id", "disputed_at", "recorded_at", "recorded_by", "state"],
    "custody_chain": ["closed", "head_action_id", "head_revision", "holder_id", "storage_location", "updated_at"],
}


def secrets() -> dict:
    out = {}
    for line in (LAB / "secrets.env").read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def psql(db: str, *sql: str) -> None:
    args = ["/usr/lib/postgresql/16/bin/psql", "-h", str(LAB / "pgsock"), "-p", "55432", "-U", "postgres", "-q",
            "-v", "ON_ERROR_STOP=1", "-d", db]
    for s in sql:
        args += ["-c", s]
    subprocess.run(["su", "-s", "/bin/bash", "postgres", "-c", " ".join(f"'{a}'" if " " in a else a for a in args)],
                   check=True, capture_output=True)


def fresh(name: str, pw: str) -> pgwire.Connection:
    psql("postgres", f"DROP DATABASE IF EXISTS {name} WITH (FORCE)",
         f"CREATE DATABASE {name} OWNER veritrace_owner TEMPLATE template0",
         f"GRANT CONNECT ON DATABASE {name} TO veritrace_app")
    psql(name, "REVOKE CREATE ON SCHEMA public FROM PUBLIC")
    return pgwire.connect(host="127.0.0.1", port=55432, user="veritrace_owner", database=name, password=pw)


def schema_fingerprint(conn) -> dict:
    """Structural catalog projection of the 16 MEC05 tables (order-independent)."""
    cols = conn.execute("SELECT table_name, column_name, data_type, is_nullable, column_default FROM "
                        "information_schema.columns WHERE table_schema = 'vt' AND table_name = ANY($1::text[]) "
                        "ORDER BY 1, 2", (TABLES,)).dicts()
    cons = conn.execute("SELECT conrelid::regclass::text AS t, conname, pg_get_constraintdef(oid) AS d FROM pg_constraint "
                        "WHERE connamespace = 'vt'::regnamespace AND conrelid::regclass::text = ANY($1::text[]) "
                        "ORDER BY 1, 2", (tuple("vt." + t for t in TABLES),)).dicts()
    idx = conn.execute("SELECT tablename, indexname, indexdef FROM pg_indexes WHERE schemaname = 'vt' AND "
                       "tablename = ANY($1::text[]) ORDER BY 1, 2", (TABLES,)).dicts()
    pol = conn.execute("SELECT tablename, policyname, cmd, qual, with_check FROM pg_policies WHERE schemaname = 'vt' "
                       "AND tablename = ANY($1::text[]) ORDER BY 1, 2", (TABLES,)).dicts()
    trg = conn.execute("SELECT c.relname, t.tgname, pg_get_triggerdef(t.oid) AS d FROM pg_trigger t JOIN pg_class c ON "
                       "c.oid = t.tgrelid WHERE NOT t.tgisinternal AND c.relnamespace = 'vt'::regnamespace AND "
                       "c.relname = ANY($1::text[]) ORDER BY 1, 2", (TABLES,)).dicts()
    fns = conn.execute("SELECT proname, md5(prosrc) AS src FROM pg_proc WHERE pronamespace = 'vt'::regnamespace AND "
                       "proname = ANY($1::text[]) ORDER BY 1", (GUARDS,)).dicts()
    body = json.dumps({"columns": cols, "constraints": cons, "indexes": idx, "policies": pol, "triggers": trg,
                       "functions": fns}, sort_keys=True, default=str)
    return {"sha256": hashlib.sha256(body.encode()).hexdigest(), "columns": len(cols), "constraints": len(cons),
            "indexes": len(idx), "policies": len(pol), "triggers": len(trg), "functions": len(fns)}


def inventory(conn) -> dict:
    tables = {}
    for t in TABLES:
        q = f"vt.{t}"
        rel = conn.execute("SELECT relrowsecurity AS rls, relforcerowsecurity AS force FROM pg_class WHERE oid = "
                           "$1::regclass", (q,)).one()
        priv = {p: conn.execute("SELECT has_table_privilege('veritrace_app', $1, $2) AS x", (q, p)).one()["x"]
                for p in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")}
        public = conn.execute("SELECT count(*) AS n FROM information_schema.table_privileges WHERE table_schema = 'vt' "
                              "AND table_name = $1 AND grantee = 'PUBLIC'", (t,)).one()["n"]
        upd = sorted(r["column_name"] for r in conn.execute(
            "SELECT column_name FROM information_schema.column_privileges WHERE grantee = 'veritrace_app' AND "
            "privilege_type = 'UPDATE' AND table_schema = 'vt' AND table_name = $1", (t,)).dicts())
        pols = conn.execute("SELECT policyname, cmd, roles::text AS roles, qual, with_check FROM pg_policies WHERE "
                            "schemaname = 'vt' AND tablename = $1 ORDER BY 1", (t,)).dicts()
        fks = conn.execute("SELECT conname, pg_get_constraintdef(oid) AS d FROM pg_constraint WHERE contype = 'f' AND "
                           "conrelid = $1::regclass ORDER BY 1", (q,)).dicts()
        trg = [r["tgname"] for r in conn.execute(
            "SELECT tgname FROM pg_trigger WHERE NOT tgisinternal AND tgrelid = $1::regclass ORDER BY 1", (q,)).dicts()]
        tenant_col = conn.execute("SELECT count(*) AS n FROM information_schema.columns WHERE table_schema = 'vt' AND "
                                  "table_name = $1 AND column_name = 'tenant_id' AND is_nullable = 'NO'", (t,)).one()["n"]
        tables[t] = {"rls": rel["rls"], "force_rls": rel["force"], "runtime_privileges": priv,
                     "public_grants": public, "update_columns": upd, "policies": pols,
                     "tenant_id_not_null": bool(tenant_col),
                     "foreign_keys": [{"name": f["conname"], "definition": f["d"],
                                       "tenant_bound": f["d"].startswith("FOREIGN KEY (tenant_id")
                                       or "(tenant_id," in f["d"] or ", tenant_id)" in f["d"]} for f in fks],
                     "triggers": trg}
    guards = conn.execute("SELECT proname, prosecdef, has_function_privilege('public', oid, 'EXECUTE') AS public_exec "
                          "FROM pg_proc WHERE pronamespace = 'vt'::regnamespace AND proname = ANY($1::text[]) "
                          "ORDER BY 1", (GUARDS,)).dicts()
    role = conn.execute("SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb FROM pg_roles WHERE "
                        "rolname = 'veritrace_app'").one()
    keyref = {"policies": conn.execute("SELECT policyname, cmd FROM pg_policies WHERE schemaname = 'vt' AND "
                                       "tablename = 'keyref' ORDER BY 1").dicts(),
              "columns": [r["column_name"] for r in conn.execute(
                  "SELECT column_name FROM information_schema.columns WHERE table_schema = 'vt' AND "
                  "table_name = 'keyref' ORDER BY ordinal_position").dicts()],
              "runtime_update": conn.execute("SELECT has_table_privilege('veritrace_app', 'vt.keyref', 'UPDATE') AS x"
                                             ).one()["x"]}
    return {"tables": tables, "guard_functions": guards, "runtime_role": dict(role), "keyref": keyref}


def gates(inv: dict) -> list[str]:
    bad = []
    for t, d in inv["tables"].items():
        p = d["runtime_privileges"]
        if not (d["rls"] and d["force_rls"]):
            bad.append(f"{t}: FORCE RLS missing")
        if not (p["SELECT"] and p["INSERT"]) or p["DELETE"] or p["TRUNCATE"] or p["REFERENCES"] or p["TRIGGER"]:
            bad.append(f"{t}: runtime privileges {p}")
        if d["update_columns"] != EXPECTED_UPDATE_COLUMNS.get(t, []):
            bad.append(f"{t}: update columns {d['update_columns']}")
        if d["public_grants"]:
            bad.append(f"{t}: PUBLIC grants")
        if not d["tenant_id_not_null"]:
            bad.append(f"{t}: tenant_id nullable or missing")
        if not any("current_tenant" in (x["qual"] or "") for x in d["policies"]):
            bad.append(f"{t}: no tenant policy")
        if not d["triggers"]:
            bad.append(f"{t}: no guard trigger")
        unbound = [f["name"] for f in d["foreign_keys"] if not f["tenant_bound"] and "vt.tenant(" not in f["definition"]
                   and "REFERENCES vt.tenant" not in f["definition"]]
        if unbound:
            bad.append(f"{t}: foreign keys without tenant binding {unbound}")
    for g in inv["guard_functions"]:
        if g["prosecdef"] or g["public_exec"]:
            bad.append(f"guard {g['proname']}: definer={g['prosecdef']} public_exec={g['public_exec']}")
    if len(inv["guard_functions"]) != len(GUARDS):
        bad.append("guard functions missing")
    r = inv["runtime_role"]
    if r["rolsuper"] or r["rolbypassrls"] or r["rolcreaterole"] or r["rolcreatedb"]:
        bad.append(f"runtime role attributes {r}")
    return bad


def main(out: str) -> int:
    pw = secrets()["VERITRACE_DB_OWNER_PASSWORD"]
    res: dict = {"schema": "veritrace.mec05-db-qualification/v1",
                 "migration_0006_sha256": hashlib.sha256(
                     (ROOT / "src/veritrace/migrations/0006_forensics_provenance_custody.sql").read_bytes()).hexdigest(),
                 "migrations": [{"version": m.version, "name": m.name, "sha256": m.sha256} for m in migrate.discover()]}
    failures: list[str] = []
    # clean install + reapplication
    c = fresh(SCRATCH, pw)
    applied = migrate.upgrade(c)
    again = migrate.upgrade(c)
    st = migrate.status(c)
    res["clean_install"] = {"applied": applied, "reapplied": again, "status": {k: st[k] for k in ("current", "head",
                            "applied", "drift")}, "fingerprint": schema_fingerprint(c)}
    if applied != [1, 2, 3, 4, 5, 6] or again != [] or st["drift"] or not st["current"]:
        failures.append("clean install or reapplication")
    inv = inventory(c)
    res["inventory"] = inv
    failures += gates(inv)
    c.close()
    # upgrade from the MEC04.02 schema with retained data
    u = fresh(SCRATCH, pw)
    real = migrate.discover
    try:
        migrate.discover = lambda: [m for m in real() if m.version <= 5]
        base = migrate.upgrade(u)
    finally:
        migrate.discover = real
    tid = str(uuid.uuid4())
    u.execute("BEGIN")
    u.execute("SELECT set_config('veritrace.tenant_id', $1, true)", (tid,))
    u.execute("INSERT INTO vt.tenant (tenant_id, slug, display_name) VALUES ($1,'q-kept','q-kept')", (tid,))
    u.execute("COMMIT")
    before = {r["version"]: r["sha256"] for r in u.execute("SELECT version, sha256 FROM vt_meta.schema_migration").dicts()}
    up = migrate.upgrade(u)
    re_up = migrate.upgrade(u)
    after = {r["version"]: r["sha256"] for r in u.execute("SELECT version, sha256 FROM vt_meta.schema_migration").dicts()}
    kept = str(u.execute("SELECT vt.admin_tenant_by_slug('q-kept') AS t").one()["t"]) == tid
    fp = schema_fingerprint(u)
    u.execute("UPDATE vt_meta.schema_migration SET sha256 = 'tampered' WHERE version = 6")
    try:
        migrate.upgrade(u)
        drift = "NOT_DETECTED"
    except migrate.MigrationError as e:
        drift = f"DETECTED: {e}"
    res["upgrade_from_mec04_02"] = {"baseline_applied": base, "applied": up, "reapplied": re_up,
                                    "historical_ledger_unchanged": all(after[v] == before[v] for v in before),
                                    "data_preserved": kept, "fingerprint": fp,
                                    "fingerprint_equals_clean_install": fp == res["clean_install"]["fingerprint"],
                                    "drift_after_ledger_tamper": drift}
    if base != [1, 2, 3, 4, 5] or up != [6] or re_up != [] or not kept or drift == "NOT_DETECTED" \
            or fp != res["clean_install"]["fingerprint"] or not res["upgrade_from_mec04_02"]["historical_ledger_unchanged"]:
        failures.append("upgrade path")
    u.close()
    psql("postgres", f"DROP DATABASE IF EXISTS {SCRATCH} WITH (FORCE)")
    res["summary"] = {"tables": len(TABLES), "force_rls_tables": sum(1 for d in inv["tables"].values() if d["force_rls"]),
                      "foreign_keys": sum(len(d["foreign_keys"]) for d in inv["tables"].values()),
                      "failures": failures, "status": "PASS" if not failures else "FAIL"}
    Path(out).write_text(json.dumps(res, indent=1, sort_keys=True, default=str) + "\n")
    print(json.dumps(res["summary"]))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
