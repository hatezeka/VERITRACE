"""Qualify docs/cloud/soc-cti/SOC_CTI_SCHEMA_REQUIREMENTS.sql on the isolated laboratory PostgreSQL 16 cluster.

The requirements file is NOT a numbered migration. This script applies it to a disposable database
(``veritrace_upgrade``) on top of an exact migration baseline and runs constraint, RLS and privilege checks as the
runtime role. Baselines:
  base  : 0001-0005 from this tree (MEC04.02 b70c1af)
  mec05 : 0001-0006 from a directory given with --mec05-migrations (MEC05 ce48938 export)

Usage: PYTHONPATH=src python3 scripts/soc_cti_schema_qualification.py out.json [--mec05-migrations DIR]
Requires scripts/lab-postgres.sh init (LAB_DIR, default /var/tmp/veritrace-lab). Never touches a shared database.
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
from veritrace.db import pgwire  # noqa: E402

LAB = Path(os.environ.get("LAB_DIR", "/var/tmp/veritrace-lab"))
DB = "veritrace_upgrade"
REQ = ROOT.parent / "docs" / "cloud" / "soc-cti" / "SOC_CTI_SCHEMA_REQUIREMENTS.sql"
PSQL = "/usr/lib/postgresql/16/bin/psql"


def psql(db: str, sql: str) -> None:
    cmd = f"{PSQL} -h {LAB / 'pgsock'} -p 55432 -U postgres -q -v ON_ERROR_STOP=1 -d {db} -c \"{sql}\""
    subprocess.run(["su", "-s", "/bin/bash", "postgres", "-c", cmd], check=True, capture_output=True)


def secrets() -> dict:
    return dict(line.split("=", 1) for line in (LAB / "secrets.env").read_text().splitlines() if "=" in line)


def conn(user: str, pw: str):
    return pgwire.connect(host="127.0.0.1", port=55432, user=user, database=DB, password=pw)


def apply_baseline(owner, files: list[Path]) -> list[dict]:
    owner.execute("CREATE SCHEMA IF NOT EXISTS vt_meta")
    owner.execute("CREATE TABLE IF NOT EXISTS vt_meta.schema_migration (version integer PRIMARY KEY, name text NOT "
                  "NULL, sha256 text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())")
    out = []
    for f in files:
        data = f.read_bytes()
        owner.execute("BEGIN")
        owner.execute_script(data.decode())
        owner.execute("INSERT INTO vt_meta.schema_migration (version, name, sha256) VALUES ($1,$2,$3)",
                      (int(f.name[:4]), f.stem[5:], hashlib.sha256(data).hexdigest()))
        owner.execute("COMMIT")
        out.append({"file": f.name, "sha256": hashlib.sha256(data).hexdigest()})
    return out


def expect_error(c, sql, params, sqlstate):
    c.execute("BEGIN")
    try:
        c.execute(sql, params)
    except pgwire.DatabaseError as e:
        c.execute("ROLLBACK")
        return e.sqlstate == sqlstate, e.sqlstate
    c.execute("ROLLBACK")
    return False, "NO_ERROR"


def run_checks(owner, app) -> list[dict]:
    ta, tb = str(uuid.uuid4()), str(uuid.uuid4())
    u1, u2 = str(uuid.uuid4()), str(uuid.uuid4())
    for t, slug in ((ta, "soc-a"), (tb, "soc-b")):
        owner.execute("BEGIN")
        owner.execute("SELECT set_config('veritrace.tenant_id', $1, true)", (t,))
        owner.execute("INSERT INTO vt.tenant (tenant_id, slug, display_name) VALUES ($1,$2,$2)", (t, slug))
        owner.execute("COMMIT")
    checks = []

    def ok(cid, desc, passed, observed):
        checks.append({"id": cid, "check": desc, "result": "PASS" if passed else "FAIL", "observed": observed})

    def as_tenant(t):
        app.execute("SELECT set_config('veritrace.tenant_id', $1, false)", (t,))

    d = "sha256:" + "a" * 64
    rule = ("INSERT INTO vt.soc_rule (tenant_id, rule_id, version, definition, digest, state, prepared_by, approved_by)"
            " VALUES ($1,$2,$3,'{}',$4,$5,$6,$7)")
    as_tenant(ta)
    app.execute(rule, (ta, "r1", 1, d, "ACTIVE", u1, u2))
    as_tenant(tb)
    n = app.execute("SELECT count(*) AS n FROM vt.soc_rule").one()["n"]
    ok("S01", "RLS: tenant B sees none of tenant A's rules", n == 0, n)
    p, st = expect_error(app, rule, (ta, "r9", 1, d, "DRAFT", u1, None), "42501")
    ok("S02", "RLS: tenant B cannot insert a row for tenant A", p, st)
    as_tenant(ta)
    p, st = expect_error(app, rule, (ta, "r2", 1, d, "APPROVED", u1, u1), "23514")
    ok("S03", "Rule approver must differ from preparer (CHECK)", p, st)
    p, st = expect_error(app, rule, (ta, "r1", 2, d, "ACTIVE", u1, u2), "23505")
    ok("S04", "One ACTIVE version per rule (unique partial index)", p, st)
    det = ("INSERT INTO vt.soc_detection (tenant_id, detection_id, rule_id, rule_version, rule_digest, family, outcome,"
           " inputs, window_start, window_end, severity, severity_basis, uncertainty, explanation, evaluated_at,"
           " evaluator) VALUES ($1,$2,'r1',1,$3,'EVENT_SIGNATURE','MATCHED','[]',now(),now(),'LOW','b','{}','e',now(),$4)")
    did = str(uuid.uuid4())
    app.execute(det, (ta, did, d, u1))
    p, st = expect_error(app, "UPDATE vt.soc_detection SET explanation='x' WHERE detection_id=$1", (did,), "42501")
    ok("S05", "Detections immutable for runtime role (no UPDATE grant)", p, st)
    owner.execute("SELECT set_config('veritrace.tenant_id', $1, false)", (ta,))
    p, st = expect_error(owner, "DELETE FROM vt.soc_detection WHERE detection_id=$1", (did,), "42501")
    ok("S06", "Detections append-only even for the owner (trigger)", p, st)
    owner.execute("SELECT set_config('veritrace.tenant_id', '', false)")
    alert = ("INSERT INTO vt.soc_alert (tenant_id, alert_id, dedup_key, rule_id, rule_version, family, state, severity,"
             " severity_basis, uncertainty, occurrences, first_seen, last_seen, incident_id) VALUES"
             " ($1,$2,$3,'r1',1,'EVENT_SIGNATURE',$4,'LOW','b','{}',1,now(),now(),NULL)")
    app.execute(alert, (ta, str(uuid.uuid4()), d, "OPEN"))
    p, st = expect_error(app, alert, (ta, str(uuid.uuid4()), d, "OPEN"), "23505")
    ok("S07", "Alert dedup key unique per tenant", p, st)
    p, st = expect_error(app, alert, (ta, str(uuid.uuid4()), "sha256:" + "b" * 64, "ESCALATED"), "23514")
    ok("S08", "ESCALATED alert requires an incident link", p, st)
    app.execute("INSERT INTO vt.cti_collection (tenant_id, collection_id, name, classification, created_by) VALUES"
                " ($1,'col','c','TLP:AMBER',$2)", (ta, u1))
    cti = ("INSERT INTO vt.cti_object (tenant_id, collection_id, stix_id, stix_type, version, digest, object, state,"
           " assertion_kind, source_id, disposition_claim, matchable, received_by, activated_by) VALUES"
           " ($1,'col',$2,$3,'2026-12-02T12:00:00.000Z',$4,'{}',$5,'REPORTED_INDICATOR','s','UNSPECIFIED',true,$6,$7)")
    app.execute(cti, (ta, "indicator--e684614a-d6a7-4869-a56b-55ab31aecd98", "indicator", d, "ACTIVE", u1, u2))
    p, st = expect_error(app, cti, (ta, "report--3d4bb335-94e9-55f1-a2b0-b00a466f6f86", "indicator", d, "ACCEPTED",
                                    u1, None), "23514")
    ok("S09", "STIX identifier prefix must equal type (genuine N07 refused at DB level)", p, st)
    p, st = expect_error(app, cti, (ta, "indicator--not-a-uuid", "indicator", d, "ACCEPTED", u1, None), "23514")
    ok("S10", "STIX identifier must be an RFC 4122 UUID (genuine N05)", p, st)
    p, st = expect_error(app, "UPDATE vt.cti_object SET object='{\"x\":1}' WHERE tenant_id=$1", (ta,), "42501")
    ok("S11", "CTI object bytes immutable for runtime role", p, st)
    app.execute("BEGIN")
    app.execute("UPDATE vt.cti_object SET state='SUPERSEDED', revision=revision+1 WHERE tenant_id=$1", (ta,))
    app.execute("ROLLBACK")
    ok("S12", "CTI lifecycle state remains updatable (column grant)", True, "UPDATE state permitted")
    p, st = expect_error(app, cti, (ta, "indicator--8e2e2d2b-17d4-4cbf-938f-98ee46b3cd3f", "indicator", d, "ACTIVE",
                                    u1, u1), "23514")
    ok("S13", "CTI activation by a distinct reviewer (CHECK)", p, st)
    share = ("INSERT INTO vt.cti_share (tenant_id, intent_id, target_collection, upstream_kind, upstream_commit, audience,"
             " state, requested_by, external_writes) VALUES ($1,$2,'c','RECORDED_GENUINE_REPLAY','0670c345',"
             " ARRAY['org'],$3,$4,$5)")
    app.execute(share, (ta, str(uuid.uuid4()), "BLOCKED", u1, 0))
    p, st = expect_error(app, share, (ta, str(uuid.uuid4()), "QUEUED", u1, 0), "23514")
    ok("S14", "No submission state reachable (write admission not authorized)", p, st)
    p, st = expect_error(app, share, (ta, str(uuid.uuid4()), "BLOCKED", u1, 1), "23514")
    ok("S15", "external_writes must be 0", p, st)
    work = "INSERT INTO vt.work (work_id, tenant_id, kind, subject_id, state) VALUES ($1,$2,$3,$4,'QUEUED')"
    app.execute(work, (str(uuid.uuid4()), ta, "CTI_CORRELATE", str(uuid.uuid4())))
    p, st = expect_error(app, work, (str(uuid.uuid4()), ta, "BCBCTI_SUBMIT", str(uuid.uuid4())), "23514")
    ok("S16", "Outbox accepts SOC kinds and refuses an unlisted write kind", p, st)
    inc = str(uuid.uuid4())
    app.execute("INSERT INTO vt.soc_incident (tenant_id, incident_id, title, state, owner) VALUES ($1,$2,'t','REVIEW',$3)",
                (ta, inc, u1))
    p, st = expect_error(app, "INSERT INTO vt.soc_incident_decision (tenant_id, incident_id, decision_id, case_revision,"
                              " disposition, reason, decided_by, submitted_by, findings) VALUES ($1,$2,$3,1,"
                              "'NOT_AN_INCIDENT','r',$4,$4,'{}')", (ta, inc, str(uuid.uuid4()), u1), "23514")
    ok("S17", "Incident decision by a reviewer distinct from the submitter", p, st)
    p, st = expect_error(app, "INSERT INTO vt.soc_stream (tenant_id, source_id, stream_id, profile_version, semantics,"
                              " grace_policy, clock_qualified) VALUES ($1,'s','x','1','SOMETIMES','{}',true)", (ta,),
                         "23514")
    ok("S18", "Stream semantics constrained to CONTIGUOUS/UNSEQUENCED", p, st)
    app.execute("INSERT INTO vt.soc_stream (tenant_id, source_id, stream_id, profile_version, semantics, grace_policy,"
                " clock_qualified) VALUES ($1,'s','x','1','CONTIGUOUS','{\"fixed\":120000}',true)", (ta,))
    p, st = expect_error(app, "INSERT INTO vt.soc_epoch (tenant_id, source_id, stream_id, epoch_id, authenticated,"
                              " registered_by) VALUES ($1,'s','x','e1',true,$2)", (ta, u1), "23514")
    ok("S19", "Authenticated epoch requires restart evidence reference", p, st)
    p, st = expect_error(app, "INSERT INTO vt.soc_event (tenant_id, event_id, event_revision, observation_id, source_id,"
                              " profile_version, state, parse_state, fields, parse_issues, receipt_time, effective_time,"
                              " effective_basis, clock_quality, attribution, uncertainty, digest) VALUES ($1,$2,1,'o',"
                              "'nosrc','9','CURRENT','PARSED','{}','[]',now(),now(),'RECEIPT','RECEIPT_ONLY','{}','{}',$3)",
                         (ta, str(uuid.uuid4()), d), "23503")
    ok("S20", "Events must reference an approved profile version (FK)", p, st)
    return checks


def qualify(variant: str, files: list[Path]) -> dict:
    sec = secrets()
    psql("postgres", f"DROP DATABASE IF EXISTS {DB} WITH (FORCE)")
    psql("postgres", f"CREATE DATABASE {DB} OWNER veritrace_owner TEMPLATE template0")
    psql("postgres", f"REVOKE ALL ON DATABASE {DB} FROM PUBLIC")
    psql("postgres", f"GRANT CONNECT ON DATABASE {DB} TO veritrace_app")
    psql(DB, "REVOKE CREATE ON SCHEMA public FROM PUBLIC")
    owner = conn("veritrace_owner", sec["VERITRACE_DB_OWNER_PASSWORD"])
    baseline = apply_baseline(owner, files)
    req = REQ.read_bytes()
    owner.execute("BEGIN")
    owner.execute_script(req.decode())
    owner.execute("COMMIT")
    ledger = owner.execute("SELECT version FROM vt_meta.schema_migration ORDER BY version").rows
    app = conn("veritrace_app", sec["VERITRACE_DB_APP_PASSWORD"])
    checks = run_checks(owner, app)
    tables = owner.execute("SELECT count(*) AS n FROM pg_tables WHERE schemaname='vt' AND (tablename LIKE 'soc_%' OR "
                           "tablename LIKE 'cti_%' OR tablename LIKE 'bcbcti_%')").one()["n"]
    forced = owner.execute("SELECT count(*) AS n FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE "
                           "n.nspname='vt' AND c.relkind='r' AND (c.relname LIKE 'soc_%' OR c.relname LIKE 'cti_%' OR "
                           "c.relname LIKE 'bcbcti_%') AND c.relrowsecurity AND c.relforcerowsecurity").one()["n"]
    owner.close()
    app.close()
    psql("postgres", f"DROP DATABASE IF EXISTS {DB} WITH (FORCE)")
    return {"variant": variant, "baseline": baseline, "requirements_sha256": hashlib.sha256(req).hexdigest(),
            "ledger_versions_after": [r[0] for r in ledger], "requirements_registered_in_ledger": False,
            "soc_cti_tables": tables, "tables_with_forced_rls": forced, "checks": checks,
            "passed": sum(c["result"] == "PASS" for c in checks), "total": len(checks)}


def main(argv: list[str]) -> int:
    out = Path(argv[1])
    base_files = sorted((ROOT / "src" / "veritrace" / "migrations").glob("000[1-5]_*.sql"))
    results = [qualify("base-0001-0005", base_files)]
    if "--mec05-migrations" in argv:
        d = Path(argv[argv.index("--mec05-migrations") + 1])
        results.append(qualify("mec05-0001-0006", sorted(d.glob("000[1-6]_*.sql"))))
    server = subprocess.run(["su", "-s", "/bin/bash", "postgres", "-c",
                             f"{PSQL} -h {LAB / 'pgsock'} -p 55432 -U postgres -tAc 'SHOW server_version'"],
                            capture_output=True, text=True).stdout.strip()
    report = {"schema": "veritrace.soc-cti.schema-qualification/1", "postgres": server, "database": DB,
              "results": results,
              "all_passed": all(r["passed"] == r["total"] and r["tables_with_forced_rls"] == r["soc_cti_tables"]
                                for r in results)}
    out.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"postgres": server, "all_passed": report["all_passed"],
                      "results": [(r["variant"], r["passed"], r["total"], r["soc_cti_tables"],
                                   r["tables_with_forced_rls"], r["ledger_versions_after"]) for r in results]}))
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
