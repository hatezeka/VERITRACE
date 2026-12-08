"""SC-01..SC-20 probes on the evaluated candidate (isolated laboratory only).

Each control gets: the canonical required behaviour, the evidence collected here, and a formal status. Controls
whose behaviour is exercised by black-box scenarios are folded in from those cases by the report builder. An
unavailable test or unassessed dependency is never PASS.
"""
from __future__ import annotations

import csv
import json
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path

from .client import Client


def _psql_app(lab, sql: str, db="veritrace") -> tuple[int, str]:
    sec = dict(ln.split("=", 1) for ln in (lab.lab_dir / "secrets.env").read_text().splitlines() if "=" in ln)
    env = {"PGPASSWORD": sec["VERITRACE_DB_APP_PASSWORD"], "PATH": "/usr/bin:/bin"}
    p = subprocess.run(["/usr/lib/postgresql/16/bin/psql", "-h", "127.0.0.1", "-p", "55432", "-U", "veritrace_app",
                        "-d", db, "-At", "-v", "ON_ERROR_STOP=1", "-c", sql], env=env, capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr).strip()[-400:]


def probes(ctx, lab, repo: Path) -> dict:
    out: dict[str, dict] = {}
    c = Client()

    # SC-01 transport
    host = c.raw("GET", "/health/ready", headers={"Host": "attacker.example"})
    out["SC-01"] = {"observed": {"scheme": "http (plaintext) on 127.0.0.1:8780", "foreign_host_header_status": host.status,
                                 "tls_termination_in_candidate": False,
                                 "f04_reverse_proxy_candidate": "security/f04/deploy/reverse-proxy-tls.nginx.conf (not deployed)"},
                    "status": "NOT_VERIFIED",
                    "reason": "No authenticated transport is configured in the candidate; the F04 TLS proxy is an undeployed "
                              "candidate. Peer identity, expiry and downgrade cannot be exercised."}

    # SC-02 authentication
    bad = c.call("POST", "/api/v1/auth/login", js={"tenant": "lab-alpha", "username": "auditor", "password": "f05-" + secrets.token_hex(8)})
    tok = c.login(ctx.creds, "lab-alpha", "auditor")
    me1 = c.call("GET", "/api/v1/auth/me", tok).status
    lo = c.call("POST", "/api/v1/auth/logout", tok).status
    me2 = c.call("GET", "/api/v1/auth/me", tok).status
    forged = c.call("GET", "/api/v1/auth/me", "f05" + secrets.token_urlsafe(32)).status
    obs = {"failed_login_status": bad.status, "failed_login_token_issued": "token" in (bad.json() or {}),
           "me_before_logout": me1, "logout": lo, "me_after_logout": me2, "forged_bearer": forged}
    ok = bad.status == 401 and not obs["failed_login_token_issued"] and me1 == 200 and me2 == 401 and forged == 401
    out["SC-02"] = {"observed": obs, "status": "PARTIAL" if ok else "FAIL",
                    "reason": "Failed authentication issues no session and revoked sessions are denied. Expiry (TTL >= 60 s "
                              "by configuration) and authenticator revocation of a principal were not exercised."}

    # SC-10 rate limiting (login throttle) on an otherwise unused principal of the second tenant
    codes = []
    for _ in range(8):
        codes.append(c.call("POST", "/api/v1/auth/login",
                            js={"tenant": "lab-bravo", "username": "platform", "password": "wrong-" + secrets.token_hex(4)}).status)
    pw = ctx.creds["tenants"]["lab-bravo"]["principals"]["platform"]["password"]
    good_during = c.call("POST", "/api/v1/auth/login", js={"tenant": "lab-bravo", "username": "platform", "password": pw}).status
    out["SC-10"] = {"observed": {"failed_attempt_statuses": codes, "correct_password_during_lockout": good_during,
                                 "api_quota_429_seen_in_load": None},
                    "status": None, "reason": None}

    # SC-05 row-level security, executed as the runtime role
    a, b = ctx.tenant_id("lab-alpha"), ctx.tenant_id("lab-bravo")
    rls = {}
    rls["role_attrs"] = lab.psql("veritrace", "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname='veritrace_app'")
    rls["tables_without_forced_rls"] = lab.psql(
        "veritrace", "SELECT coalesce(string_agg(c.relname, ','), '') FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "
        "JOIN pg_attribute t ON t.attrelid=c.oid AND t.attname='tenant_id' WHERE n.nspname='vt' AND c.relkind='r' "
        "AND NOT (c.relrowsecurity AND c.relforcerowsecurity)")
    rls["no_context_rows"] = _psql_app(lab, "SELECT count(*) FROM vt.evidence")
    rls["alpha_context_bravo_rows"] = _psql_app(lab, f"SET veritrace.tenant_id='{a}'; SELECT count(*) FROM vt.evidence "
                                                     f"WHERE tenant_id='{b}'")
    rls["alpha_context_own_rows"] = _psql_app(lab, f"SET veritrace.tenant_id='{a}'; SELECT count(*) FROM vt.evidence")
    rls["alpha_context_update_bravo"] = _psql_app(lab, f"SET veritrace.tenant_id='{a}'; UPDATE vt.evidence SET source_id=source_id "
                                                       f"WHERE tenant_id='{b}' RETURNING 1")
    rls["alpha_context_audit_delete"] = _psql_app(lab, f"SET veritrace.tenant_id='{a}'; DELETE FROM vt.audit RETURNING 1")
    out["SC-05"] = {"observed": rls}
    ok = (rls["role_attrs"] == "f|f" and rls["tables_without_forced_rls"] == "" and rls["no_context_rows"][1].endswith("0")
          and rls["alpha_context_bravo_rows"][1].endswith("0") and not rls["alpha_context_own_rows"][1].endswith("\n0")
          and (rls["alpha_context_update_bravo"][0] != 0 or rls["alpha_context_update_bravo"][1] in ("", "UPDATE 0"))
          and rls["alpha_context_audit_delete"][0] != 0)
    out["SC-05"]["status"] = "PASS" if ok else "FAIL"
    out["SC-05"]["reason"] = ("Runtime role has no SUPERUSER/BYPASSRLS; every vt table with tenant_id has FORCE RLS; "
                              "foreign rows invisible and unmodifiable; audit rows not deletable.") if ok else "see observed"

    # SC-06 encryption at rest: search the vault for a fresh plaintext canary
    canary = b"F05-CANARY-" + secrets.token_hex(16).encode()
    eid = ctx.submit(canary + b"\n" * 8, source="f05-sc06").json()["evidence_id"]
    ctx.wait_published(eid)
    found = []
    for p in (lab.lab_dir / "data").rglob("*"):
        if p.is_file() and p.stat().st_size < 50_000_000:
            try:
                if canary in p.read_bytes():
                    found.append(str(p.relative_to(lab.lab_dir)))
            except OSError:
                pass
    out["SC-06"] = {"observed": {"plaintext_canary_files": found[:5]}, "status": "FAIL" if found else "NOT_VERIFIED",
                    "reason": "Original evidence bytes are stored in plaintext in the vault directory (no encryption at "
                              "rest; PD-04 open, documented as a known limitation)." if found else "canary not located"}

    # SC-08 secrets in logs, responses and exported output
    secrets_ = []
    for t in ctx.creds["tenants"].values():
        for pr in t["principals"].values():
            if isinstance(pr, dict) and pr.get("password"):
                secrets_.append(pr["password"])
    sec = dict(ln.split("=", 1) for ln in (lab.lab_dir / "secrets.env").read_text().splitlines() if "=" in ln)
    secrets_ += [v for k, v in sec.items() if "PASSWORD" in k]
    hay = {}
    for name in ("app.log", "double.log", "app.env"):
        p = lab.lab_dir / name
        if p.exists():
            hay[name] = p.read_text(errors="replace")
    for path in ("/api/v1/audit", "/api/v1/users", "/api/v1/system/health", "/health/ready"):
        hay["GET " + path] = c.call("GET", path, ctx.tok("auditor")).body.decode(errors="replace")
    hits = sorted({name for name, text in hay.items() for s in secrets_ if s and s in text})
    tracked = subprocess.run(["git", "-C", str(repo), "grep", "-l", "-I", "-F", "-e", secrets_[0], "HEAD"],
                             capture_output=True, text=True).stdout.strip()
    out["SC-08"] = {"observed": {"surfaces_scanned": sorted(hay), "surfaces_containing_a_lab_secret": hits,
                                 "tracked_files_containing_lab_secret": tracked or None,
                                 "note": "app.env is the deliberate 0600 secret store of the lab profile"},
                    "status": "PASS" if hits in ([], ["app.env"]) and not tracked else "FAIL",
                    "reason": "Generated lab credentials appear only in the 0600 env file; not in logs, API responses or "
                              "tracked files. Exported packages are checked in BB (no credential fields)."}

    # SC-19 separation of duties for package release (custody self-approval is in BB-09)
    e2 = ctx.submit(secrets.token_bytes(64), source="f05-sc19").json()["evidence_id"]
    ctx.wait_published(e2)
    r = c.call("POST", f"/api/v1/evidence/{e2}/packages", ctx.tok("custodian"))
    pid = (r.json() or {}).get("package_id")
    self_appr = c.call("POST", f"/api/v1/packages/{pid}/approve", ctx.tok("custodian")).status
    dl = c.call("GET", f"/api/v1/packages/{pid}/download", ctx.tok("custodian")).status
    # filter client-side: candidates without audit query filters return the unfiltered list
    aud = (c.call("GET", f"/api/v1/audit?resource_id={pid}&limit=200", ctx.tok("auditor")).json() or {}).get("items") or []
    denial = [i for i in aud if str(i.get("resource_id")) == str(pid) and str(i.get("action", "")).startswith("package.approve")
              and i.get("outcome") != "SUCCESS"]
    out["SC-19"] = {"observed": {"self_approval_status": self_appr, "download_before_approval": dl,
                                 "denial_audited": bool(denial),
                                 "audit_entries_for_package": [(i.get("action"), i.get("outcome")) for i in aud
                                                               if str(i.get("resource_id")) == str(pid)]}}

    # SC-03 role matrix: operations granted to each lab role versus the canonical matrix
    out["SC-03"] = role_matrix(ctx, lab, repo)

    # SC-18 retention
    hits = subprocess.run(["grep", "-rIl", "-i", "retention", str(lab.product / "src")], capture_output=True, text=True).stdout
    out["SC-18"] = {"observed": {"retention_code_paths": [Path(x).name for x in hits.split()]},
                    "status": "BLOCKED", "reason": "No retention schedule, legal hold or deletion policy is implemented or "
                                                   "configured in the candidate; nothing to evaluate."}
    return out


def role_matrix(ctx, lab, repo: Path) -> dict:
    """Compare the operations each principal is granted (auth/me) with the canonical ROLE_CAPABILITY_MATRIX.csv through
    the candidate's declared operation->capability map (MEC05 handoff §4)."""
    mat = {}
    with open(repo / "docs/product/ROLE_CAPABILITY_MATRIX.csv", newline="") as fh:
        for row in csv.DictReader(fh):
            vals = list(row.values())
            if vals[3].startswith("GRANTABLE"):
                mat.setdefault((vals[0], vals[1]), set()).add(vals[2])
    code = ("import json,sys;from veritrace import permissions as p;"
            "print(json.dumps({k:[v[0],sorted(v[1])] for k,v in p.OPERATIONS.items()}))")
    r = subprocess.run([sys.executable, "-s", "-c", code], env={"PYTHONPATH": str(lab.product / "src"), "PATH": "/usr/bin:/bin"},
                       capture_output=True, text=True, cwd="/tmp")
    try:
        ops = json.loads(r.stdout)
    except ValueError:
        return {"status": "NOT_VERIFIED", "reason": "operation map not readable: " + r.stderr[-200:]}
    mism = []
    checked = 0
    for user in ("forensic", "custodian", "orgadmin", "auditor", "platform", "collector-01"):
        me = Client().call("GET", "/api/v1/auth/me", ctx.tok(user)).json() or {}
        granted = set(me.get("operations") or [])
        for op, (cap, actions) in ops.items():
            want = any(bool(mat.get((role, cap), set()) & set(actions)) for role in me.get("roles") or [])
            checked += 1
            if want != (op in granted):
                mism.append({"user": user, "roles": me.get("roles"), "operation": op, "matrix": want, "granted": op in granted})
    return {"observed": {"pairs_checked": checked, "mismatches": mism[:40], "mismatch_count": len(mism)},
            "status": "PASS" if not mism and checked else "FAIL",
            "reason": "Granted operations equal the canonical matrix through the declared operation map; live denials are "
                      "exercised in BB-05/BB-09/BB-12."}


def audit_tamper(lab) -> dict:
    """SC-11: tamper with one audit row in the isolated restored copy and require the chain verifier to flag it."""
    env = {**lab.env, "VERITRACE_DB_NAME": "veritrace_upgrade"}
    v0 = subprocess.run(["python3", "-m", "veritrace", "audit", "verify", "--tenant", "lab-alpha"], env=env,
                        cwd=str(lab.product), capture_output=True, text=True, timeout=120)
    try:
        lab.psql("veritrace_upgrade", "SET session_replication_role = replica; UPDATE vt.audit SET outcome = CASE WHEN "
                 "outcome='SUCCESS' THEN 'DENIED' ELSE 'SUCCESS' END WHERE audit_id = (SELECT a.audit_id FROM vt.audit a "
                 "JOIN vt.tenant t ON t.tenant_id=a.tenant_id WHERE t.slug='lab-alpha' ORDER BY a.seq DESC OFFSET 3 LIMIT 1)")
        tamper = "applied (superuser on the isolated restored copy)"
    except subprocess.CalledProcessError as e:
        tamper = "failed: " + (e.stderr or "")[-200:]
    v1 = subprocess.run(["python3", "-m", "veritrace", "audit", "verify", "--tenant", "lab-alpha"], env=env,
                        cwd=str(lab.product), capture_output=True, text=True, timeout=120)
    return {"before_rc": v0.returncode, "before": v0.stdout.strip()[-200:], "tamper": tamper,
            "after_rc": v1.returncode, "after": (v1.stdout + v1.stderr).strip()[-300:]}


def backup_negative(lab, private: Path) -> dict:
    """SC-16 negative: a truncated backup must fail restore verification."""
    dump = lab.lab_dir / "f05-backup" / "veritrace.dump"
    bad = lab.lab_dir / "f05-backup" / "truncated.dump"
    data = dump.read_bytes()
    bad.write_bytes(data[: len(data) // 2])
    os.chmod(bad, 0o644)
    for stmt in ("DROP DATABASE IF EXISTS veritrace_test WITH (FORCE)",
                 "CREATE DATABASE veritrace_test OWNER veritrace_owner TEMPLATE template0"):
        lab.psql("postgres", stmt)
    p = subprocess.run(["su", "-s", "/bin/bash", "postgres", "-c",
                        f"/usr/lib/postgresql/16/bin/pg_restore -h {lab.lab_dir}/pgsock -p 55432 -U postgres -d veritrace_test "
                        f"--exit-on-error {bad}"], capture_output=True, text=True)
    lab.psql("postgres", "DROP DATABASE IF EXISTS veritrace_test WITH (FORCE)")
    return {"truncated_restore_rc": p.returncode, "stderr_tail": p.stderr[-300:]}


def f04_suite(product_dir: Path, f04_dir: Path, out: Path, lab_dir: Path) -> dict:
    """SC-20 coordination with F04: run F04's published security suite against the evaluated product tree.

    The suite has no per-test timeout and a baseline without F04's vault fix blocks forever on a FIFO, so each
    test file runs under a bound; a file that exceeds it is re-run test by test, and a test that exceeds its own
    bound is recorded as HANG (a failure), never skipped."""
    import xml.etree.ElementTree as ET
    env = {**os.environ, "VT_PRODUCT_ROOT": str(product_dir), "LAB_DIR": str(lab_dir), "PYTHONDONTWRITEBYTECODE": "1"}
    results, t0 = {}, time.time()

    def run(target: str, bound: int, tag: str):
        junit = out / f"f04-{tag}.junit.xml"
        junit.unlink(missing_ok=True)
        try:
            p = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", target,
                                f"--junitxml={junit}"], cwd=str(f04_dir), env=env, capture_output=True, text=True,
                               timeout=bound)
            rc = p.returncode
        except subprocess.TimeoutExpired:
            subprocess.run(["pkill", "-f", f"pytest -q -p no:cacheprovider {target}"], capture_output=True)
            return None
        out_ = {}
        if junit.exists():
            ts = ET.parse(junit).getroot()
            ts = ts if ts.tag == "testsuite" else ts.find("testsuite")
            for tc in ts.iter("testcase"):
                name = f"{tc.get('classname')}::{tc.get('name')}"
                out_[name] = ("FAILED" if tc.find("failure") is not None or tc.find("error") is not None
                              else "SKIPPED" if tc.find("skipped") is not None else "PASSED")
        return rc, out_

    for f in sorted((f04_dir / "tests").glob("test_*.py")):
        r = run(f"tests/{f.name}", 420, f.stem)
        if r is not None:
            results.update(r[1])
            continue
        ids = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider",
                              f"tests/{f.name}"], cwd=str(f04_dir), env=env, capture_output=True, text=True).stdout
        for nid in [ln.strip() for ln in ids.splitlines() if "::" in ln]:
            rr = run(nid, 120, "single-" + hashlib_short(nid))
            if rr is None:
                results[nid] = "HANG_TIMEOUT_120S"
            else:
                results.update(rr[1] or {nid: "NO_RESULT"})
    bad = {k: v for k, v in results.items() if v != "PASSED"}
    return {"tests": len(results), "passed": sum(v == "PASSED" for v in results.values()),
            "failures": sum(v in ("FAILED", "NO_RESULT") for v in results.values()),
            "errors": 0, "hangs": sum(v.startswith("HANG") for v in results.values()),
            "skipped": sum(v == "SKIPPED" for v in results.values()), "non_passing": bad,
            "seconds": round(time.time() - t0, 1)}


def hashlib_short(s: str) -> str:
    import hashlib
    return hashlib.sha256(s.encode()).hexdigest()[:10]
