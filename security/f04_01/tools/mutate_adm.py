"""F04.01 targeted mutation testing of the SQL proposal and the Python client/supervisor.

Each mutant weakens exactly one defensive check. The harness writes the mutated copy to a temporary location,
points the tests at it (VT_ADM_SCHEMA_FILE for SQL, VT_ADM_SRC for Python), runs the named test files with -x and a
hard timeout, and records KILLED / KILLED_TIMEOUT / SURVIVED / INVALID (edit did not match exactly once).
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

F0401 = Path(__file__).resolve().parents[1]
REPO = F0401.parents[1]
SQL = REPO / "docs/security/F04.01/F04.01_SCHEMA_REQUIREMENTS.sql"
FUN, MP, OUT = "tests/test_adm_functional.py", "tests/test_adm_multiprocess.py", "tests/test_adm_zz_outage.py"

MUTANTS = [
    # SQL: serialization
    ("S01", "sql", "submit: no global lock",
     "  SELECT * INTO g FROM {{SCHEMA}}.global_config WHERE singleton FOR UPDATE;          -- serialization point 1\n  IF NOT FOUND THEN\n    PERFORM {{SCHEMA}}._log(t, NULL, p_actor, 'SUBMIT'",
     "  SELECT * INTO g FROM {{SCHEMA}}.global_config WHERE singleton;\n  IF NOT FOUND THEN\n    PERFORM {{SCHEMA}}._log(t, NULL, p_actor, 'SUBMIT'", [MP]),
    ("S02", "sql", "lease: no global lock",
     "  SELECT * INTO g FROM {{SCHEMA}}.global_config WHERE singleton FOR UPDATE;          -- serialization point 1\n  IF NOT FOUND THEN RETURN; END IF;",
     "  SELECT * INTO g FROM {{SCHEMA}}.global_config WHERE singleton;\n  IF NOT FOUND THEN RETURN; END IF;", [MP]),
    ("S03", "sql", "lease: DRAINING not counted as running (global)",
     "SELECT count(*) INTO running FROM {{SCHEMA}}.admission a WHERE a.state IN ('LEASED', 'DRAINING');",
     "SELECT count(*) INTO running FROM {{SCHEMA}}.admission a WHERE a.state IN ('LEASED');", [FUN]),
    ("S04", "sql", "complete: fence not checked",
     "            WHEN c.fence <> p_fence THEN 'STALE_FENCE'\n            WHEN c.state = 'DRAINING' THEN 'AUTHORITY_REVOKED_' || c.drain_reason\n            WHEN c.state <> 'LEASED' THEN 'NOT_LEASED'\n            WHEN now_ts >= c.lease_expires_at THEN 'LEASE_EXPIRED'\n            WHEN now_ts >= c.run_deadline THEN 'RUN_DEADLINE_EXCEEDED' END;\n  IF r IS NOT NULL THEN\n    PERFORM {{SCHEMA}}._log(c.tenant_id, p_admission_id, p_worker_id, 'COMPLETE'",
     "            WHEN c.state = 'DRAINING' THEN 'AUTHORITY_REVOKED_' || c.drain_reason\n            WHEN c.state <> 'LEASED' THEN 'NOT_LEASED'\n            WHEN now_ts >= c.lease_expires_at THEN 'LEASE_EXPIRED'\n            WHEN now_ts >= c.run_deadline THEN 'RUN_DEADLINE_EXCEEDED' END;\n  IF r IS NOT NULL THEN\n    PERFORM {{SCHEMA}}._log(c.tenant_id, p_admission_id, p_worker_id, 'COMPLETE'", [FUN]),
    ("S05", "sql", "complete: expired lease accepted",
     "            WHEN now_ts >= c.lease_expires_at THEN 'LEASE_EXPIRED'\n            WHEN now_ts >= c.run_deadline THEN 'RUN_DEADLINE_EXCEEDED' END;\n  IF r IS NOT NULL THEN\n    PERFORM {{SCHEMA}}._log(c.tenant_id, p_admission_id, p_worker_id, 'COMPLETE'",
     "            WHEN false THEN 'LEASE_EXPIRED' END;\n  IF r IS NOT NULL THEN\n    PERFORM {{SCHEMA}}._log(c.tenant_id, p_admission_id, p_worker_id, 'COMPLETE'", [FUN]),
    ("S06", "sql", "heartbeat: revives an expired lease",
     "            WHEN now_ts >= c.lease_expires_at THEN 'LEASE_EXPIRED'\n            WHEN now_ts >= c.run_deadline THEN 'RUN_DEADLINE_EXCEEDED' END;\n  IF r IS NOT NULL THEN\n    PERFORM {{SCHEMA}}._log(c.tenant_id, p_admission_id, p_worker_id, 'HEARTBEAT'",
     "            WHEN now_ts >= c.run_deadline THEN 'RUN_DEADLINE_EXCEEDED' END;\n  IF r IS NOT NULL THEN\n    PERFORM {{SCHEMA}}._log(c.tenant_id, p_admission_id, p_worker_id, 'HEARTBEAT'", [FUN]),
    ("S07", "sql", "cancel: tenant filter removed",
     "WHERE a.admission_id = p_admission_id AND a.tenant_id = t FOR UPDATE;",
     "WHERE a.admission_id = p_admission_id FOR UPDATE;", [FUN]),
    ("S08", "sql", "status: tenant filter removed",
     "FROM {{SCHEMA}}.admission a WHERE a.admission_id = p_admission_id AND a.tenant_id = {{SCHEMA}}._tenant() $$;",
     "FROM {{SCHEMA}}.admission a WHERE a.admission_id = p_admission_id $$;", [FUN]),
    ("S09", "sql", "byte budget ignores the new job's bytes",
     "IF used + p_input_bytes > q.byte_budget THEN", "IF used > q.byte_budget THEN", [FUN]),
    ("S10", "sql", "idempotency ignores request digest",
     "IF ex.request_sha256 = p_request_sha256 AND ex.job_kind", "IF ex.job_kind", [FUN]),
    ("S11", "sql", "confirm_terminated ignores process start time",
     "     OR (p_evidence ->> 'worker_pid_start') IS DISTINCT FROM c.worker_pid_start\n", "", [FUN]),
    ("S12", "sql", "reap releases capacity instead of draining",
     "    UPDATE {{SCHEMA}}.admission a SET state = 'DRAINING', drained_at = now_ts,",
     "    UPDATE {{SCHEMA}}.admission a SET state = 'FINISHED', outcome = 'FAILED', drained_at = now_ts,", [FUN]),
    ("S13", "sql", "missing tenant context defaults to a fixed tenant",
     "  IF v IS NULL THEN RAISE EXCEPTION 'ADM_NO_TENANT_CONTEXT' USING ERRCODE = '42501'; END IF;",
     "  IF v IS NULL THEN v := 'aaaaaaaa-0000-4000-8000-000000000001'; END IF;", [FUN]),
    ("S14", "sql", "lease: per-tenant cap removed",
     "                          WHERE tq.max_running > (SELECT count(*) FROM {{SCHEMA}}.admission b",
     "                          WHERE 1000000 > (SELECT count(*) FROM {{SCHEMA}}.admission b", [FUN, MP]),
    ("S15", "sql", "tenant queue bound removed", "  IF nq >= q.max_queued THEN", "  IF false THEN", [FUN]),
    ("S16", "sql", "global queue bound removed", "  IF gq >= g.max_queued THEN", "  IF false THEN", [FUN]),
    ("S17", "sql", "APP granted quota administration",
     "GRANT EXECUTE ON FUNCTION {{SCHEMA}}.set_tenant_quota(uuid, integer, integer, bigint, integer, bigint, integer, text) TO {{ADMIN}};",
     "GRANT EXECUTE ON FUNCTION {{SCHEMA}}.set_tenant_quota(uuid, integer, integer, bigint, integer, bigint, integer, text) TO {{ADMIN}}, {{APP}};", [FUN]),
    ("S18", "sql", "fixed window (no rollover)",
     "  w := date_bin(make_interval(secs => q.window_seconds), now(), timestamptz '2000-01-01 00:00:00+00');\n  SELECT coalesce",
     "  w := timestamptz '2000-01-01 00:00:00+00';\n  SELECT coalesce", [FUN]),
    ("S19", "sql", "decision log mutable",
     "CREATE TRIGGER decision_no_update BEFORE UPDATE OR DELETE ON {{SCHEMA}}.decision\n    FOR EACH ROW EXECUTE FUNCTION {{SCHEMA}}.decision_immutable();\n",
     "", [FUN]),
    ("S20", "sql", "cancel of a running job releases capacity at once",
     "    UPDATE {{SCHEMA}}.admission a SET state = 'DRAINING', drain_reason = 'CANCELLED', drained_at = clock_timestamp()",
     "    UPDATE {{SCHEMA}}.admission a SET state = 'FINISHED', outcome = 'CANCELLED', drained_at = clock_timestamp()", [FUN]),
    ("S21", "sql", "lease beyond the run deadline",
     "         lease_expires_at = least(now_ts + make_interval(secs => g.lease_seconds),\n                                  now_ts + make_interval(secs => q.max_run_seconds))",
     "         lease_expires_at = now_ts + make_interval(secs => g.lease_seconds)", [FUN]),
    ("S22", "sql", "attempts unbounded", "IF c.drain_reason = 'LEASE_EXPIRED' AND c.attempts < g.max_attempts THEN",
     "IF c.drain_reason = 'LEASE_EXPIRED' THEN", [FUN]),
    # Python
    ("P01", "py", "client swallows database errors (silent fallback)",
     "        except Exception as e:  # noqa: BLE001 - every failure is fail-closed\n            raise AdmissionUnavailable(f\"{type(e).__name__}: {str(e)[:200]}\") from e",
     "        except Exception:  # noqa: BLE001\n            return [{\"decision\": \"QUEUED\", \"reason\": None, \"admission_id\": None, \"retry_after_seconds\": None}]",
     [FUN, OUT], "vt_admission/client.py"),
    ("P02", "py", "supervisor ignores process start time",
     "    if current is None or current != worker_pid_start:", "    if current is None or current != worker_pid_start or True:",
     [MP], "vt_admission/supervisor.py"),
    ("P03", "py", "supervisor trusts other hosts",
     "    if worker_host != local_host:\n        return \"UNOBSERVABLE\"", "    if False:\n        return \"UNOBSERVABLE\"",
     [MP], "vt_admission/supervisor.py"),
    ("P04", "py", "quota refusal mapped away from 429",
     "\"TENANT_QUEUE_FULL\": 429,", "\"TENANT_QUEUE_FULL\": 503,", [FUN], "vt_admission/client.py"),
    ("P05", "py", "set_tenant accepts any string",
     "        if not isinstance(tenant_id, str) or not _UUID_RE.match(tenant_id):", "        if False:",
     [FUN], "vt_admission/client.py"),
]


def run(only=None, timeout=300):
    out = []
    for m in MUTANTS:
        mid, kind, title, old, new, tests = m[:6]
        if only and mid not in only:
            continue
        with tempfile.TemporaryDirectory(prefix=f"adm-{mid}-") as td:
            td = Path(td)
            env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
            if kind == "sql":
                text = SQL.read_text()
                target = td / "schema.sql"
                env["VT_ADM_SCHEMA_FILE"] = str(target)
            else:
                src = td / "src"
                shutil.copytree(F0401 / "src", src, ignore=shutil.ignore_patterns("__pycache__"))
                target = src / m[6]
                text = target.read_text()
                env["VT_ADM_SRC"] = str(src)
            rec = {"id": mid, "kind": kind, "title": title, "tests": tests}
            if text.count(old) != 1:
                rec.update(status="INVALID", matches=text.count(old))
                out.append(rec)
                print(mid, "INVALID", text.count(old), flush=True)
                continue
            target.write_text(text.replace(old, new))
            t0 = time.time()
            try:
                p = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", *tests],
                                   cwd=F0401, env=env, capture_output=True, text=True, timeout=timeout)
                failing = [l.split(" ")[1] for l in p.stdout.splitlines() if l.startswith("FAILED ")]
                rec.update(status="KILLED" if p.returncode == 1 else "SURVIVED" if p.returncode == 0 else f"ERROR_{p.returncode}",
                           exit_code=p.returncode, killing_test=failing[:1],
                           summary=(p.stdout.strip().splitlines() or [""])[-1][:160])
            except subprocess.TimeoutExpired:
                rec.update(status="KILLED_TIMEOUT", exit_code=None)
                subprocess.run([str(F0401 / "tools/adm_cluster.sh"), "start"], capture_output=True)
            rec["seconds"] = round(time.time() - t0, 1)
            print(mid, rec["status"], rec.get("killing_test"), flush=True)
            out.append(rec)
    # leave the cluster running and the schema in its proper (unmutated) state
    subprocess.run([str(F0401 / "tools/adm_cluster.sh"), "start"], capture_output=True)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--only", nargs="*")
    a = ap.parse_args()
    res = run(set(a.only) if a.only else None)
    counts = {}
    for r in res:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    Path(a.out).write_text(json.dumps({"harness": "security/f04_01/tools/mutate_adm.py", "counts": counts,
                                       "mutants": res}, indent=2) + "\n")
    print(json.dumps(counts))


if __name__ == "__main__":
    main()
