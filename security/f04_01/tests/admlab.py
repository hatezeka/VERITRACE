"""Isolated F04.01 laboratory: roles, database and schema on the dedicated cluster (tools/adm_cluster.sh).

Roles mirror the product's split with f0401_* names, so nothing in the product laboratory is touched:
  f0401_owner (schema owner, NOLOGIN), f0401_definer (NOLOGIN BYPASSRLS, owns SECURITY DEFINER functions),
  f0401_app / f0401_worker / f0401_admin (LOGIN, function EXECUTE only), f0401_other (LOGIN, no grants).
Passwords are random, kept in $ADM_DIR/roles.json (0600, outside the repository).
"""
from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
F0401 = HERE.parent
REPO = F0401.parents[1]
sys.path.insert(0, str(REPO / "product" / "src"))   # product pgwire driver (unchanged)
sys.path.insert(0, os.environ.get("VT_ADM_SRC", str(F0401 / "src")))

from veritrace.db import pgwire  # noqa: E402

ADM_DIR = Path(os.environ.get("ADM_DIR", "/var/tmp/veritrace-f0401-pg"))
PORT = int(os.environ.get("ADM_PORT", "55442"))
DB = "vt_adm_test"
SCHEMA = "vt_adm"
SCHEMA_FILE = Path(os.environ.get("VT_ADM_SCHEMA_FILE", REPO / "docs/security/F04.01/F04.01_SCHEMA_REQUIREMENTS.sql"))
CLUSTER = F0401 / "tools" / "adm_cluster.sh"
ROLES = {"OWNER": "f0401_owner", "DEFINER": "f0401_definer", "APP": "f0401_app", "WORKER": "f0401_worker",
         "ADMIN": "f0401_admin"}
TENANT_A = "aaaaaaaa-0000-4000-8000-000000000001"
TENANT_B = "bbbbbbbb-0000-4000-8000-000000000002"
TENANT_C = "cccccccc-0000-4000-8000-000000000003"


def psql(sql: str, db: str = "postgres") -> str:
    p = subprocess.run([str(CLUSTER), "psql", "-qAt", "-d", db], input=sql, capture_output=True, text=True,
                       env=dict(os.environ, ADM_DIR=str(ADM_DIR), ADM_PORT=str(PORT)))
    if p.returncode != 0:
        raise RuntimeError(f"psql failed: {p.stderr.strip()[:500]}")
    return p.stdout


def passwords() -> dict:
    f = ADM_DIR / "roles.json"
    if f.exists():
        return json.loads(f.read_text())
    pw = {r: secrets.token_urlsafe(24) for r in ("f0401_app", "f0401_worker", "f0401_admin", "f0401_other")}
    fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(pw, fh)
    return pw


def ensure_roles_and_db() -> None:
    pw = passwords()
    stmts = ["DO $$ BEGIN"]
    for r in ("f0401_owner", "f0401_definer"):
        stmts.append(f" IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='{r}') THEN CREATE ROLE {r} NOLOGIN; END IF;")
    for r in ("f0401_app", "f0401_worker", "f0401_admin", "f0401_other"):
        stmts.append(f" IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='{r}') THEN "
                     f"CREATE ROLE {r} LOGIN PASSWORD '{pw[r]}'; END IF;")
    stmts.append(" END $$;")
    stmts.append("ALTER ROLE f0401_definer NOLOGIN BYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE;")
    stmts.append("ALTER ROLE f0401_owner NOLOGIN NOBYPASSRLS;")
    stmts.append("GRANT f0401_definer TO f0401_owner;")  # owner may transfer function ownership to the definer
    psql("\n".join(stmts))
    if not psql(f"SELECT 1 FROM pg_database WHERE datname='{DB}'").strip():
        psql(f"CREATE DATABASE {DB} OWNER f0401_owner")
        psql(f"REVOKE ALL ON DATABASE {DB} FROM PUBLIC; "
             f"GRANT CONNECT ON DATABASE {DB} TO f0401_app, f0401_worker, f0401_admin, f0401_other; "
             f"GRANT CREATE ON DATABASE {DB} TO f0401_owner;")


def render_schema(text: str | None = None) -> str:
    text = text if text is not None else SCHEMA_FILE.read_text()
    text = text.replace("{{SCHEMA}}", SCHEMA)
    for k, v in ROLES.items():
        text = text.replace("{{" + k + "}}", v)
    assert "{{" not in text, "unsubstituted placeholder"
    return text


def apply_schema(text: str | None = None) -> None:
    """Fresh schema: drop and re-create exactly as the proposal states, applied as the owner role."""
    body = render_schema(text)
    psql(f"DROP SCHEMA IF EXISTS {SCHEMA} CASCADE; DROP SCHEMA IF EXISTS adm_testing CASCADE;\n"
         f"SET ROLE f0401_owner;\n{body}\n"
         # test-only result table, used to prove that a refused completion rolls back the worker's result
         "CREATE SCHEMA adm_testing;\n"
         "CREATE TABLE adm_testing.results (admission_id uuid PRIMARY KEY, fence bigint NOT NULL, payload text);\n"
         "GRANT USAGE ON SCHEMA adm_testing TO f0401_worker; GRANT SELECT, INSERT ON adm_testing.results TO f0401_worker;\n",
         db=DB)


def connect(role: str, timeout: float = 30.0):
    return pgwire.connect(host="127.0.0.1", port=PORT, user=role, database=DB, password=passwords()[role],
                          timeout=timeout, application_name=f"f0401-{role}")


class Tx:
    """Context manager: BEGIN ... COMMIT (ROLLBACK on exception); optional tenant binding."""

    def __init__(self, role: str, tenant: str | None = None):
        self.role, self.tenant = role, tenant

    def __enter__(self):
        self.c = connect(self.role)
        self.c.execute("BEGIN")
        if self.tenant:
            self.c.execute("SELECT set_config('veritrace.tenant_id', $1, true)", (self.tenant,))
        return self.c

    def __exit__(self, et, ev, tb):
        try:
            self.c.execute("ROLLBACK" if et else "COMMIT")
        finally:
            self.c.close()
        return False


def configure(*, max_running=4, max_queued=100, lease_seconds=30, max_attempts=3, tenants=None):
    from vt_admission import AdmissionStore
    st = AdmissionStore(SCHEMA)
    with Tx("f0401_admin") as t:
        st.set_global_config(t, max_running=max_running, max_queued=max_queued, lease_seconds=lease_seconds,
                             max_attempts=max_attempts, actor="test-admin")
        for tid, q in (tenants or {}).items():
            st.set_tenant_quota(t, tenant_id=tid, actor="test-admin", **q)
    return st


def quota(max_running=2, max_queued=50, byte_budget=10_000_000, window_seconds=3600, max_job_bytes=1_000_000,
          max_run_seconds=300):
    return dict(max_running=max_running, max_queued=max_queued, byte_budget=byte_budget, window_seconds=window_seconds,
                max_job_bytes=max_job_bytes, max_run_seconds=max_run_seconds)


def owner_query(sql: str) -> list[list[str]]:
    out = psql(f"SET ROLE f0401_definer; {sql}", db=DB)
    return [l.split("|") for l in out.strip().splitlines() if l]
