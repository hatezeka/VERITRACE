"""Linear, checksummed SQL migrations (single sequence; MEC03 substitute for Alembic).

* Files ``NNNN_name.sql`` in ``veritrace/migrations`` are applied in order as the owner role.
* Each file runs in one transaction together with its ledger row.
* An applied migration whose file checksum changed is a hard error (no silent drift).
* There is exactly one migration sequence; no branching is supported.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from importlib import resources

from . import pgwire

_NAME = re.compile(r"^(\d{4})_([a-z0-9_]+)\.sql$")


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    sql: str
    sha256: str


class MigrationError(RuntimeError):
    pass


def discover() -> list[Migration]:
    out: list[Migration] = []
    for entry in resources.files("veritrace.migrations").iterdir():
        m = _NAME.match(entry.name)
        if not m:
            continue
        data = entry.read_bytes()
        out.append(Migration(int(m.group(1)), m.group(2), data.decode("utf-8"), hashlib.sha256(data).hexdigest()))
    out.sort(key=lambda x: x.version)
    for i, mig in enumerate(out, start=1):
        if mig.version != i:
            raise MigrationError(f"migration sequence gap or duplicate at {mig.version:04d}")
    return out


def _ensure_ledger(conn: pgwire.Connection) -> None:
    conn.execute("CREATE SCHEMA IF NOT EXISTS vt_meta")
    conn.execute("REVOKE ALL ON SCHEMA vt_meta FROM PUBLIC")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS vt_meta.schema_migration ("
        " version integer PRIMARY KEY, name text NOT NULL, sha256 text NOT NULL,"
        " applied_at timestamptz NOT NULL DEFAULT now())")
    # Read-only visibility of migration state for readiness checks.
    conn.execute("GRANT USAGE ON SCHEMA vt_meta TO veritrace_app")
    conn.execute("GRANT SELECT ON vt_meta.schema_migration TO veritrace_app")


def status(conn: pgwire.Connection) -> dict:
    exists = conn.execute("SELECT to_regclass('vt_meta.schema_migration') IS NOT NULL AS e").one()["e"]
    applied = {}
    if exists:
        applied = {r["version"]: r for r in conn.execute(
            "SELECT version, name, sha256, applied_at FROM vt_meta.schema_migration ORDER BY version").dicts()}
    files = discover()
    drift = [m.version for m in files if m.version in applied and applied[m.version]["sha256"] != m.sha256]
    pending = [m.version for m in files if m.version not in applied]
    unknown = [v for v in applied if v not in {m.version for m in files}]
    return {"applied": sorted(applied), "pending": pending, "drift": drift, "unknown_applied": unknown,
            "head": files[-1].version if files else 0, "current": not pending and not drift and not unknown}


def upgrade(conn: pgwire.Connection) -> list[int]:
    if conn.user != "veritrace_owner":
        raise MigrationError("migrations must run as the schema owner role")
    _ensure_ledger(conn)
    st = status(conn)
    if st["drift"] or st["unknown_applied"]:
        raise MigrationError(f"migration drift detected: changed={st['drift']} unknown={st['unknown_applied']}")
    applied: list[int] = []
    for mig in discover():
        if mig.version not in st["pending"]:
            continue
        conn.execute("BEGIN")
        try:
            conn.execute("SELECT pg_advisory_xact_lock(7302601)")  # one migrator at a time
            conn.execute_script(mig.sql)
            conn.execute("INSERT INTO vt_meta.schema_migration (version, name, sha256) VALUES ($1, $2, $3)",
                         (mig.version, mig.name, mig.sha256))
            conn.execute("COMMIT")
        except Exception:
            if not conn.closed:
                conn.execute("ROLLBACK")
            raise
        applied.append(mig.version)
    return applied
