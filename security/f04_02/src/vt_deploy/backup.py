"""Backup and isolated restore verification for a VERITRACE installation (SC-16 candidate).

backup   pg_dump (custom format) of the product database + a tar of committed vault objects (staging excluded,
         symlinks and special files refused) + MANIFEST.json (SHA-256 and size of every artifact, server and
         tool versions, per-table row counts, per-tenant audit-chain heads) + MANIFEST.json.sha256.
         Output directory and files are 0700/0600. Nothing is encrypted: backup encryption needs a key-custody
         decision (PD-04 class) and an independent destination (P03.05); see KMR-07 in the F04.02 report.

verify   recomputes every artifact hash, restores the dump into a fresh scratch database (never the source),
         compares per-table row counts, recomputes every tenant's audit chain with the product's own entry
         function, extracts the vault into a scratch directory and re-hashes every object against its
         content address, then drops the scratch database. Exit 0 only if everything matches.

The database operations run as an operator account through the local socket (``--run-as`` selects the OS
user for peer authentication). Superuser or BYPASSRLS is required to read every tenant's rows: FORCE RLS
applies to the schema owner too. A dedicated backup role is an operations requirement (BKP-REQ-01), not a
product migration.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

PG_BIN = "/usr/lib/postgresql/16/bin"
COUNT_SQL = (
    "SELECT n.nspname || '.' || c.relname AS t, (xpath('/row/c/text()', query_to_xml(format("
    "'select count(*) as c from %I.%I', n.nspname, c.relname), false, true, '')))[1]::text::bigint AS c "
    "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
    "WHERE n.nspname IN ('vt', 'vt_meta') AND c.relkind = 'r' ORDER BY 1")


class BackupError(RuntimeError):
    pass


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _cmd(run_as: str | None, argv: list[str]) -> list[str]:
    return (["runuser", "-u", run_as, "--"] if run_as and os.geteuid() == 0 else []) + argv


def _run(run_as, argv, **kw) -> subprocess.CompletedProcess:
    kw.setdefault("cwd", "/")
    cp = subprocess.run(_cmd(run_as, argv), capture_output=True, text=True, **kw)
    if cp.returncode != 0:
        raise BackupError(f"{os.path.basename(argv[0])} exit {cp.returncode}: {cp.stderr.strip()[:400]}")
    return cp


def _run_io(run_as, argv, *, stdin=None, stdout=None) -> None:
    """Stream a binary dump through this process so the operator account never needs the destination path."""
    cp = subprocess.run(_cmd(run_as, argv), stdin=stdin, stdout=stdout, stderr=subprocess.PIPE, cwd="/")
    if cp.returncode != 0:
        raise BackupError(f"{os.path.basename(argv[0])} exit {cp.returncode}: "
                          f"{cp.stderr.decode(errors='replace').strip()[:400]}")


def _psql(a, db: str, sql: str) -> str:
    return _run(a.run_as, [f"{a.pg_bin}/psql", "-h", a.socket, "-p", str(a.port), "-U", a.db_user, "-d", db,
                           "-X", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-c", sql]).stdout


def _row_counts(a, db: str) -> dict[str, int]:
    out = {}
    for line in _psql(a, db, COUNT_SQL).splitlines():
        if "|" in line:
            t, c = line.split("|")
            out[t] = int(c)
    return out


def _audit_heads(a, db: str) -> dict:
    """Recompute every tenant chain with the product's own function, in a child as the operator user."""
    code = (
        "import json,sys;sys.path.insert(0,sys.argv[1]);"
        "from veritrace.db import pgwire;from veritrace import audit as A\n"
        "c=pgwire.connect(host=sys.argv[2],port=int(sys.argv[3]),user=sys.argv[4],database=sys.argv[5],"
        "application_name='veritrace-backup-verify')\n"
        "class T:\n  q=lambda self,s,*p:c.execute(s,p).dicts()\n"
        "out={}\n"
        "for r in c.execute('SELECT tenant_id AS id FROM vt.tenant ORDER BY tenant_id').dicts():\n"
        "  out[str(r['id'])]=A.verify_chain(T(),r['id'])\n"
        "print(json.dumps(out))")
    cp = _run(a.run_as, [sys.executable, "-I", "-c", code, str(Path(a.product_root) / "src"), a.socket,
                         str(a.port), a.db_user, db])
    return json.loads(cp.stdout)


def _tar_vault(data_dir: Path, out: Path) -> int:
    objects = data_dir / "objects"
    n = 0
    with tarfile.open(out, "w", format=tarfile.PAX_FORMAT) as tf:
        if objects.exists():
            for p in sorted(objects.rglob("*")):
                st = os.lstat(p)
                if stat.S_ISLNK(st.st_mode) or not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
                    raise BackupError(f"VAULT_UNSAFE_ENTRY: {p.relative_to(data_dir)}")
                if stat.S_ISREG(st.st_mode):
                    ti = tf.gettarinfo(str(p), arcname=str(p.relative_to(data_dir)))
                    ti.uid = ti.gid = 0
                    ti.uname = ti.gname = ""
                    ti.mode = 0o600
                    with open(p, "rb") as fh:
                        tf.addfile(ti, fh)
                    n += 1
    return n


def cmd_backup(a) -> dict:
    os.umask(0o077)
    stamp = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = Path(a.out_dir) / f"veritrace-{a.db}-{stamp}"
    dest.mkdir(mode=0o700, parents=False, exist_ok=False)
    dump = dest / "db.dump"
    fd = os.open(dump, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as fh:
        _run_io(a.run_as, [f"{a.pg_bin}/pg_dump", "-h", a.socket, "-p", str(a.port), "-U", a.db_user, "-d", a.db,
                           "-Fc", "--no-password"], stdout=fh)
    vault = dest / "vault.tar"
    objects = _tar_vault(Path(a.data_dir), vault) if a.data_dir else 0
    manifest = {
        "schema": "veritrace.f0402.backup-manifest/v1",
        "created_at": stamp, "database": a.db,
        "server_version": _psql(a, a.db, "SHOW server_version").strip(),
        "pg_dump_version": _run(None, [f"{a.pg_bin}/pg_dump", "--version"]).stdout.strip(),
        "row_counts": _row_counts(a, a.db),
        "audit_chains": _audit_heads(a, a.db),
        "vault_objects": objects,
        "encryption": "NONE (KMR-07: requires approved key custody and an independent destination)",
        "files": {},
    }
    for f in (dump, vault) if a.data_dir else (dump,):
        os.chmod(f, 0o600)
        manifest["files"][f.name] = {"sha256": _sha256(f), "bytes": f.stat().st_size}
    mpath = dest / "MANIFEST.json"
    mpath.write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")
    (dest / "MANIFEST.json.sha256").write_text(f"{_sha256(mpath)}  MANIFEST.json\n")
    return {"backup_dir": str(dest), "manifest_sha256": _sha256(mpath), **{k: manifest[k] for k in
            ("row_counts", "vault_objects", "server_version")}}


def cmd_verify(a) -> dict:
    src = Path(a.backup_dir)
    res: dict = {"backup_dir": str(src), "checks": {}}
    mpath = src / "MANIFEST.json"
    want = (src / "MANIFEST.json.sha256").read_text().split()[0]
    res["checks"]["manifest_hash"] = _sha256(mpath) == want
    m = json.loads(mpath.read_text())
    res["checks"]["artifact_hashes"] = all(_sha256(src / n) == f["sha256"] for n, f in m["files"].items())
    if not (res["checks"]["manifest_hash"] and res["checks"]["artifact_hashes"]):
        res["ok"] = False
        return res
    scratch = a.scratch_db
    if scratch == m["database"]:
        raise BackupError("SCRATCH_EQUALS_SOURCE: refusing to restore over the source database")
    _psql(a, "postgres", f'DROP DATABASE IF EXISTS "{scratch}" WITH (FORCE)')
    _psql(a, "postgres", f'CREATE DATABASE "{scratch}" OWNER veritrace_owner TEMPLATE template0')
    try:
        with open(src / "db.dump", "rb") as fh:
            _run_io(a.run_as, [f"{a.pg_bin}/pg_restore", "-h", a.socket, "-p", str(a.port), "-U", a.db_user,
                               "-d", scratch, "--exit-on-error", "--no-password"], stdin=fh)
        counts = _row_counts(a, scratch)
        res["checks"]["row_counts_match"] = counts == m["row_counts"]
        res["restored_row_counts_total"] = sum(counts.values())
        chains = _audit_heads(a, scratch)
        res["checks"]["audit_chains_valid"] = all(c.get("valid") for c in chains.values())
        res["checks"]["audit_heads_match"] = chains == m["audit_chains"]
        res["audit_tenants"] = len(chains)
    finally:
        if not a.keep_scratch:
            _psql(a, "postgres", f'DROP DATABASE IF EXISTS "{scratch}" WITH (FORCE)')
    if "vault.tar" in m["files"]:
        tmp = Path(tempfile.mkdtemp(prefix="vt-restore-"))
        try:
            bad, n = [], 0
            with tarfile.open(src / "vault.tar") as tf:
                tf.extractall(tmp, filter="data")
            for p in (tmp / "objects").rglob("*") if (tmp / "objects").exists() else []:
                if p.is_file():
                    n += 1
                    if _sha256(p) != p.name:
                        bad.append(str(p.relative_to(tmp)))
            res["checks"]["vault_objects_content_addressed"] = not bad and n == m["vault_objects"]
            res["vault_objects_restored"] = n
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    res["ok"] = all(res["checks"].values())
    return res


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="vt-backup")
    p.add_argument("command", choices=["backup", "verify"])
    p.add_argument("--product-root", required=True)
    p.add_argument("--socket", required=True, help="PostgreSQL Unix socket directory")
    p.add_argument("--port", type=int, default=5432)
    p.add_argument("--db-user", default="postgres")
    p.add_argument("--run-as", help="OS user for peer authentication (when started as root)")
    p.add_argument("--pg-bin", default=PG_BIN)
    p.add_argument("--db", default="veritrace")
    p.add_argument("--data-dir")
    p.add_argument("--out-dir")
    p.add_argument("--backup-dir")
    p.add_argument("--scratch-db", default="veritrace_restore_check")
    p.add_argument("--keep-scratch", action="store_true")
    a = p.parse_args(argv)
    try:
        out = cmd_backup(a) if a.command == "backup" else cmd_verify(a)
    except (BackupError, OSError, KeyError, json.JSONDecodeError) as e:
        print(json.dumps({"ok": False, "error": f"{type(e).__name__}: {e}"}))
        return 2
    print(json.dumps(out, indent=1, sort_keys=True))
    return 0 if out.get("ok", True) else 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
