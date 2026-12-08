"""Backup and isolated-restore qualification on the laboratory cluster.

Data is produced through the real API (TLS launcher, login, evidence intake), so the backup contains real
tenant rows, hash-chained audit entries and content-addressed vault objects. The restore goes to a scratch
database on the same isolated cluster and is dropped afterwards. Tampering cases must fail verification.
"""
from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

from conftest import (F0402, LAB, PRODUCT, WAIVER, clean_env, launcher_cmd, record, wait_port)

OUT = Path("/var/backups/vt-f0402")
RESULTS: dict = {}


def _https(port, ca, method, path, body=b"", headers=None):
    ctx = ssl.create_default_context(cafile=ca)
    h = {"Host": "127.0.0.1", "Connection": "close", "Content-Length": str(len(body)), **(headers or {})}
    req = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items()) + "\r\n"
    with socket.create_connection(("127.0.0.1", port), timeout=15) as raw, \
            ctx.wrap_socket(raw, server_hostname="127.0.0.1") as s:
        s.sendall(req.encode() + body)
        data = b""
        while chunk := s.recv(65536):
            data += chunk
    head, _, payload = data.partition(b"\r\n\r\n")
    return int(head.split()[1]), payload


def _tool(*args):
    cp = subprocess.run([sys.executable, "-I", "-c",
                         f"import sys;sys.path.insert(0,{str(F0402 / 'src')!r});from vt_deploy.backup import main;"
                         "sys.exit(main(sys.argv[1:]))", *args], capture_output=True, text=True, timeout=300)
    try:
        return cp.returncode, json.loads(cp.stdout)
    except ValueError:
        return cp.returncode, {"raw": cp.stdout + cp.stderr}


COMMON = ["--product-root", str(PRODUCT), "--socket", str(LAB / "pgsock"), "--port", "55432",
          "--db-user", "postgres", "--run-as", "postgres"]


@pytest.fixture(scope="module")
def populated(deploy_lab, tls_material):
    p = subprocess.Popen(launcher_cmd(deploy_lab, tls_material), env=clean_env(VT_DEPLOY_PG_WAIVER=WAIVER),
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        assert wait_port(deploy_lab["port"], p)
        ids = []
        for tenant in ("t-alpha", "t-bravo"):
            st, body = _https(deploy_lab["port"], tls_material["ca"], "POST", "/api/v1/auth/login",
                              json.dumps({"tenant": tenant, "username": "forensic",
                                          "password": f"pw-{tenant}-forensic-0123456789"}).encode(),
                              {"Content-Type": "application/json"})
            assert st == 200, body
            tok = json.loads(body)["token"]
            for i in range(2):
                st, body = _https(deploy_lab["port"], tls_material["ca"], "POST",
                                  "/api/v1/evidence?source_id=f0402-backup&media_type=text/plain",
                                  f"F04.02 backup qualification {tenant} {i} {uuid.uuid4()}".encode(),
                                  {"Authorization": f"Bearer {tok}", "Content-Type": "text/plain",
                                   "Idempotency-Key": f"k-{uuid.uuid4().hex[:12]}"})
                assert st == 201, body
                ids.append(json.loads(body)["evidence_id"])
    finally:
        p.send_signal(signal.SIGTERM)
        p.wait(30)
    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(mode=0o700, parents=True)
    return ids


def test_backup_and_isolated_restore_verify(deploy_lab, populated):
    rc, b = _tool("backup", *COMMON, "--db", "veritrace", "--data-dir", str(deploy_lab["data"]),
                  "--out-dir", str(OUT))
    assert rc == 0, b
    d = Path(b["backup_dir"])
    assert oct(d.stat().st_mode & 0o777) == "0o700"
    assert all(oct((d / f).stat().st_mode & 0o777) == "0o600" for f in ("db.dump", "vault.tar"))
    assert b["vault_objects"] == 4 and b["row_counts"]["vt.evidence"] == 4
    rc, v = _tool("verify", *COMMON, "--backup-dir", str(d), "--scratch-db", "veritrace_restore_check")
    assert rc == 0 and v["ok"], v
    assert v["audit_tenants"] == 2 and v["vault_objects_restored"] == 4
    left = subprocess.run(["runuser", "-u", "postgres", "--", "/usr/lib/postgresql/16/bin/psql", "-h",
                           str(LAB / "pgsock"), "-p", "55432", "-At", "-d", "postgres", "-c",
                           "SELECT count(*) FROM pg_database WHERE datname='veritrace_restore_check'"],
                          capture_output=True, text=True, cwd="/").stdout.strip()
    assert left == "0"
    RESULTS["backup"] = b
    RESULTS["verify"] = v
    RESULTS["scratch_db_dropped"] = True


def test_tampered_backups_fail_verification(deploy_lab, populated, tmp_path):
    src = sorted(OUT.iterdir())[-1]
    out = {}
    # 1. one byte of the dump changed
    t1 = tmp_path / "t1"
    shutil.copytree(src, t1)
    raw = bytearray((t1 / "db.dump").read_bytes())
    raw[len(raw) // 2] ^= 0xFF
    (t1 / "db.dump").write_bytes(bytes(raw))
    rc, v = _tool("verify", *COMMON, "--backup-dir", str(t1))
    assert rc == 1 and v["checks"]["artifact_hashes"] is False
    out["dump_byte_flip"] = v["checks"]
    # 2. dump changed and MANIFEST.json updated, but not MANIFEST.json.sha256
    t2 = tmp_path / "t2"
    shutil.copytree(t1, t2)
    m = json.loads((t2 / "MANIFEST.json").read_text())
    import hashlib
    m["files"]["db.dump"]["sha256"] = hashlib.sha256((t2 / "db.dump").read_bytes()).hexdigest()
    (t2 / "MANIFEST.json").write_text(json.dumps(m, indent=1, sort_keys=True) + "\n")
    rc, v = _tool("verify", *COMMON, "--backup-dir", str(t2))
    assert rc == 1 and v["checks"]["manifest_hash"] is False
    out["manifest_rewritten"] = v["checks"]
    # 3. restoring over the source database is refused
    rc, v = _tool("verify", *COMMON, "--backup-dir", str(src), "--scratch-db", "veritrace")
    assert rc == 2 and "SCRATCH_EQUALS_SOURCE" in v["error"]
    out["restore_over_source"] = v["error"]
    RESULTS["tamper"] = out
    RESULTS["limitation"] = ("An attacker able to rewrite the dump, MANIFEST.json and MANIFEST.json.sha256 together "
                             "defeats these checks; BKP-REQ-03 requires the manifest digest to be stored or signed "
                             "outside the backup destination.")


def test_zz_record():
    record("backup_recovery.json", RESULTS)
