"""F04.02 qualification fixtures.

Runtime tests use the isolated laboratory PostgreSQL cluster created by product/scripts/lab-postgres.sh (LAB_DIR,
default /var/tmp/veritrace-lab) and recreate ONLY its disposable ``veritrace`` database. They start the
published product (VT_PRODUCT_ROOT, default ../../product) through the F04.02 launcher as the ``veritrace``
service account. They skip - never fake - when root, the cluster or the service account is unavailable.

All certificates are generated per session by a labelled TEST CA ("VERITRACE F04.02 TEST CA - NOT FOR
PRODUCTION"). No genuine Registry, STIX or chain endpoint is configured or contacted.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import pwd
import shutil
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
F0402 = HERE.parent
REPO = F0402.parents[1]
PRODUCT = Path(os.environ.get("VT_PRODUCT_ROOT", REPO / "product")).resolve()
LAB = Path(os.environ.get("LAB_DIR", "/var/tmp/veritrace-lab"))
BASE = Path(os.environ.get("VT_F0402_BASE", "/var/lib/vt-f0402"))
ETC = Path(os.environ.get("VT_F0402_ETC", "/etc/vt-f0402"))
LOGDIR = Path(os.environ.get("VT_F0402_LOG", "/var/log/vt-f0402"))
DB = "veritrace"
SERVICE = "veritrace"
WAIVER = ("CVE-2026-120154: isolated cloud laboratory cluster is Ubuntu 16.15-0ubuntu0.24.04.1 and cannot be "
          "upgraded here (package network refused); not a production waiver")

sys.path.insert(0, str(F0402 / "src"))
sys.path.insert(0, str(PRODUCT / "src"))


def psql(db: str, *sql: str) -> str:
    args = ["/usr/lib/postgresql/16/bin/psql", "-h", str(LAB / "pgsock"), "-p", "55432", "-U", "postgres", "-X",
            "-A", "-t", "-q", "-v", "ON_ERROR_STOP=1", "-d", db]
    for s in sql:
        args += ["-c", s]
    return subprocess.run(["runuser", "-u", "postgres", "--", *args], check=True, capture_output=True,
                          text=True).stdout


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _secrets() -> dict:
    p = LAB / "secrets.env"
    if not p.exists():
        pytest.skip("laboratory PostgreSQL cluster not initialized")
    return dict(line.split("=", 1) for line in p.read_text().splitlines() if "=" in line)


def _make_tls(d: Path) -> dict:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    import ipaddress

    now = dt.datetime.now(dt.timezone.utc)

    def name(cn):
        return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "VERITRACE F04.02 TEST CA - NOT FOR PRODUCTION"),
                          x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    def write_key(k, p):
        p.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
        os.chmod(p, 0o600)

    def ca(cn):
        k = ec.generate_private_key(ec.SECP256R1())
        c = (x509.CertificateBuilder().subject_name(name(cn)).issuer_name(name(cn)).public_key(k.public_key())
             .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5))
             .not_valid_after(now + dt.timedelta(days=2))
             .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
             .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), critical=False)
             .sign(k, hashes.SHA256()))
        return k, c

    def leaf(cak, cac, cn, server: bool, days=2, start=None):
        k = ec.generate_private_key(ec.SECP256R1())
        b = (x509.CertificateBuilder().subject_name(name(cn)).issuer_name(cac.subject).public_key(k.public_key())
             .serial_number(x509.random_serial_number())
             .not_valid_before(start or (now - dt.timedelta(minutes=5)))
             .not_valid_after((start or now) + dt.timedelta(days=days))
             .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), critical=False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(cak.public_key()), critical=False)
             .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if server
                                                   else ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False))
        if server:
            b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),
                                                             x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                                critical=False)
        return k, b.sign(cak, hashes.SHA256())

    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    out = {}
    cak, cac = ca("vt-f0402-test-server-ca")
    (d / "ca.pem").write_bytes(cac.public_bytes(serialization.Encoding.PEM))
    sk, sc = leaf(cak, cac, "127.0.0.1", True)
    (d / "server.pem").write_bytes(sc.public_bytes(serialization.Encoding.PEM))
    write_key(sk, d / "server.key")
    ek, ec_ = leaf(cak, cac, "expired", True, days=1, start=now - dt.timedelta(days=10))
    (d / "expired.pem").write_bytes(ec_.public_bytes(serialization.Encoding.PEM))
    write_key(ek, d / "expired.key")
    ccak, ccac = ca("vt-f0402-test-client-ca")
    (d / "client-ca.pem").write_bytes(ccac.public_bytes(serialization.Encoding.PEM))
    ck, cc = leaf(ccak, ccac, "vt-proxy-client", False)
    (d / "client.pem").write_bytes(cc.public_bytes(serialization.Encoding.PEM))
    write_key(ck, d / "client.key")
    for k in ("ca", "server", "expired", "client-ca", "client"):
        out[k] = str(d / f"{k}.pem")
    out.update(server_key=str(d / "server.key"), expired_key=str(d / "expired.key"), client_key=str(d / "client.key"))
    return out


@pytest.fixture(scope="session")
def tls_material(tmp_path_factory):
    return _make_tls(tmp_path_factory.mktemp("tls"))


@pytest.fixture(scope="session")
def deploy_lab():
    return setup_deploy_lab()


def setup_deploy_lab() -> dict:
    if os.geteuid() != 0:
        pytest.skip("runtime qualification needs root to create the service layout and drop privileges")
    try:
        svc = pwd.getpwnam(SERVICE)
    except KeyError:
        pytest.skip("service account 'veritrace' does not exist")
    sec = _secrets()
    try:
        psql("postgres", f"DROP DATABASE IF EXISTS {DB} WITH (FORCE)",
             f"CREATE DATABASE {DB} OWNER veritrace_owner TEMPLATE template0",
             f"REVOKE ALL ON DATABASE {DB} FROM PUBLIC", f"GRANT CONNECT ON DATABASE {DB} TO veritrace_app")
        psql(DB, "REVOKE CREATE ON SCHEMA public FROM PUBLIC")
    except (subprocess.CalledProcessError, FileNotFoundError) as e:
        pytest.skip(f"cannot recreate the disposable laboratory database: {e}")
    from veritrace import cli
    from veritrace.db import migrate, pgwire
    from veritrace.keys import Keyring, init_keys

    for p in (BASE, ETC, LOGDIR):
        if p.exists():
            shutil.rmtree(p)
    BASE.mkdir(mode=0o755)
    data = BASE / "data"
    data.mkdir(mode=0o700)
    ETC.mkdir(mode=0o755)
    LOGDIR.mkdir(mode=0o700)
    os.chown(LOGDIR, svc.pw_uid, svc.pw_gid)

    owner = pgwire.connect(host="127.0.0.1", port=55432, user="veritrace_owner", database=DB,
                           password=sec["VERITRACE_DB_OWNER_PASSWORD"])
    migrate.upgrade(owner)
    init_keys(data)
    cli._tx(owner)
    for e in Keyring(data).public_trust_entries():
        owner.execute("INSERT INTO vt.keyref (key_id, algorithm, public_key, purpose, policy) VALUES ($1,'Ed25519',$2,$3,$4)",
                      (e["key_id"], bytes.fromhex(e["public_key_hex"]), e["purpose"], e["policy"]))
    owner.execute("COMMIT")
    creds = {}
    for slug in ("t-alpha", "t-bravo"):
        tid = cli.create_tenant(owner, slug, slug)
        creds[slug] = {"tenant_id": tid}
        for user, _d, roles, kind in cli.DEMO_PRINCIPALS:
            cli.create_principal(owner, tid, user, user, roles, f"pw-{slug}-{user}-0123456789", kind)
    owner.close()
    subprocess.run(["chown", "-R", f"{svc.pw_uid}:{svc.pw_gid}", str(data)], check=True)

    port = free_port()
    env_file = ETC / "veritrace.env"
    env_file.write_text("\n".join([
        "VERITRACE_DB_HOST=127.0.0.1", "VERITRACE_DB_PORT=55432", f"VERITRACE_DB_NAME={DB}",
        "VERITRACE_DB_APP_USER=veritrace_app", f"VERITRACE_DB_APP_PASSWORD={sec['VERITRACE_DB_APP_PASSWORD']}",
        f"VERITRACE_DATA_DIR={data}", "VERITRACE_BIND_HOST=127.0.0.1", f"VERITRACE_BIND_PORT={port}",
        "VERITRACE_WORKER_ENABLED=false"]) + "\n")
    os.chmod(env_file, 0o600)
    return {"svc": svc, "data": data, "env_file": str(env_file), "port": port, "secrets": sec,
            "audit": str(LOGDIR / "deploy-audit.jsonl"), "creds": creds}


def launcher_cmd(lab: dict, tls: dict | None, *extra: str, env_file: str | None = None,
                 audit: str | None = None) -> list[str]:
    cmd = [sys.executable, "-I", str(F0402 / "bin" / "vt-launch"), "--product-root", str(PRODUCT),
           "--env-file", env_file or lab["env_file"], "--audit-log", audit or lab["audit"], "--user", SERVICE,
           "--no-worker", "--graceful-timeout", "10"]
    if tls:
        cmd += ["--tls-cert", tls["server"], "--tls-key", tls["server_key"]]
    return cmd + list(extra)


def clean_env(**extra) -> dict:
    keep = {k: v for k, v in os.environ.items() if k in ("PATH", "LANG", "LC_ALL")}
    keep.update(extra)
    return keep


def wait_port(port: int, proc: subprocess.Popen, timeout: float = 30.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if proc.poll() is not None:
            return False
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.3).close()
            return True
        except OSError:
            time.sleep(0.1)
    return False


def https_get(port: int, path: str, ca: str, *, cert=None, key=None, timeout=10) -> tuple[int, dict | str]:
    ctx = ssl.create_default_context(cafile=ca)
    if cert:
        ctx.load_cert_chain(cert, key)
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname="127.0.0.1") as s:
            s.sendall(f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode())
            data = b""
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    status = int(head.split()[1])
    try:
        return status, json.loads(body)
    except ValueError:
        return status, body.decode(errors="replace")


def audit_records(path: str) -> list[dict]:
    return [json.loads(x) for x in Path(path).read_text().splitlines() if x.strip()]


EVIDENCE_DIR = Path(os.environ.get("VT_F0402_EVIDENCE", REPO / "docs" / "evidence" / "F04.02"))


def record(name: str, obj) -> None:
    """Write observed runtime facts to docs/evidence/F04.02 (only when VT_F0402_RECORD=1)."""
    if os.environ.get("VT_F0402_RECORD") != "1":
        return
    import hashlib
    h = hashlib.sha256()
    for f in sorted((PRODUCT / "src").rglob("*.py")):
        h.update(str(f.relative_to(PRODUCT)).encode() + b"\0" + hashlib.sha256(f.read_bytes()).digest())
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    wrapped = {"product_root": str(PRODUCT), "product_src_py_sha256": h.hexdigest(), "observations": obj}
    (EVIDENCE_DIR / name).write_text(json.dumps(wrapped, indent=1, sort_keys=True, default=str) + "\n")
