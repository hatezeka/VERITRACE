"""Integration fixtures against a real PostgreSQL 16 cluster and the labelled Registry TEST DOUBLE.

Requires the laboratory cluster from ``scripts/lab-postgres.sh init`` (LAB_DIR, default
/var/tmp/veritrace-lab) and permission to run ``psql`` as the postgres OS user to create a
disposable ``veritrace_test`` database. Tests skip (never fake) when this is unavailable.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "lab"))

LAB = Path(os.environ.get("LAB_DIR", "/var/tmp/veritrace-lab"))
TEST_DB = "veritrace_test"


def _secrets() -> dict:
    p = LAB / "secrets.env"
    if not p.exists():
        pytest.skip("laboratory PostgreSQL cluster not initialized")
    return dict(line.split("=", 1) for line in p.read_text().splitlines() if "=" in line)


def _psql(db: str, *sql: str) -> None:
    args = ["/usr/lib/postgresql/16/bin/psql", "-h", str(LAB / "pgsock"), "-p", "55432", "-U", "postgres", "-q",
            "-v", "ON_ERROR_STOP=1", "-d", db]
    for s in sql:
        args += ["-c", s]
    subprocess.run(["su", "-s", "/bin/bash", "postgres", "-c", " ".join(f"'{a}'" if " " in a else a for a in args)],
                   check=True, capture_output=True)


@pytest.fixture(scope="session")
def lab_env(tmp_path_factory):
    sec = _secrets()
    try:
        _psql("postgres", f"DROP DATABASE IF EXISTS {TEST_DB} WITH (FORCE)",
              f"CREATE DATABASE {TEST_DB} OWNER veritrace_owner TEMPLATE template0",
              f"REVOKE ALL ON DATABASE {TEST_DB} FROM PUBLIC", f"GRANT CONNECT ON DATABASE {TEST_DB} TO veritrace_app")
        _psql(TEST_DB, "REVOKE CREATE ON SCHEMA public FROM PUBLIC")
    except (subprocess.CalledProcessError, FileNotFoundError) as e:
        pytest.skip(f"cannot create disposable test database: {e}")
    from veritrace.db import migrate, pgwire
    from veritrace import cli
    data = tmp_path_factory.mktemp("data")
    owner = pgwire.connect(host="127.0.0.1", port=55432, user="veritrace_owner", database=TEST_DB,
                           password=sec["VERITRACE_DB_OWNER_PASSWORD"])
    migrate.upgrade(owner)
    creds = {}
    for slug in ("t-alpha", "t-bravo"):
        tid = cli.create_tenant(owner, slug, slug)
        cli.provision_lab_keys(owner, data, tid)
        creds[slug] = {"tenant_id": tid}
        for user, _d, roles, kind in cli.DEMO_PRINCIPALS:
            pw = f"pw-{slug}-{user}-0123456789"
            creds[slug][user] = cli.create_principal(owner, tid, user, user, roles, pw, kind)
    vault_key = None
    if os.environ.get("VT_TEST_VAULT_ENCRYPTION") == "1":
        # Run the whole suite with SC-06 laboratory encryption at rest (key outside the data directory).
        from vt_mec06.vault_crypt import VaultCipher
        vault_key = tmp_path_factory.mktemp("vaultkey") / "vault.key"
        VaultCipher.create_key_file(vault_key)
    return {"secrets": sec, "data": data, "owner": owner, "creds": creds, "vault_key": vault_key}


@pytest.fixture(scope="session")
def double():
    from registry_double import RegistryDouble
    d = RegistryDouble().start()
    yield d
    d.stop()


def trust_doc(lab_env, double, kind="TEST_DOUBLE", tenant="t-alpha", key_state="ACTIVE", **net_over):
    """Verifier trust v1 for the TEST DOUBLE (its identity values are simulated).

    Keys are scoped to one tenant (``tenant``); pass ``tenant=None`` for an unscoped (non-conforming) entry."""
    from veritrace.keys import Keyring
    net = {"chain_id": 31337, "rpc_url": double.rpc_url, "kind": kind, "genesis_hash": double.genesis_hash,
           "expected_code_sha256": double.code_sha256, "expected_creation_code_sha256": double.creation_code_sha256,
           "creation_code_length": double.creation_code_length, "confirmation_policy": "LAB_ANVIL_INCLUSION",
           "min_confirmations": 1, "registry_base_url": double.registry_url}
    net.update(net_over)
    if kind is None:
        net.pop("kind")
    alpha = lab_env["creds"]["t-alpha"]["tenant_id"]
    keys = Keyring(lab_env["data"], alpha).public_trust_entries()
    if tenant is not None:
        keys = [dict(k, tenant_scope=[str(lab_env["creds"][tenant]["tenant_id"])]) for k in keys]
    if key_state is not None:
        keys = [dict(k, key_state=key_state) for k in keys]
    return {"schema": "veritrace.verifier-trust/v1", "signing_keys": keys, "networks": [net]}


def make_settings(lab_env, double=None, **over):
    from veritrace.config import Settings
    base = dict(db_port=55432, db_name=TEST_DB, db_app_password=lab_env["secrets"]["VERITRACE_DB_APP_PASSWORD"],
                db_owner_password=lab_env["secrets"]["VERITRACE_DB_OWNER_PASSWORD"], data_dir=lab_env["data"],
                worker_enabled=False, registry_timeout_seconds=1.0, rpc_timeout_seconds=2.0,
                reconcile_max_observations=3, vault_key_file=lab_env.get("vault_key"))
    if double is not None:
        base.update(registry_base_url=double.registry_url, rpc_url=double.rpc_url, chain_id=31337,
                    expected_tar_code_sha256=double.code_sha256, upstream_kind="TEST_DOUBLE",
                    genesis_hash=double.genesis_hash, expected_creation_code_sha256=double.creation_code_sha256,
                    creation_code_length=double.creation_code_length)
    base.update(over)
    return Settings(**base)


@pytest.fixture()
def services(lab_env, double):
    from veritrace.api import Services
    double.set_fault("normal")
    s = Services(make_settings(lab_env, double))
    yield s
    s.db.close()


def drain(services, limit=50) -> int:
    """Run due work items synchronously (deterministic tests)."""
    n = 0
    while n < limit and services.worker.run_once():
        n += 1
    return n


def wait_due(seconds: float) -> None:
    time.sleep(seconds)


@pytest.fixture(scope="module")
def http_app(lab_env, double, tmp_path_factory):
    """A real uvicorn server on a random loopback port, worker enabled (module-scoped so its
    background worker never races the deterministic service-level tests)."""
    import socket
    import uvicorn
    from veritrace.api import create_app
    trust = tmp_path_factory.mktemp("trust") / "trust.json"
    trust.write_text(json.dumps(trust_doc(lab_env, double)))
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    settings = make_settings(lab_env, double, worker_enabled=True, worker_poll_seconds=0.2, bind_port=port,
                             max_evidence_bytes=4096, verifier_trust_file=trust)
    server = uvicorn.Server(uvicorn.Config(create_app(settings), host="127.0.0.1", port=port, log_config=None))
    th = threading.Thread(target=server.run, daemon=True)
    th.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    yield {"base": f"http://127.0.0.1:{port}", "trust": trust}
    server.should_exit = True
    th.join(timeout=10)
