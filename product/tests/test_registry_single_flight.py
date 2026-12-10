"""WP4: at most one Registry CREATE is in flight across tenants and processes (Getting Started Guide v1.1, p.1:
"Register one TAR at a time").

TEST DOUBLE only (labelled; not genuine Compellio). The double holds every ``POST /api/v1/TAR`` open for a short
time and records the largest number of creations in flight at the same instant. Three commitment intents of two
tenants are dispatched at the same time: two from threads of this process and one from an independent operating
system process with its own database pool and gateway.

All evidence is sealed before any intent is requested: ``sealed_evidence`` drains due work, and a drain between two
requests would dispatch the earlier intent during setup instead of in the concurrent window (the defect of the first
version of this test, recorded in docs/evidence/VSCODE/WP4).

The control test removes the writer guard for two in-process dispatches and requires the double to observe them in
flight together, so the single-flight assertion cannot pass merely because the instrument cannot see concurrency.
"""

from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
import urllib.request

from conftest import drain, make_settings
from test_workflow_services import login, sealed_evidence

HOLD_SECONDS = 0.4  # below the test gateway's 1.0 s Registry timeout, so no dispatch becomes uncertain

REMOTE = """
import json
import sys
from veritrace.config import Settings
from veritrace.db.pool import Database
from veritrace.registry.gateway import RegistryGateway

params, tenant, intent = json.loads(sys.stdin.readline())
s = Settings(**params)
db = Database(host=s.db_host, port=s.db_port, name=s.db_name, user=s.db_app_user,
              password=s.db_app_password.get_secret_value(), size=2)
try:
    gateway = RegistryGateway(db, s)
    print("READY", flush=True)
    print(gateway.process_commit(tenant, intent, correlation_id="wp4-single-flight-remote")[0], flush=True)
finally:
    db.close()
"""


def _double_requests(double) -> dict:
    with urllib.request.urlopen(double.registry_url + "/__double/requests", timeout=10) as r:
        return json.loads(r.read())


def _queued_intents(services, tenants) -> list:
    """Seal every evidence item first, then request the intents with no drain in between (all stay QUEUED)."""
    sealed = [(tenant, sealed_evidence(services, tenant)[1]) for tenant in tenants]
    intents = []
    for tenant, eid in sealed:
        custodian = login(services, tenant, "custodian")
        intent = services.gateway.request_evidence_commitment(custodian, eid, correlation_id="wp4-single-flight")
        assert intent["state"] == "QUEUED", intent["state"]
        intents.append((str(custodian.tenant_id), intent["intent_id"], custodian))
    return intents


def test_wp4_at_most_one_registry_create_is_in_flight_across_tenants_and_processes(lab_env, double, services):
    intents = _queued_intents(services, ("t-alpha", "t-bravo", "t-alpha"))

    settings = make_settings(lab_env, double)
    params = {k: (v.get_secret_value() if hasattr(v, "get_secret_value") else v)
              for k, v in settings.model_dump().items()}
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"))
    posts_before = _double_requests(double)["tar_posts"]
    double.set_post_hold(HOLD_SECONDS)
    try:
        remote = subprocess.Popen([sys.executable, "-B", "-c", REMOTE], env=env, text=True,
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        remote.stdin.write(json.dumps([params, intents[2][0], intents[2][1]], default=str) + "\n")
        remote.stdin.flush()
        assert remote.stdout.readline().strip() == "READY", remote.stderr.read()

        def local(item):
            return services.gateway.process_commit(item[0], item[1], correlation_id="wp4-single-flight")[0]

        with ThreadPoolExecutor(max_workers=2) as pool:
            local_dispositions = list(pool.map(local, intents[:2]))
        remote_out, remote_err = remote.communicate(timeout=60)
        assert remote.returncode == 0, remote_err
    finally:
        double.set_post_hold(0)

    observed = _double_requests(double)
    assert observed["tar_posts"] - posts_before == 3
    assert observed["max_posts_in_flight"] == 1, observed["max_posts_in_flight"]
    assert remote_out.strip() and all(d != "RETRY" for d in local_dispositions), (local_dispositions, remote_out)
    for tenant_id, intent_id, custodian in intents:
        state = services.gateway.intent_detail(tenant_id, intent_id)["state"]
        assert state not in ("AMBIGUOUS", "MANUAL_REVIEW", "BLOCKED"), (intent_id, state)
    drain(services)


def test_wp4_control_without_the_writer_guard_the_double_observes_concurrent_creates(lab_env, double, services,
                                                                                    monkeypatch):
    intents = _queued_intents(services, ("t-alpha", "t-bravo"))
    monkeypatch.setattr(type(services.gateway), "_writer_guard", lambda self: contextlib.nullcontext())
    posts_before = _double_requests(double)["tar_posts"]
    double.set_post_hold(HOLD_SECONDS)
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(lambda item: services.gateway.process_commit(item[0], item[1],
                                                                        correlation_id="wp4-control"), intents))
    finally:
        double.set_post_hold(0)
    observed = _double_requests(double)
    assert observed["tar_posts"] - posts_before == 2
    assert observed["max_posts_in_flight"] == 2, observed["max_posts_in_flight"]
    drain(services)
