import json
import os
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
import subprocess
import sys
import uuid

import pytest

from veritrace.errors import DependencyUnavailable, RateLimited, Unauthenticated
from veritrace.identity import throttle_key


def reserve(tx, key, *, limit=2, window=60):
    return tx.one("SELECT vt_adm.login_accounting_begin($1,$2,$3) AS admitted", key, limit, window)["admitted"]


def finish(tx, key, *, failed=True, window=60):
    tx.run("SELECT vt_adm.login_accounting_finish($1,$2,$3)", key, failed, window)


def test_throttle_inflight_counts_against_limit(services):
    db = services.db
    keys = [throttle_key("t-alpha", uuid.uuid4().hex) for _ in range(5)]
    for key in keys:
        with db.tx() as tx:
            assert reserve(tx, key) is True
            finish(tx, key)

    # Independent database sessions hold the exact four shared scrypt slots.
    with ExitStack() as flights:
        first = flights.enter_context(db.tx())
        assert reserve(first, keys[0]) is True
        with db.tx() as other:
            assert reserve(other, keys[0]) is None
        for key in keys[1:4]:
            worker = flights.enter_context(db.tx())
            assert reserve(worker, key) is True
            finish(worker, key)
        with db.tx() as other:
            assert reserve(other, keys[4]) is None
        finish(first, keys[0])

    with db.tx() as tx:
        assert reserve(tx, keys[0]) is False
        assert reserve(tx, keys[4]) is True
        finish(tx, keys[4], failed=False)


def test_throttle_state_is_bounded_and_expires(lab_env, services):
    # Use the real production-sized laboratory bound, in a rolled-back fixture.
    root = lab_env["owner"]
    from veritrace.db.pool import Tx

    root.execute("BEGIN")
    try:
        root.execute("SET LOCAL ROLE veritrace_definer")
        root.execute("DELETE FROM vt_adm.login_accounting")
        root.execute(
            "INSERT INTO vt_adm.login_accounting (identity_sha256, expires_at) "
            "SELECT decode(lpad(to_hex(i),64,'0'),'hex'), clock_timestamp() + interval '60 seconds' "
            "FROM generate_series(1,65536) AS value(i)"
        )
        key = throttle_key("t-alpha", uuid.uuid4().hex)
        assert reserve(Tx(root), key) is False
        assert root.execute("SELECT count(*) AS n FROM vt_adm.login_accounting").one()["n"] == 65536
    finally:
        root.execute("ROLLBACK")

    key = throttle_key("t-alpha", uuid.uuid4().hex)
    with services.db.tx() as tx:
        assert reserve(tx, key, limit=1, window=1) is True
        finish(tx, key, window=1)
    with services.db.tx() as tx:
        assert reserve(tx, key, limit=1, window=1) is False
    root.execute("BEGIN")
    try:
        root.execute("SET LOCAL ROLE veritrace_definer")
        root.execute("UPDATE vt_adm.login_accounting SET failures=ARRAY[clock_timestamp() - interval '2 seconds'], "
                     "expires_at=clock_timestamp() - interval '1 second' WHERE identity_sha256=$1", (key,))
        root.execute("COMMIT")
    except BaseException:
        root.execute("ROLLBACK")
        raise
    with services.db.tx() as tx:
        assert reserve(tx, key, limit=1, window=1) is True
        finish(tx, key, failed=False, window=1)


def test_preauth_accounting_uses_restricted_shared_admission_boundary(services):
    with services.db.tx() as tx:
        acl = tx.one(
            "SELECT c.relrowsecurity AS rls, c.relforcerowsecurity AS forced, "
            "has_table_privilege('veritrace_app',c.oid,'SELECT,INSERT,UPDATE,DELETE') AS app_table, "
            "has_table_privilege('veritrace_admission_worker',c.oid,'SELECT,INSERT,UPDATE,DELETE') AS worker_table "
            "FROM pg_class c WHERE c.oid='vt_adm.login_accounting'::regclass"
        )
        assert acl == {"rls": True, "forced": True, "app_table": False, "worker_table": False}
        routines = tx.q(
            "SELECT pg_get_userbyid(proowner) AS owner, prosecdef, proconfig, "
            "has_function_privilege('public',oid,'EXECUTE') AS public_execute, "
            "has_function_privilege('veritrace_app',oid,'EXECUTE') AS app_execute "
            "FROM pg_proc WHERE pronamespace='vt_adm'::regnamespace "
            "AND proname IN ('login_accounting_begin','login_accounting_finish')"
        )
        assert len(routines) == 2
        for routine in routines:
            assert routine["owner"] == "veritrace_definer" and routine["prosecdef"]
            assert routine["proconfig"] == ["search_path=pg_catalog, pg_temp"]
            assert routine["app_execute"] and not routine["public_execute"]


def test_failed_login_dependency_preserves_previous_credential_failures(services, monkeypatch):
    service = services.identity
    service.max_failures = 2
    username = uuid.uuid4().hex
    with pytest.raises(Unauthenticated):
        service.login("t-alpha", username, "ordinary-test-input", correlation_id="login-test")

    def unavailable(*args):
        raise DependencyUnavailable()

    with monkeypatch.context() as patch:
        patch.setattr("veritrace.identity._bounded_verify", unavailable)
        with pytest.raises(DependencyUnavailable):
            service.login("t-alpha", username, "ordinary-test-input", correlation_id="login-test")

    with pytest.raises(Unauthenticated):
        service.login("t-alpha", username, "ordinary-test-input", correlation_id="login-test")
    with pytest.raises(RateLimited):
        service.login("t-alpha", username, "ordinary-test-input", correlation_id="login-test")


def test_independent_login_processes_share_accounting_and_tenant_scope(services):
    program = """
import json
import sys
from veritrace.db.pool import Database
from veritrace.errors import RateLimited, Unauthenticated
from veritrace.identity import IdentityService

params, tenant, username = json.load(sys.stdin)
params['name'] = params.pop('database')
db = Database(**params)
try:
    service = IdentityService(db, session_ttl=60, max_failures=2, lockout_seconds=60)
    service.login(tenant, username, 'ordinary-test-input', correlation_id='parallel-login-test')
except Unauthenticated:
    print('DENIED')
except RateLimited:
    print('THROTTLED')
finally:
    db.close()
"""
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"))
    username = uuid.uuid4().hex

    def attempt(tenant):
        run = subprocess.run([sys.executable, "-B", "-c", program], env=env,
                             input=json.dumps([services.identity.db._kw, tenant, username]),
                             text=True, capture_output=True, check=True, timeout=15)
        return run.stdout.strip()

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(attempt, ["t-alpha", "t-alpha"])) == ["DENIED", "DENIED"]
    assert attempt("t-alpha") == "THROTTLED"
    assert attempt("t-bravo") == "DENIED"
