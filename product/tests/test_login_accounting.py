import json
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import subprocess
import sys
import uuid

import pytest

from veritrace.errors import DependencyUnavailable, RateLimited, Unauthenticated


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
