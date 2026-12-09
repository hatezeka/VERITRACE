"""Bounded F02 ML availability through the product API and the shared PostgreSQL queue."""

import hashlib
import json
import socket
import threading
import time
import uuid

import pytest
import uvicorn

from conftest import TEST_DB, _psql, make_settings
from test_http import PW, call, token
from veritrace import cli
from veritrace.api import create_app
from veritrace.db.pool import Tx
from veritrace_ai.contracts import require_valid
from vt_admission.client import CompletionResult


def test_ml_availability_persists_bound_results_in_shared_admission(monkeypatch, lab_env):
    root = lab_env["owner"]
    tenant_slug = "ai-remediation"
    tenant = cli.create_tenant(root, tenant_slug, "Isolated ML fixture")
    cli.provision_lab_keys(root, lab_env["data"], tenant)
    for user, roles in (("analyst", ["ACT-ANALYST"]), ("other-analyst", ["ACT-ANALYST"]),
                        ("forensic", ["ACT-FORENSIC", "ACT-COLLECTOR"])):
        cli.create_principal(root, tenant, user, user, roles, PW.format(t=tenant_slug, u=user))
    owner_guid = cli.create_principal(root, tenant, "model-owner", "Fixture model custodian", ["ACT-CUSTODIAN"],
                                     PW.format(t=tenant_slug, u="model-owner"))
    foreign_slug = "ai-other-tenant"
    foreign_tenant = cli.create_tenant(root, foreign_slug, "Foreign synthetic tenant")
    cli.create_principal(root, foreign_tenant, "analyst", "Foreign analyst", ["ACT-ANALYST"],
                         PW.format(t=foreign_slug, u="analyst"))
    worker_password = uuid.uuid4().hex
    role = "vt_ml_qualification_worker"
    _psql(TEST_DB, f"CREATE ROLE {role} LOGIN PASSWORD $pw${worker_password}$pw$",
          f"GRANT CONNECT ON DATABASE {TEST_DB} TO {role}",
          f"GRANT veritrace_app, veritrace_admission_worker TO {role}")
    settings = make_settings(lab_env, ai_admission_worker_user=role, ai_admission_worker_password=worker_password)
    app = create_app(settings)
    server = uvicorn.Server(uvicorn.Config(app, log_config=None, proxy_headers=False))
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        base = f"http://127.0.0.1:{listener.getsockname()[1]}"
        thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            for _ in range(100):
                if server.started:
                    break
                time.sleep(.05)
            assert server.started
            _verify_workflow(app.state.services, lab_env, tenant_slug, tenant, foreign_slug, owner_guid, base, monkeypatch)
        finally:
            server.should_exit = True
            thread.join(timeout=10)
    assert not thread.is_alive()


def _verify_workflow(s, lab_env, slug, tenant, foreign_slug, owner_guid, base, monkeypatch):
    root, model_route = lab_env["owner"], "/api/v1/ai/ml/models/synthetic/1/infer"
    forensic = token(base, slug, "forensic")
    requester = token(base, slug, "analyst")
    other = token(base, slug, "other-analyst")
    foreign = token(base, foreign_slug, "analyst")
    unit = {"schema": "veritrace.b01.unit.v1", "profile": "BGL",
            "events": [{"time": 1, "component": "qualification", "level": "INFO", "message": "synthetic unit"}]}
    raw = json.dumps(unit, ensure_ascii=False, indent=2).encode()
    rc, body, _ = call(base, "POST", "/api/v1/evidence?source_id=ai-fixture&media_type=application/json", forensic,
                       raw, {"Idempotency-Key": "synthetic-ai-unit-0001"})
    assert rc == 201
    eid = json.loads(body)["evidence_id"]
    s.evidence.seal(tenant, eid, correlation_id="synthetic-ml-input-seal")
    cli._tx(root, tenant)
    model_digests = [hashlib.sha256(name).digest() for name in (b"manifest", b"artifact", b"policy")]
    root.execute(
        "INSERT INTO vt.ai_model (tenant_id,model_id,version,kind,algorithm,manifest_sha256,artifact_sha256,"
        "policy_sha256,training_data_class,state,submitted_by) "
        "VALUES($1,'synthetic','1','ML','fixture',$2,$3,$4,'SYNTHETIC','APPROVED',$5)",
        (tenant, *model_digests, owner_guid),
    )
    root.execute("COMMIT")
    body = {"unit": unit, "inputRefs": [{"evidenceId": eid, "evidenceVersion": "1"}]}
    assert call(base, "POST", model_route, body=body)[0] == 401
    assert call(base, "POST", model_route, forensic, body)[0] == 403
    assert call(base, "POST", model_route, foreign, body)[0] == 404
    st, refuse, _ = call(base, "POST", model_route, requester, body)
    assert st == 503
    assert json.loads(refuse)["error"]["detail"]["reason"] in {
        "ADMISSION_NOT_CONFIGURED", "TENANT_QUOTA_NOT_CONFIGURED",
    }
    cli._tx(root)
    admin = Tx(root)
    s.admission.set_global_config(admin, max_running=2, max_queued=5, lease_seconds=15, max_attempts=2, actor="fixture")
    s.admission.set_tenant_quota(admin, tenant_id=tenant, max_running=1, max_queued=1, byte_budget=2 * len(raw),
                                 window_seconds=600, max_job_bytes=len(raw), max_run_seconds=30, actor="fixture")
    root.execute("COMMIT")
    wrong = {**body, "unit": {**unit, "profile": "HDFS_v1"}}
    st, rejected, _ = call(base, "POST", model_route, requester, wrong)
    assert st == 400 and json.loads(rejected)["error"]["detail"]["reason"] == "UNIT_DERIVATION_MISMATCH"
    st, response, headers = call(base, "POST", model_route, requester, body)
    assert st == 202, response
    queued = json.loads(response)
    assert queued["stateHistory"] == ["REQUESTED", "QUEUED"]
    job = queued["jobId"]
    location = f"/api/v1/ai/results/{job}"
    assert headers["location"] == location
    assert json.loads(call(base, "POST", model_route, requester, body)[1]) == queued
    assert call(base, "GET", location, other)[0] == 404
    assert call(base, "GET", location, foreign)[0] == 404
    assert call(base, "POST", model_route, other, body)[0] == 429
    with s.db.tenant_tx(tenant) as tx:
        before = tx.one("SELECT admission_id FROM vt.analysis_job WHERE job_id=$1", job)
        assert s.admission.status(tx, before["admission_id"])["state"] == "QUEUED"
        usage = s.admission.usage(tx)
        assert usage["queued"] == 1
        assert usage["bytes_charged"] == len(raw)

    with monkeypatch.context() as fault:
        fault.setattr(s.admission, "complete", lambda *_a, **_kw: CompletionResult(False, "STALE_FENCE"))
        with pytest.raises(RuntimeError, match="refused the ML completion fence"):
            s.ml_execution.run_once()
    assert json.loads(call(base, "GET", location, requester)[1]) == queued
    assert s.ml_execution.run_once()
    st, output, _ = call(base, "GET", location, requester)
    assert st == 200
    verdict = json.loads(output)
    require_valid(verdict)
    assert verdict["stateHistory"] == ["REQUESTED", "QUEUED", "RUNNING", "UNAVAILABLE"]
    assert verdict["model"]["runtime"] == "UNAVAILABLE"
    assert verdict["inputRefs"][0]["sha256"] == hashlib.sha256(raw).hexdigest()
    assert verdict["model"]["manifestSha256"] == model_digests[0].hex()
    assert verdict["native"]["result"]["state"] == "MODEL_UNAVAILABLE" and not verdict["findings"]
    with s.db.tenant_tx(tenant) as tx:
        admitted = s.admission.status(tx, before["admission_id"])
        assert admitted["state"] == "FINISHED" and admitted["outcome"] == "UNAVAILABLE"
        assert tx.one("SELECT count(*) AS n FROM vt.ml_result WHERE job_id=$1", job)["n"] == 1
        assert tx.one("SELECT count(*) AS n FROM vt.audit WHERE resource_type='analysis_job' AND resource_id=$1", job)["n"] == 5
    assert not s.ml_execution.run_once()
