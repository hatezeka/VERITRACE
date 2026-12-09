import hashlib
import json
from pathlib import Path
import socket
import sys
import threading
import uuid
from dataclasses import replace

import pytest

pytest.importorskip("resource")

from veritrace_ai.authz import AI_OPERATIONS, AIRequestContext, matrix
from veritrace_ai.contracts import seal
from veritrace_ai.nlp import worker
from veritrace_ai.nlp.limits import LAB_PROVISIONAL
from veritrace_ai.nlp.worker import InProcessLimiter, NLPWorkerGateway, WorkerOutcome


@pytest.mark.skipif(sys.platform != "linux", reason="NLP worker enforcement requires Linux")
def test_worker_rejects_wrong_evidence_version_digest_and_audit_actor():
    content = b"The report mentions example.org."
    digest = hashlib.sha256(content).hexdigest()
    evidence = {"evidenceId": "example", "evidenceVersion": "1", "tenantId": "tenant",
                "sha256": digest, "classification": "INTERNAL"}
    capability, verbs = AI_OPERATIONS["ai.nlp.extract"]
    role = next(role for role, cap, verb in sorted(matrix()) if cap == capability and verb in verbs)
    ctx = AIRequestContext("tenant", "principal", (role,), "analysis", "case")
    gateway = NLPWorkerGateway()
    result = gateway.extract(ctx, evidence=evidence, content=content)
    assert result["jobState"] == "RESULT_READY"
    event = gateway.audit.events[-1]

    for field, replacement in (("evidenceVersion", "2"), ("sha256", "0" * 64), ("principalId", "other")):
        envelope = json.loads(json.dumps({"result": result, "audit": [event]}))
        if field == "principalId":
            envelope["audit"][0][field] = replacement
        else:
            envelope["result"]["inputRefs"][0][field] = replacement
            seal(envelope["result"])
            envelope["audit"][0]["detail"]["resultDigest"] = envelope["result"]["resultDigest"]
        outcome = WorkerOutcome("EXITED", 0, None, 0, 0, json.dumps(envelope).encode())
        refused = gateway._accept(ctx, evidence, content, [], outcome, {})
        assert refused["jobState"] == "FAILED"
        assert "NLP_WORKER_FAILED" in refused["reasonCodes"]


def test_queue_reservation_is_returned_when_acquire_raises(monkeypatch):
    limiter = InProcessLimiter(LAB_PROVISIONAL)

    def interrupted(**kwargs):
        raise InterruptedError

    monkeypatch.setattr(limiter._running, "acquire", interrupted)
    with pytest.raises(InterruptedError), limiter.admit("tenant"):
        pytest.fail("interrupted acquisition must never start a job")
    assert limiter.snapshot() == {"waiting": 0, "tenantsActive": {}}


def test_cancelled_queue_entry_never_starts_worker(monkeypatch):
    gateway = NLPWorkerGateway()
    cancel = threading.Event()
    cancel.set()
    capability, verbs = AI_OPERATIONS["ai.nlp.extract"]
    role = next(role for role, cap, verb in sorted(matrix()) if cap == capability and verb in verbs)
    ctx = AIRequestContext("tenant", "principal", (role,), "analysis", "case")
    evidence = {"evidenceId": "example", "evidenceVersion": "1", "tenantId": "tenant"}
    monkeypatch.setattr(gateway, "enforcement", lambda: {"enforced": True})
    monkeypatch.setattr(gateway, "_run_admitted", lambda *args: pytest.fail("cancelled work was started"))
    result = gateway.extract(ctx, evidence=evidence, content=b"test", cancel=cancel)
    assert result["jobState"] == "CANCELLED"


def test_worker_reaped_after_wait_observation_error(monkeypatch, tmp_path):
    from unittest.mock import Mock

    process = Mock(pid=123)
    monkeypatch.setattr(worker.subprocess, "Popen", Mock(return_value=process))
    monkeypatch.setattr(worker.os, "wait4", Mock(side_effect=InterruptedError))
    monkeypatch.setattr(worker.os, "waitid", Mock(side_effect=InterruptedError))
    stop = Mock()
    monkeypatch.setattr(worker.os, "killpg", stop)
    with pytest.raises(InterruptedError):
        worker._spawn(["--probe"], LAB_PROVISIONAL, tmp_path, 1, None)
    stop.assert_called_once_with(123, worker.signal.SIGKILL)
    process.wait.assert_called_once()


def test_process_group_is_stopped_before_reaping_its_leader(monkeypatch, tmp_path):
    from types import SimpleNamespace
    from unittest.mock import Mock, call

    lifecycle = Mock()
    lifecycle.observe.return_value = object()
    lifecycle.reap.return_value = (123, 0, SimpleNamespace(ru_maxrss=0))
    monkeypatch.setattr(worker.subprocess, "Popen", Mock(return_value=Mock(pid=123)))
    monkeypatch.setattr(worker.os, "waitid", lifecycle.observe)
    monkeypatch.setattr(worker.os, "killpg", lifecycle.stop)
    monkeypatch.setattr(worker.os, "wait4", lifecycle.reap)
    worker._spawn(["--probe"], LAB_PROVISIONAL, tmp_path, 1, None)
    assert lifecycle.mock_calls == [
        call.observe(worker.os.P_PID, 123, worker.os.WEXITED | worker.os.WNOHANG | worker.os.WNOWAIT),
        call.stop(123, worker.signal.SIGKILL),
        call.reap(123, 0),
    ]


def test_scope_label_cannot_enable_multiprocess_exposure(monkeypatch):
    limiter = InProcessLimiter(LAB_PROVISIONAL)
    limiter.scope = "SHARED"
    gateway = NLPWorkerGateway(limiter=limiter)
    monkeypatch.setattr(gateway, "enforcement", lambda: {"enforced": True})
    assert gateway.exposure_readiness()["multiProcessExposureReady"] is False


def test_restricted_input_is_refused_before_the_worker_probe(monkeypatch):
    from veritrace.errors import NotVisible

    capability, verbs = AI_OPERATIONS["ai.nlp.extract"]
    role = next(role for role, cap, verb in sorted(matrix()) if cap == capability and verb in verbs)
    context = AIRequestContext("tenant", "principal", (role,), "analysis", "case",
                               allowed_classifications=frozenset())
    worker = NLPWorkerGateway()
    monkeypatch.setattr(worker, "enforcement", lambda: pytest.fail("classification refusal must precede the probe"))
    with pytest.raises(NotVisible):
        worker.extract(context, evidence={"evidenceId": "example", "tenantId": "tenant", "classification": "RESTRICTED"},
                       content=b"synthetic restricted material")


@pytest.mark.skipif(sys.platform != "linux", reason="NLP worker enforcement requires Linux")
def test_real_child_waits_for_postgresql_lease(lab_env, services, request):
    from veritrace import cli
    from veritrace.db.pool import Tx
    from vt_admission.supervisor import process_start_ticks

    root = lab_env["owner"]
    tenant = cli.create_tenant(root, "nlp-gate-fixture", "Isolated NLP gate fixture")
    cli._tx(root)
    try:
        root.execute("SET LOCAL ROLE veritrace_definer")
        previous = root.execute("SELECT * FROM vt_adm.global_config").one()
    finally:
        root.execute("ROLLBACK")

    def restore_config():
        cli._tx(root)
        try:
            if previous is None:
                root.execute("TRUNCATE TABLE vt_adm.global_config")
            else:
                root.execute("SET LOCAL ROLE veritrace_definer")
                root.execute(
                    "UPDATE vt_adm.global_config SET max_running=$1, max_queued=$2, lease_seconds=$3, max_attempts=$4,"
                    " version=$5, updated_at=$6, updated_by=$7 WHERE singleton",
                    tuple(previous[key] for key in ("max_running", "max_queued", "lease_seconds", "max_attempts",
                                                   "version", "updated_at", "updated_by")),
                )
            root.execute("COMMIT")
        except BaseException:
            root.execute("ROLLBACK")
            raise

    request.addfinalizer(restore_config)
    kind = "NLP_GATE_FIXTURE"
    ref = uuid.uuid4().hex
    content = b"The report mentions example.org."
    digest = hashlib.sha256(content).digest()
    cli._tx(root)
    admin = Tx(root)
    services.admission.set_global_config(admin, max_running=2, max_queued=5, lease_seconds=15,
                                         max_attempts=2, actor="fixture")
    services.admission.set_tenant_quota(admin, tenant_id=tenant, max_running=1, max_queued=5,
                                       byte_budget=4096, window_seconds=600, max_job_bytes=1024,
                                       max_run_seconds=30, actor="fixture")
    root.execute("COMMIT")
    with services.db.tenant_tx(tenant) as tx:
        submitted = services.admission.submit(tx, job_kind=kind, job_ref=ref, idempotency_key=ref,
                                              request_sha256=digest, input_bytes=len(content), actor="fixture")
        assert submitted.admitted
    capability, verbs = AI_OPERATIONS["ai.nlp.extract"]
    role = next(role for role, cap, verb in sorted(matrix()) if cap == capability and verb in verbs)
    ctx = AIRequestContext(str(tenant), "principal", (role,), "analysis", "case")
    evidence = {"evidenceId": "example", "evidenceVersion": "1", "tenantId": str(tenant),
                "sha256": digest.hex(), "classification": "INTERNAL"}
    gateway = NLPWorkerGateway()
    refused = gateway.extract(ctx, evidence=evidence, content=content, authorize_child=lambda pid: False)
    assert refused["jobState"] == "FAILED"
    assert refused["timing"]["worker"]["termination"] == "NOT_ADMITTED"
    assert not refused["findings"]
    lease = None
    child_pid = None

    def claim(pid):
        nonlocal lease, child_pid
        child_pid = pid
        # The gated child can leave the work directory behind on a process crash.
        # Its request and result must never be written there.
        assert list(Path(f"/proc/{pid}/cwd").iterdir()) == []
        ticks = process_start_ticks(pid)
        assert ticks is not None
        cli._tx(root)
        try:
            root.execute("SET LOCAL ROLE veritrace_definer")
            lease = services.admission.lease(Tx(root), worker_id=ref, worker_host=socket.gethostname(),
                                             worker_pid=pid, worker_pid_start=ticks, job_kinds=(kind,))
            assert lease is not None and lease.admission_id == submitted.admission_id
            root.execute("COMMIT")
        except BaseException:
            root.execute("ROLLBACK")
            raise
        return True

    result = gateway.extract(ctx, evidence=evidence, content=content, authorize_child=claim)
    assert result["jobState"] == "RESULT_READY"
    assert process_start_ticks(child_pid) is None
    cli._tx(root)
    root.execute("SET LOCAL ROLE veritrace_definer")
    stale = services.admission.complete(Tx(root), replace(lease, fence=lease.fence + 1), worker_id=ref,
                                       outcome="COMPLETED", result_sha256=bytes.fromhex(result["resultDigest"]))
    assert not stale.accepted
    completed = services.admission.complete(Tx(root), lease, worker_id=ref, outcome="COMPLETED",
                                            result_sha256=bytes.fromhex(result["resultDigest"]))
    root.execute("COMMIT")
    assert completed.accepted
    with services.db.tenant_tx(tenant) as tx:
        assert services.admission.status(tx, lease.admission_id)["state"] == "FINISHED"
