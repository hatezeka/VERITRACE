"""Product execution of admitted NLP extraction jobs (CAP-19-01, laboratory).

``NLPAdmission`` persists a request and queues it in the shared admission queue. This worker leases one queued
``NLP_EXTRACT`` job, re-checks the requester's grant, reads the exact evidence bytes from the vault (digest and size
verified), and runs them through ``NLPWorkerGateway``: a fresh, resource-limited ``python -I`` subprocess per job
(F02_NLP_RESOURCE_BOUNDARY_REQUIREMENT.md R1-R9). The IN-06 envelope the gateway returns is stored once in
``vt.nlp_result``; the SM-12 history and the admission completion are written in the same transaction, so a crash
leaves no partial result.

Findings are TEXTUAL_ASSERTION or PROPOSED_INFERENCE_UNADJUDICATED: extraction never states a fact. Limits are
``LAB_PROVISIONAL``; executions run only in this worker process, behind the shared PostgreSQL admission queue.
"""

import os
import re
import socket
import uuid

from veritrace_ai import authz
from veritrace_ai.audit import ProductAuditSink
from veritrace_ai.jobs import AnalysisJob
from veritrace_ai.nlp.limits import LAB_PROVISIONAL
from vt_admission.supervisor import process_start_ticks

from .ai_execution import JobStateAudit, job_history, membership, record_state
from .nlp_admission import KIND, OPERATION, NLPAdmission

#: The vault holds no classification authority for originals; the conservative default of the worker contract.
CLASSIFICATION = "RESTRICTED"
_REASON = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
_ADMISSION_OUTCOME = {"RESULT_READY": "COMPLETED", "ABSTAINED": "COMPLETED", "FAILED": "FAILED",
                      "CANCELLED": "FAILED"}


class NLPExecution:
    def __init__(self, db, vault, admission, worker_db, *, gateway=None):
        from veritrace_ai.nlp.worker import NLPWorkerGateway

        self.db, self.vault, self.admission, self.worker_db = db, vault, admission, worker_db
        self.audit = JobStateAudit()
        self.gateway = gateway or NLPWorkerGateway(LAB_PROVISIONAL, self.audit)
        if gateway is not None:
            gateway.audit = self.audit
        self.host = socket.gethostname()
        self.worker_id = f"nlp-extract:{os.getpid()}:{uuid.uuid4().hex}"

    def readiness(self):
        return self.gateway.exposure_readiness()

    def run_once(self):
        pid = os.getpid()
        try:
            ticks = process_start_ticks(pid)
        except PermissionError:
            return False
        if ticks is None:
            return False
        with self.worker_db.tx() as t:
            lease = self.admission.lease(t, worker_id=self.worker_id, worker_host=self.host,
                                         worker_pid=pid, worker_pid_start=ticks, job_kinds=(KIND,))
            if lease is None:
                return False
            tenant, identity = str(lease.tenant_id), lease.job_ref
            t.run("SET LOCAL ROLE veritrace_app")
            self.admission.set_tenant(t, tenant)
            self._finish(t, tenant, identity, lease)
        return True

    def _finish(self, t, tenant, identity, lease):
        row = t.one("SELECT j.*, e.storage_ref, e.size_bytes, e.state AS evidence_state FROM vt.analysis_job j "
                    "JOIN vt.evidence e ON (e.tenant_id, e.evidence_id, e.version) = "
                    "(j.tenant_id, j.evidence_id, j.evidence_version) "
                    "WHERE j.tenant_id=$1 AND j.job_id=$2 AND j.admission_id=$3 AND j.discipline='NLP'",
                    tenant, identity, lease.admission_id)
        history = job_history(t, tenant, identity)
        if row is None or history != ["REQUESTED", "QUEUED"]:
            # Fail closed without blocking the queue: an admission whose job record is missing or no longer
            # queued is finished as FAILED; nothing is extracted and no result is stored.
            reason = "JOB_RECORD_MISSING" if row is None else "JOB_STATE_MISMATCH"
            t.run("RESET ROLE")
            completed = self.admission.complete(t, lease, worker_id=self.worker_id, outcome="FAILED",
                                                outcome_reason=reason, result_sha256=None)
            if not completed.accepted:
                raise RuntimeError("Shared admission refused the NLP completion fence")
            return
        actor = str(row["requested_by"])
        cid = f"nlp-{identity}-{lease.fence}"
        job = AnalysisJob(tenant, "NLP", OPERATION, actor, row["input_digest"].hex(), row["policy_version"],
                          job_id=identity, history=history)
        current = membership(t, tenant, actor)
        result_digest = None
        if (not current or current["version"] != row["grant_version"] or not authz.allowed(current["roles"], OPERATION)
                or row["evidence_state"] != "PUBLISHED"):
            reason, outcome = "AUTHORIZATION_REVOKED", "FAILED"
            record_state(t, job.to("CANCELLED", reason), correlation_id=cid, reason=reason)
        else:
            evidence_id = str(row["evidence_id"])
            ctx = authz.AIRequestContext(
                tenant_id=tenant, principal_id=actor, roles=tuple(current["roles"]), purpose=row["purpose"],
                case_id=row["case_id"], grant_version=str(row["grant_version"]),
                granted_evidence_ids=frozenset({evidence_id}), allowed_classifications=frozenset({CLASSIFICATION}))
            digest = bytes(row["evidence_sha256"])
            content = self.vault.read_verified(row["storage_ref"], tenant, digest, expected_size=row["size_bytes"])
            evidence = {"evidenceId": evidence_id, "evidenceVersion": str(row["evidence_version"]),
                        "tenantId": tenant, "sha256": digest.hex(), "classification": CLASSIFICATION}
            record_state(t, job.to("RUNNING"), correlation_id=cid)
            self.audit.target = ProductAuditSink(t, cid)
            try:
                envelope = self.gateway.extract(ctx, evidence=evidence, content=content, job_id=identity)
            finally:
                self.audit.target = None
            state = envelope["jobState"]
            reasons = list(envelope.get("reasonCodes") or [])
            reason = reasons[0] if reasons and state != "RESULT_READY" else None
            record_state(t, job.to(state, reason or ""), correlation_id=cid, reason=reason)
            result_digest = bytes.fromhex(envelope["resultDigest"])
            t.run("INSERT INTO vt.nlp_result (tenant_id,job_id,result_version,state,result_digest,input_digest,envelope)"
                  " VALUES ($1,$2,1,$3,$4,$5,$6)", tenant, identity, state, result_digest, row["input_digest"], envelope)
            ProductAuditSink(t, cid).emit(tenant_id=tenant, principal_id=actor, action="ai.result.published",
                                          outcome="SUCCESS", detail={"jobId": identity, "discipline": "NLP",
                                                                     "resultDigest": envelope["resultDigest"],
                                                                     "jobState": state})
            outcome = _ADMISSION_OUTCOME[state]
            if state == "RESULT_READY":
                reason = None
            elif not (reason and _REASON.fullmatch(reason)):
                reason = "NLP_" + state
        t.run("RESET ROLE")
        completed = self.admission.complete(t, lease, worker_id=self.worker_id, outcome=outcome,
                                            outcome_reason=reason, result_sha256=result_digest)
        if not completed.accepted:
            raise RuntimeError("Shared admission refused the NLP completion fence")


def read_result(admission: NLPAdmission, principal, job_id):
    """Requester view: job history, admission state and, once finished, the stored IN-06 envelope."""
    if not authz.allowed(principal.roles, "ai.nlp.result.read"):
        from .errors import NotVisible
        raise NotVisible()
    return admission.read_for_requester(principal, job_id)
