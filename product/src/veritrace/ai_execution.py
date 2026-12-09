"""Persist ML availability requests and outcomes through shared admission.

The worker resolves availability inside its lease transaction. It loads no
model and carries out no processing outside PostgreSQL after taking the lease.
"""

import hashlib
import os
import re
import socket
import uuid

from veritrace_ai import authz, contracts
from veritrace_ai.audit import ProductAuditSink
from veritrace_ai.jobs import AnalysisJob
from vt_admission.client import AdmissionUnavailable
from vt_admission.supervisor import process_start_ticks

from . import permissions
from .errors import BadRequest, Conflict, DependencyUnavailable, NotVisible, PayloadTooLarge, RateLimited


OPERATION = "ai.ml.infer"
CAPABILITY = authz.capability_of(OPERATION)
KIND = "ML_AVAILABILITY"
UNIT_SCHEMA = "veritrace.b01.unit.v1"
MODEL_COMPONENT = re.compile(r"[A-Za-z0-9._:-]{1,128}")
REFUSALS = {409: Conflict, 413: PayloadTooLarge, 429: RateLimited, 503: DependencyUnavailable}


def digest_json(value):
    return hashlib.sha256(contracts.canonical_json(value)).digest()


def membership(t, tenant, principal):
    return t.one(
        "SELECT m.version, m.roles FROM vt.membership m JOIN vt.principal p USING (tenant_id,principal_id) "
        "WHERE m.tenant_id=$1 AND m.principal_id=$2 AND m.state='ACTIVE' AND p.state='ACTIVE'",
        tenant, principal,
    )


def may_infer(current):
    return (current and authz.allowed(current["roles"], OPERATION)
            and permissions.allowed(current["roles"], "evidence.read_original"))


def job_history(t, tenant, identity):
    return [row["state"] for row in t.q(
        "SELECT state FROM vt.analysis_job_event WHERE tenant_id=$1 AND job_id=$2 ORDER BY position", tenant, identity,
    )]


def record_state(t, job, *, correlation_id, reason=None):
    t.run(
        "INSERT INTO vt.analysis_job_event (tenant_id,job_id,position,state,reason) VALUES ($1,$2,$3,$4,$5)",
        job.tenant_id, job.job_id, len(job.history), job.state, reason,
    )
    ProductAuditSink(t, correlation_id).emit(
        tenant_id=job.tenant_id, principal_id=job.requested_by, action="ai.job.state_changed", outcome="SUCCESS",
        detail={"jobId": job.job_id, "discipline": job.discipline, "operation": job.operation, "state": job.state,
                "inputDigest": job.input_digest, "policyVersion": job.policy_version,
                "reasonCodes": [reason] if reason else []},
    )


class MLExecution:
    def __init__(self, db, inputs, admission, worker_db):
        self.db, self.inputs, self.admission, self.worker_db = db, inputs, admission, worker_db
        self.host = socket.gethostname()
        self.worker_id = f"ml-availability:{os.getpid()}:{uuid.uuid4().hex}"

    def submit(self, principal, model_id, version, body, *, correlation_id):
        refs = body.get("inputRefs")
        unit = body.get("unit")
        if set(body) != {"inputRefs", "unit"} or not isinstance(unit, dict) or unit.get("schema") != UNIT_SCHEMA:
            raise BadRequest("An exact B01 JSON unit and evidence reference are required.")
        if not isinstance(refs, list) or len(refs) != 1 or not isinstance(refs[0], dict):
            raise BadRequest("Supply one evidence version for UNIT_JSON_V1.")
        ref = refs[0]
        if set(ref) - {"evidenceId", "evidenceVersion", "sha256"}:
            raise BadRequest("Unsupported evidence reference fields.")
        try:
            evidence_id = str(uuid.UUID(ref["evidenceId"]))
            version_text = str(ref["evidenceVersion"])
            if not re.fullmatch(r"[1-9][0-9]{0,9}", version_text) or int(version_text) > 2**31 - 1:
                raise ValueError
            evidence_version = int(version_text)
        except (KeyError, ValueError, TypeError, AttributeError) as error:
            raise BadRequest("An exact evidence version is required.") from error
        if not MODEL_COMPONENT.fullmatch(model_id) or not MODEL_COMPONENT.fullmatch(version):
            raise NotVisible()

        tenant, actor = principal.tenant_id, principal.principal_id
        with self.db.tenant_tx(tenant) as t:
            current = membership(t, tenant, actor)
            if not may_infer(current):
                raise NotVisible()
            model = t.one(
                "SELECT * FROM vt.ai_model WHERE tenant_id=$1 AND model_id=$2 AND version=$3 "
                "AND kind='ML' AND state='APPROVED'", tenant, model_id, version,
            )
            evidence = t.one(
                "SELECT raw_sha256, size_bytes FROM vt.evidence WHERE tenant_id=$1 AND evidence_id=$2 "
                "AND version=$3 AND state='PUBLISHED'", tenant, evidence_id, evidence_version,
            )
            if model is None or evidence is None:
                raise NotVisible()
            policy = model["policy_sha256"].hex()
            unit_digest = digest_json(unit)
            evidence_digest = evidence["raw_sha256"]
            claimed = ref.get("sha256")
            if "sha256" in ref and claimed != evidence_digest.hex():
                raise BadRequest("The evidence digest differs from its stored reference.",
                                 detail={"reason": "CONTRADICTORY_EVIDENCE_DIGEST"})
            input_digest = digest_json({
                "tenantId": tenant, "requestedBy": actor, "grantVersion": current["version"],
                "modelId": model_id, "modelVersion": version, "manifestSha256": model["manifest_sha256"].hex(),
                "artifactSha256": model["artifact_sha256"].hex(), "policySha256": policy,
                "evidenceId": evidence_id, "evidenceVersion": evidence_version,
                "evidenceSha256": evidence_digest.hex(), "unitSha256": unit_digest.hex(),
            })
            identity = str(uuid.uuid5(uuid.UUID(tenant), input_digest.hex()))
            try:
                outcome = self.admission.submit(
                    t, job_kind=KIND, job_ref=identity, idempotency_key=f"ml:{identity}", request_sha256=input_digest,
                    input_bytes=evidence["size_bytes"], actor=actor,
                )
            except AdmissionUnavailable as error:
                raise DependencyUnavailable(detail={"dependency": "shared_admission", "reason": error.code}) from error
            if outcome.decision == "QUEUED":
                context = authz.AIRequestContext.from_principal(
                    principal, purpose=OPERATION, case_id=evidence_id, grant_version=str(current["version"]),
                    granted_evidence_ids=(evidence_id,),
                )
                prepared = self.inputs.prepare(context, evidence_id, version=evidence_version, claimed_sha256=claimed, tx=t)
                if digest_json(prepared["unit"]) != unit_digest:
                    raise BadRequest("The unit differs from the authorized evidence.",
                                     detail={"reason": "UNIT_DERIVATION_MISMATCH"})
                t.run(
                    "INSERT INTO vt.analysis_job (tenant_id,job_id,admission_id,discipline,operation,capability,requested_by,"
                    "grant_version,policy_version,model_id,model_version,model_manifest_sha256,model_artifact_sha256,"
                    "training_data_class,evidence_id,evidence_version,evidence_sha256,unit_sha256,input_digest) "
                    "VALUES ($1,$2,$3,'ML',$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)",
                    tenant, identity, outcome.admission_id, OPERATION, CAPABILITY, actor, current["version"], policy,
                    model_id, version, model["manifest_sha256"], model["artifact_sha256"], model["training_data_class"],
                    evidence_id, evidence_version, evidence_digest, unit_digest, input_digest,
                )
                job = AnalysisJob(tenant, "ML", OPERATION, actor, input_digest.hex(), policy, job_id=identity)
                record_state(t, job, correlation_id=correlation_id)
                record_state(t, job.to("QUEUED"), correlation_id=correlation_id)
            if outcome.admitted:
                return self._read(t, tenant, identity, actor, current["version"])
        # A capacity refusal is an admission decision and must survive the HTTP error.
        raise REFUSALS[outcome.http_status](detail={"dependency": "shared_admission", "reason": outcome.public_reason})

    def read(self, principal, identity):
        tenant, actor = principal.tenant_id, principal.principal_id
        with self.db.tenant_tx(tenant) as t:
            current = membership(t, tenant, actor)
            if not current or not authz.allowed(current["roles"], "ai.ml.result.read") \
                    or not permissions.allowed(current["roles"], "evidence.read_original"):
                raise NotVisible()
            return self._read(t, tenant, identity, actor, current["version"])

    @staticmethod
    def _read(t, tenant, identity, actor, grant_version):
        row = t.one(
            "SELECT r.envelope, ARRAY(SELECT state FROM vt.analysis_job_event e "
            "WHERE (e.tenant_id,e.job_id)=(j.tenant_id,j.job_id) ORDER BY position) AS history "
            "FROM vt.analysis_job j LEFT JOIN vt.ml_result r USING (tenant_id,job_id) "
            "WHERE j.tenant_id=$1 AND j.job_id=$2 AND j.requested_by=$3 AND j.grant_version=$4 AND j.discipline='ML'",
            tenant, identity, actor, grant_version,
        )
        if row is None:
            raise NotVisible()
        if row["envelope"] is not None:
            return row["envelope"]
        history = row["history"]
        return {"jobId": identity, "discipline": "ML", "jobState": history[-1], "stateHistory": history}

    def run_once(self):
        # A crash rolls back the lease, job transition, and result together. This
        # handler never spawns a process or acquires leases for other job kinds.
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
        row = t.one(
            "SELECT j.*, m.state AS model_state, "
            "(m.manifest_sha256=j.model_manifest_sha256 AND m.artifact_sha256=j.model_artifact_sha256 "
            "AND encode(m.policy_sha256,'hex')=j.policy_version AND m.training_data_class=j.training_data_class) "
            "AS model_identity_matches "
            "FROM vt.analysis_job j JOIN vt.ai_model m "
            "ON (m.tenant_id,m.model_id,m.version)=(j.tenant_id,j.model_id,j.model_version) "
            "WHERE j.tenant_id=$1 AND j.job_id=$2 AND j.admission_id=$3",
            tenant, identity, lease.admission_id,
        )
        history = job_history(t, tenant, identity)
        if row is None or history != ["REQUESTED", "QUEUED"]:
            raise RuntimeError("ML admission has no matching queued job")
        actor = str(row["requested_by"])
        cid = f"ml-{identity}-{lease.fence}"
        job = AnalysisJob(tenant, "ML", OPERATION, actor, row["input_digest"].hex(),
                          row["policy_version"], job_id=identity, history=history)
        current = membership(t, tenant, actor)
        result_digest = None
        if not may_infer(current) or current["version"] != row["grant_version"]:
            reason, disposition = "AUTHORIZATION_REVOKED", "FAILED"
            record_state(t, job.to("CANCELLED", reason), correlation_id=cid, reason=reason)
        else:
            if not row["model_identity_matches"]:
                reason = "MODEL_IDENTITY_CHANGED"
            elif row["model_state"] != "APPROVED":
                reason = "MODEL_NOT_APPROVED"
            else:
                reason = "MODEL_RUNTIME_UNAVAILABLE"
            disposition = "UNAVAILABLE"
            record_state(t, job.to("RUNNING"), correlation_id=cid)
            record_state(t, job.to("UNAVAILABLE", reason), correlation_id=cid, reason=reason)
            result_digest = self._store_unavailable(t, job, row, reason, cid)
        t.run("RESET ROLE")
        completed = self.admission.complete(t, lease, worker_id=self.worker_id, outcome=disposition,
                                            outcome_reason=reason, result_sha256=result_digest)
        if not completed.accepted:
            raise RuntimeError("Shared admission refused the ML completion fence")

    @staticmethod
    def _store_unavailable(t, job, row, reason, cid):
        evidence = {"evidenceId": str(row["evidence_id"]), "evidenceVersion": str(row["evidence_version"]),
                    "tenantId": job.tenant_id, "sha256": row["evidence_sha256"].hex(),
                    "digestOf": "ORIGINAL_EVIDENCE_BYTES", "authority": "VAULT_RECORD_AND_VERIFIED_BYTES"}
        native = {"schema": "veritrace.f02.ml_availability.v1", "state": "MODEL_UNAVAILABLE",
                  "unitDigest": row["unit_sha256"].hex(), "unitDerivation": "UNIT_JSON_V1", "reason": reason}
        native_digest = digest_json(native)
        result = contracts.build_result(
            discipline="ML", capability=CAPABILITY, tenant_id=job.tenant_id, job_id=job.job_id,
            requested_by=job.requested_by, state_history=job.history,
            model={"kind": "ML", "modelId": row["model_id"], "version": row["model_version"],
                   "manifestSha256": row["model_manifest_sha256"].hex(),
                   "artifactSha256": row["model_artifact_sha256"].hex(),
                   "runtime": "UNAVAILABLE", "trainingData": row["training_data_class"]},
            input_refs=[evidence], findings=[], confidence={"value": None, "semantics": "NONE", "calibrated": False},
            uncertainty={"state": "UNAVAILABLE"}, limitations=["No model was loaded or executed."],
            decision_policy={"sha256": job.policy_version}, human_review={"required": False, "consequential": False},
            evidence_state="UNAVAILABLE", protected_integrity=[], reason_codes=[reason],
            native={"schema": native["schema"], "digest": native_digest.hex(), "result": native},
        )
        result["inputDigest"] = job.input_digest
        contracts.seal(result)
        contracts.require_valid(result)
        result_digest = bytes.fromhex(result["resultDigest"])
        t.run(
            "INSERT INTO vt.ml_result (tenant_id,job_id,result_version,state,result_digest,native_digest,input_digest,envelope)"
            " VALUES ($1,$2,1,'MODEL_UNAVAILABLE',$3,$4,$5,$6)",
            job.tenant_id, job.job_id, result_digest, native_digest, row["input_digest"], result,
        )
        ProductAuditSink(t, cid).emit(tenant_id=job.tenant_id, principal_id=job.requested_by,
                                      action="ai.result.published", outcome="SUCCESS",
                                      detail={"jobId": job.job_id, "resultDigest": result["resultDigest"],
                                              "discipline": "ML", "runtime": "UNAVAILABLE"})
        return result_digest
