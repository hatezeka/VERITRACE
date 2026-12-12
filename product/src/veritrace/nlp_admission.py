"""Persist bounded NLP requests using the existing SM-12 and shared admission tables."""

import uuid

from veritrace_ai import authz
from veritrace_ai.jobs import AnalysisJob
from veritrace_ai.nlp.limits import LAB_PROVISIONAL
from vt_admission.client import AdmissionUnavailable

from . import permissions
from .ai_execution import REFUSALS, digest_json, job_history, membership, record_state
from .errors import BadRequest, DependencyUnavailable, NotVisible, PayloadTooLarge


OPERATION = "ai.nlp.extract"
CAPABILITY = authz.capability_of(OPERATION)
KIND = "NLP_EXTRACT"
POLICY = digest_json({"algorithm": "veritrace.b02.nlp", "limits": LAB_PROVISIONAL.as_dict()}).hex()


def _uuid(value):
    try:
        return str(uuid.UUID(value))
    except (ValueError, TypeError, AttributeError) as error:
        raise NotVisible() from error


class NLPAdmission:
    """Laboratory entry point for NLP extraction requests. ``nlp_execution.NLPExecution`` executes them; the API
    routes are in ``api_ai``."""

    def __init__(self, db, vault, admission):
        self.db = db
        self.vault = vault
        self.admission = admission

    @staticmethod
    def _require_scope(t, ctx, evidence_id):
        current = membership(t, ctx.tenant_id, ctx.principal_id)
        if not current or str(current["version"]) != ctx.grant_version or not authz.allowed(current["roles"], OPERATION) \
                or not permissions.allowed(current["roles"], "evidence.read_original"):
            raise NotVisible()
        # Original vault records have no public classification authority. Require explicit scope and permission
        # to process the conservative default used by the isolated worker contract.
        if not ctx.granted_evidence_ids or evidence_id not in ctx.granted_evidence_ids \
                or "RESTRICTED" not in ctx.allowed_classifications:
            raise NotVisible()
        return current["version"]

    def submit(self, ctx, evidence_id, *, version, claimed_sha256, correlation_id):
        authz.require(ctx, OPERATION)
        evidence_id = _uuid(evidence_id)
        if type(version) is not int or not 1 <= version <= 2**31 - 1:
            raise BadRequest("An exact evidence version is required.")
        if not (ctx.purpose.strip() and len(ctx.purpose) <= 256 and ctx.case_id.strip() and len(ctx.case_id) <= 128):
            raise BadRequest("An authorized purpose and case identifier are required.")
        tenant, actor = ctx.tenant_id, ctx.principal_id
        with self.db.tenant_tx(tenant) as t:
            grant_version = self._require_scope(t, ctx, evidence_id)
            row = t.one("SELECT raw_sha256, size_bytes, storage_ref FROM vt.evidence "
                        "WHERE tenant_id=$1 AND evidence_id=$2 AND version=$3 AND state='PUBLISHED'",
                        tenant, evidence_id, version)
            if row is None:
                raise NotVisible()
            evidence_sha256 = bytes(row["raw_sha256"])
            if claimed_sha256 != evidence_sha256.hex():
                raise BadRequest("The evidence digest differs from its stored reference.",
                                 detail={"reason": "CONTRADICTORY_EVIDENCE_DIGEST"})
            if row["size_bytes"] > LAB_PROVISIONAL.max_input_bytes:
                raise PayloadTooLarge(detail={"max_bytes": LAB_PROVISIONAL.max_input_bytes})
            fingerprint = digest_json({
                "tenantId": tenant, "requestedBy": actor, "grantVersion": grant_version, "policyVersion": POLICY,
                "purpose": ctx.purpose, "caseId": ctx.case_id, "operation": OPERATION, "evidenceId": evidence_id,
                "evidenceVersion": version, "evidenceSha256": evidence_sha256.hex(), "evidenceSize": row["size_bytes"],
            })
            job_id = str(uuid.uuid5(uuid.UUID(tenant), fingerprint.hex()))
            try:
                admission = self.admission.submit(t, job_kind=KIND, job_ref=job_id, idempotency_key=f"nlp:{job_id}",
                                                  request_sha256=fingerprint, input_bytes=row["size_bytes"], actor=actor)
            except AdmissionUnavailable as error:
                raise DependencyUnavailable(detail={"dependency": "shared_admission", "reason": error.code}) from error
            if admission.decision == "QUEUED":
                self.vault.read_verified(row["storage_ref"], tenant, evidence_sha256, expected_size=row["size_bytes"])
                t.run("INSERT INTO vt.analysis_job (tenant_id,job_id,admission_id,discipline,operation,capability,"
                      "requested_by,grant_version,policy_version,evidence_id,evidence_version,evidence_sha256,"
                      "input_digest,purpose,case_id) VALUES ($1,$2,$3,'NLP',$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)",
                      tenant, job_id, admission.admission_id, OPERATION, CAPABILITY, actor, grant_version, POLICY,
                      evidence_id, version, evidence_sha256, fingerprint, ctx.purpose, ctx.case_id)
                job = AnalysisJob(tenant, "NLP", OPERATION, actor, fingerprint.hex(), POLICY, job_id=job_id)
                record_state(t, job, correlation_id=correlation_id)
                record_state(t, job.to("QUEUED"), correlation_id=correlation_id)
            if admission.admitted:
                return self._view(t, ctx, job_id)
        raise REFUSALS[admission.http_status](detail={"dependency": "shared_admission", "reason": admission.public_reason})

    def _job(self, t, ctx, job_id):
        row = t.one("SELECT * FROM vt.analysis_job WHERE tenant_id=$1 AND job_id=$2 AND requested_by=$3 AND discipline='NLP'",
                    ctx.tenant_id, job_id, ctx.principal_id)
        if row is None or row["purpose"] != ctx.purpose or row["case_id"] != ctx.case_id:
            raise NotVisible()
        current = self._require_scope(t, ctx, str(row["evidence_id"]))
        if current != row["grant_version"]:
            raise NotVisible()
        return row

    def _view(self, t, ctx, job_id):
        row = self._job(t, ctx, job_id)
        status = self.admission.status(t, row["admission_id"])
        if not status or status["job_kind"] != KIND or status["job_ref"] != job_id:
            raise DependencyUnavailable(detail={"dependency": "shared_admission"})
        return {"jobId": job_id, "discipline": "NLP", "stateHistory": job_history(t, ctx.tenant_id, job_id),
                "admissionState": status["state"], "inputDigest": row["input_digest"].hex()}

    def submit_for_principal(self, principal, evidence_id, body, *, correlation_id):
        """HTTP entry: the grant version is the requester's current one; purpose and case come from the body."""
        if not isinstance(body, dict) or set(body) != {"evidenceVersion", "sha256", "purpose", "caseId"}:
            raise BadRequest("Supply evidenceVersion, sha256, purpose and caseId.")
        purpose, case_id, claimed = body["purpose"], body["caseId"], body["sha256"]
        if not all(isinstance(v, str) for v in (purpose, case_id, claimed)):
            raise BadRequest("purpose, caseId and sha256 must be strings.")
        evidence_id = _uuid(evidence_id)
        with self.db.tenant_tx(principal.tenant_id) as t:
            current = membership(t, principal.tenant_id, principal.principal_id)
        if not current:
            raise NotVisible()
        ctx = authz.AIRequestContext.from_principal(
            principal, purpose=purpose, case_id=case_id, grant_version=str(current["version"]),
            granted_evidence_ids=(evidence_id,), allowed_classifications=("RESTRICTED",))
        return self.submit(ctx, evidence_id, version=body["evidenceVersion"], claimed_sha256=claimed,
                           correlation_id=correlation_id)

    def read_for_requester(self, principal, job_id):
        """The requester's own job, under the grant in force now. Purpose and case come from the stored request."""
        job_id = _uuid(job_id)
        tenant, actor = principal.tenant_id, principal.principal_id
        with self.db.tenant_tx(tenant) as t:
            row = t.one("SELECT evidence_id, purpose, case_id FROM vt.analysis_job "
                        "WHERE tenant_id=$1 AND job_id=$2 AND requested_by=$3 AND discipline='NLP'", tenant, job_id, actor)
            if row is None:
                raise NotVisible()
            current = membership(t, tenant, actor)
            if not current:
                raise NotVisible()
            ctx = authz.AIRequestContext.from_principal(
                principal, purpose=row["purpose"], case_id=row["case_id"], grant_version=str(current["version"]),
                granted_evidence_ids=(str(row["evidence_id"]),), allowed_classifications=("RESTRICTED",))
            view = self._view(t, ctx, job_id)
            result = t.one("SELECT envelope FROM vt.nlp_result WHERE tenant_id=$1 AND job_id=$2 AND result_version=1",
                           tenant, job_id)
            view["result"] = result["envelope"] if result else None
            return view

    def read(self, ctx, job_id):
        with self.db.tenant_tx(ctx.tenant_id) as t:
            return self._view(t, ctx, _uuid(job_id))

    def cancel(self, ctx, job_id, *, correlation_id):
        job_id = _uuid(job_id)
        with self.db.tenant_tx(ctx.tenant_id) as t:
            row = self._job(t, ctx, job_id)
            outcome = self.admission.cancel(t, row["admission_id"], actor=ctx.principal_id)
            if outcome["result"] == "CANCELLED":
                history = job_history(t, ctx.tenant_id, job_id)
                job = AnalysisJob(ctx.tenant_id, "NLP", OPERATION, ctx.principal_id, row["input_digest"].hex(),
                                  row["policy_version"], job_id=job_id, history=history)
                record_state(t, job.to("CANCELLED"), correlation_id=correlation_id, reason="CANCELLED_QUEUED")
            return self._view(t, ctx, job_id)
