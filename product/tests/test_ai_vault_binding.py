"""F02.01 input preparation through the actual product vault and tenant database."""

import hashlib
import uuid

import pytest

from test_workflow_services import ingest, login
from veritrace import cli
from veritrace.errors import BadRequest, Forbidden, NotVisible
from veritrace_ai.authz import AIRequestContext


def test_bound_ml_inputs_use_persisted_bytes_and_respect_the_evidence_grant(lab_env, services):
    owner = lab_env["owner"]
    for tenant in ("t-alpha", "t-bravo"):
        tenant_id = lab_env["creds"][tenant]["tenant_id"]
        cli.create_principal(owner, tenant_id, "ml-analyst", "Synthetic ML analyst", ["ACT-ANALYST"],
                             f"pw-{tenant}-ml-analyst-0123456789")
    original = b'{"schema":"synthetic-ml-unit","value":1}'
    submitter = login(services, "t-alpha", "forensic")
    eid = ingest(services, submitter, original)["evidence_id"]
    assert services.evidence.seal(submitter.tenant_id, eid, correlation_id="ml-input") == "SEALED"
    analyst = login(services, "t-alpha", "ml-analyst")
    ctx = AIRequestContext.from_principal(analyst, purpose="fixture analysis", case_id="synthetic-case",
                                         granted_evidence_ids=[eid])
    other = AIRequestContext.from_principal(login(services, "t-bravo", "ml-analyst"),
                                           purpose="fixture analysis", case_id="synthetic-case",
                                           granted_evidence_ids=[eid])
    digest = hashlib.sha256(original).hexdigest()
    feed = services.ml_inputs.prepare(ctx, eid, version=1, claimed_sha256=digest)
    assert feed["unit"] == {"schema": "synthetic-ml-unit", "value": 1}
    assert feed["unit_derivation"] == "UNIT_JSON_V1" and feed["evidence_contents"] == {eid: original}
    assert feed["evidence_records"] == [{"evidenceId": eid, "evidenceVersion": "1",
                                          "tenantId": str(analyst.tenant_id), "sha256": digest}]
    assert feed["input_refs"] == feed["evidence_records"]
    for ref in (other, AIRequestContext.from_principal(analyst, purpose="fixture analysis",
                                                       case_id="synthetic-case",
                                                       granted_evidence_ids=[str(uuid.uuid4())])):
        with pytest.raises(NotVisible):
            services.ml_inputs.prepare(ref, eid, version=1)
    denied = AIRequestContext.from_principal(submitter, purpose="fixture analysis", case_id="synthetic-case")
    with pytest.raises(Forbidden):
        services.ml_inputs.prepare(denied, eid, version=1)
    with pytest.raises(BadRequest) as mismatch:
        services.ml_inputs.prepare(ctx, eid, version=1, claimed_sha256="0" * 64)
    assert mismatch.value.detail["reason"] == "CONTRADICTORY_EVIDENCE_DIGEST"
    with pytest.raises(NotVisible):
        services.ml_inputs.prepare(ctx, eid, version=2)
