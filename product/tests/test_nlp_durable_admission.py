"""Test the real product vault and shared SM-12 queue while NLP HTTP remains disabled."""

from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import uuid

import pytest

from test_workflow_services import ingest, login
from veritrace import cli
from veritrace.api import Services
from veritrace.db.pool import Tx
from veritrace.errors import BadRequest, NotVisible, RateLimited
from veritrace_ai.authz import AIRequestContext


def _replay_in_separate_process(settings, slug, password, evidence_id, digest):
    options = settings.model_dump(mode="json", exclude={"db_owner_password", "ai_admission_worker_password"})
    options["db_app_password"] = settings.db_app_password.get_secret_value()
    program = """
import json
import os
import sys
from dataclasses import replace

from veritrace.api import Services
from veritrace.config import Settings
from veritrace.errors import RateLimited
from veritrace_ai.authz import AIRequestContext

q = json.load(sys.stdin)
s = Services(Settings(**q['settings']))
try:
    p = s.identity.login(q['slug'], 'forensic', q['password'], correlation_id='nlp-process')[1]
    ctx = AIRequestContext.from_principal(p, purpose='synthetic analysis', case_id='qualification-1',
                                         grant_version='1', granted_evidence_ids=[q['evidence']])
    replay = s.nlp_admission.submit(ctx, q['evidence'], version=1, claimed_sha256=q['digest'], correlation_id='nlp-replay')
    try:
        s.nlp_admission.submit(replace(ctx, case_id='remote-capacity-refusal'), q['evidence'], version=1,
                               claimed_sha256=q['digest'], correlation_id='nlp-full')
    except RateLimited as refusal:
        print(json.dumps({'pid': os.getpid(), 'replay': replay, 'quota': refusal.detail['reason']}))
    else:
        raise AssertionError('The second process did not enforce the shared tenant queue limit.')
finally:
    s.db.close()
"""
    result = subprocess.run([sys.executable, "-B", "-c", program], input=json.dumps({
        "settings": options, "slug": slug, "password": password, "evidence": evidence_id, "digest": digest,
    }), env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")},
        capture_output=True, text=True, check=True, timeout=20)
    return json.loads(result.stdout)


def test_nlp_submission_replay_quota_scope_and_cancellation_survive_service_recreation(lab_env, services, request):
    conn = lab_env["owner"]
    slug = f"nlp-admission-{uuid.uuid4().hex[:10]}"
    password = "synthetic-nlp-qualification-password"
    tenant = cli.create_tenant(conn, slug, "Isolated durable NLP admission")
    cli.provision_lab_keys(conn, lab_env["data"], tenant)
    cli.create_principal(conn, tenant, "forensic", "Synthetic NLP requester", ["ACT-FORENSIC", "ACT-COLLECTOR"], password)
    principal = services.identity.login(slug, "forensic", password, correlation_id="nlp-intake")[1]
    raw = b"Synthetic report: a single documentation address 192.0.2.12."
    evidence_id = ingest(services, principal, raw)["evidence_id"]
    assert services.evidence.seal(tenant, evidence_id, correlation_id="nlp-seal") == "SEALED"
    digest = hashlib.sha256(raw).hexdigest()
    ctx = AIRequestContext.from_principal(principal, purpose="synthetic analysis", case_id="qualification-1",
                                         grant_version="1", granted_evidence_ids=[evidence_id])
    with pytest.raises(BadRequest, match="digest differs"):
        services.nlp_admission.submit(ctx, evidence_id, version=1, claimed_sha256="0" * 64, correlation_id="nlp-wrong")
    with pytest.raises(NotVisible):
        services.nlp_admission.submit(ctx, evidence_id, version=2, claimed_sha256=digest, correlation_id="nlp-wrong")
    with pytest.raises(NotVisible):
        services.nlp_admission.submit(replace(ctx, granted_evidence_ids=None), evidence_id, version=1,
                                      claimed_sha256=digest, correlation_id="nlp-unscoped")
    denied_class = AIRequestContext.from_principal(principal, purpose=ctx.purpose, case_id=ctx.case_id,
                                                   grant_version="1", granted_evidence_ids=[evidence_id],
                                                   allowed_classifications=[])
    assert denied_class.allowed_classifications == frozenset()
    with pytest.raises(NotVisible):
        services.nlp_admission.submit(denied_class, evidence_id, version=1, claimed_sha256=digest, correlation_id="nlp-class")

    cli._tx(conn)
    conn.execute("SET LOCAL ROLE veritrace_definer")
    previous = conn.execute("SELECT * FROM vt_adm.global_config").one()
    services.admission.set_global_config(Tx(conn), max_running=2, max_queued=100, lease_seconds=15,
                                         max_attempts=2, actor="nlp-test")
    services.admission.set_tenant_quota(Tx(conn), tenant_id=tenant, max_running=1, max_queued=1,
                                       byte_budget=4096, window_seconds=600, max_job_bytes=1024,
                                       max_run_seconds=30, actor="nlp-test")
    conn.execute("COMMIT")

    def restore_config():
        cli._tx(conn)
        try:
            if previous is None:
                conn.execute("TRUNCATE TABLE vt_adm.global_config")
            else:
                conn.execute("SET LOCAL ROLE veritrace_definer")
                fields = ("max_running", "max_queued", "lease_seconds", "max_attempts", "version", "updated_at", "updated_by")
                conn.execute("UPDATE vt_adm.global_config SET max_running=$1,max_queued=$2,lease_seconds=$3,"
                             "max_attempts=$4,version=$5,updated_at=$6,updated_by=$7 WHERE singleton",
                             tuple(previous[field] for field in fields))
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise

    request.addfinalizer(restore_config)
    accepted = services.nlp_admission.submit(ctx, evidence_id, version=1, claimed_sha256=digest, correlation_id="nlp-queue")
    assert accepted["stateHistory"] == ["REQUESTED", "QUEUED"] and accepted["admissionState"] == "QUEUED"
    remote = _replay_in_separate_process(services.settings, slug, password, evidence_id, digest)
    assert remote["pid"] != os.getpid()
    assert remote["replay"] == accepted and remote["quota"] == "NLP_TENANT_QUOTA"
    identity = accepted["jobId"]
    before_restart = services.db
    recreated = Services(services.settings)
    try:
        assert recreated.db is not before_restart
        assert recreated.nlp_admission.read(ctx, identity) == accepted
        assert recreated.nlp_admission.submit(ctx, evidence_id, version=1, claimed_sha256=digest,
                                               correlation_id="nlp-replay") == accepted
        other_case = replace(ctx, case_id="qualification-2")
        with pytest.raises(RateLimited) as refusal:
            recreated.nlp_admission.submit(other_case, evidence_id, version=1, claimed_sha256=digest, correlation_id="nlp-full")
        assert refusal.value.detail["reason"] == "NLP_TENANT_QUOTA"
        with pytest.raises(NotVisible):
            recreated.nlp_admission.read(other_case, identity)
        foreign = login(recreated, "t-bravo", "forensic")
        outside = AIRequestContext.from_principal(foreign, purpose=ctx.purpose, case_id=ctx.case_id, grant_version="1",
                                                  granted_evidence_ids=[evidence_id])
        with pytest.raises(NotVisible):
            recreated.nlp_admission.read(outside, identity)
        with recreated.db.tenant_tx(tenant) as tx:
            entries = tx.q("SELECT discipline, evidence_id, evidence_version, evidence_sha256, unit_sha256 "
                           "FROM vt.analysis_job")
            assert len(entries) == 1
            row = entries[0]
            assert row["discipline"] == "NLP" and str(row["evidence_id"]) == evidence_id
            assert row["evidence_version"] == 1 and row["evidence_sha256"].hex() == digest and row["unit_sha256"] is None
        cancelled = recreated.nlp_admission.cancel(ctx, identity, correlation_id="nlp-cancel")
        assert cancelled["admissionState"] == "FINISHED"
        assert cancelled["stateHistory"] == ["REQUESTED", "QUEUED", "CANCELLED"]
        assert recreated.nlp_admission.cancel(ctx, identity, correlation_id="nlp-recancel") == cancelled
        assert services.nlp_admission.read(ctx, identity) == cancelled
    finally:
        recreated.db.close()
