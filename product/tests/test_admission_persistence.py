"""The adopted resource coordinator uses the existing tenant transaction and restricted roles."""

import hashlib
import uuid

from veritrace import cli
from veritrace.db.pool import Tx


def _submit(admission, tx, ref):
    return admission.submit(tx, job_kind="NLP_EXTRACT", job_ref=ref, idempotency_key=ref,
                            request_sha256=hashlib.sha256(ref.encode()).digest(), input_bytes=32, actor="fixture")


def test_resource_admission_has_no_default_budget_and_preserves_tenant_scope(lab_env, services):
    alpha = lab_env["creds"]["t-alpha"]["tenant_id"]
    bravo = lab_env["creds"]["t-bravo"]["tenant_id"]
    admission = services.admission
    with services.db.tenant_tx(alpha) as t:
        refused = _submit(admission, t, uuid.uuid4().hex)
        assert not refused.admitted and refused.admission_id is None

    owner = lab_env["owner"]
    cli._tx(owner)
    admin = Tx(owner)
    admission.set_global_config(admin, max_running=2, max_queued=2, lease_seconds=15, max_attempts=2, actor="fixture")
    for tenant in (alpha, bravo):
        admission.set_tenant_quota(admin, tenant_id=tenant, max_running=1, max_queued=1, byte_budget=64,
                                   window_seconds=60, max_job_bytes=32, max_run_seconds=30, actor="fixture")
    owner.execute("COMMIT")
    ref = uuid.uuid4().hex
    with services.db.tenant_tx(alpha) as t:
        queued = _submit(admission, t, ref)
        replay = _submit(admission, t, ref)
        limited = _submit(admission, t, uuid.uuid4().hex)
        assert queued.admitted and replay.admission_id == queued.admission_id
        assert not limited.admitted and limited.public_reason == "NLP_TENANT_QUOTA"
        assert admission.status(t, queued.admission_id)["state"] == "QUEUED"
    with services.db.tenant_tx(bravo) as t:
        assert admission.status(t, queued.admission_id) is None
        assert _submit(admission, t, uuid.uuid4().hex).admitted
        controls = t.one(
            "SELECT has_table_privilege('veritrace_app', 'vt_adm.admission', 'INSERT') AS writes, "
            "has_function_privilege('veritrace_app','vt_adm.lease(text,text,integer,text,text[])','EXECUTE') AS app_lease, "
            "has_function_privilege('veritrace_admission_worker','vt_adm.lease(text,text,integer,text,text[])','EXECUTE') "
            "AS worker_lease"
        )
        assert controls == {"writes": False, "app_lease": False, "worker_lease": True}


def test_admission_routine_role_grants_match_published_boundaries(lab_env):
    routines = lab_env["owner"].execute(
        "SELECT p.proname AS name, p.proowner::regrole::text AS owner, "
        "has_function_privilege('public', p.oid, 'EXECUTE') AS public_execute, "
        "has_function_privilege('veritrace_app', p.oid, 'EXECUTE') AS app_execute, "
        "has_function_privilege('veritrace_admission_worker', p.oid, 'EXECUTE') AS worker_execute "
        "FROM pg_proc p WHERE p.pronamespace = 'vt_adm'::regnamespace"
    ).dicts()
    assert routines
    assert all(row["owner"] == "veritrace_definer" and not row["public_execute"] for row in routines)
    assert {row["name"] for row in routines if row["app_execute"]} == {
        "submit", "cancel", "status", "tenant_usage", "take_request", "login_accounting_begin",
        "login_accounting_finish",
    }
    assert {row["name"] for row in routines if row["worker_execute"]} == {
        "lease", "heartbeat", "complete", "reap", "confirm_terminated",
    }
