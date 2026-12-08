"""F04.01 functional tests in ONE process (real PostgreSQL, real roles).

These establish the semantics of each decision. They are NOT distributed qualification: multi-process
correctness is shown only by test_adm_multiprocess.py.
"""
from __future__ import annotations

import hashlib
import os
import time

import pytest

import admlab
from admlab import TENANT_A, TENANT_B, Tx, quota
from veritrace.db import pgwire
from vt_admission import AdmissionStore, AdmissionUnavailable

ST = AdmissionStore(admlab.SCHEMA)
D = lambda s: hashlib.sha256(s.encode()).digest()  # noqa: E731


def submit(tenant, ref, nbytes=100, key=None, kind="NLP_EXTRACT", digest=None):
    with Tx("f0401_app", tenant) as t:
        return ST.submit(t, job_kind=kind, job_ref=ref, idempotency_key=key or ref, request_sha256=digest or D(ref),
                         input_bytes=nbytes, actor="principal-1")


def lease(wid="w1", pid=None, start="1"):
    with Tx("f0401_worker") as t:
        return ST.lease(t, worker_id=wid, worker_host="testhost", worker_pid=pid or 4242, worker_pid_start=start,
                        job_kinds=("NLP_EXTRACT", "ML_SCORE"))


def worker(fn):
    with Tx("f0401_worker") as t:
        return fn(t)


def decisions(where="true"):
    return admlab.owner_query(f"SELECT action, outcome, coalesce(reason,'') FROM vt_adm.decision WHERE {where} ORDER BY seq")


# ------------------------------------------------------------------ least privilege and catalog
def test_runtime_roles_have_no_table_privileges_and_minimal_execute(fresh):
    rows = admlab.psql("""
      SELECT r.rolname, count(*) FILTER (WHERE has_table_privilege(r.rolname, c.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE'))
        FROM pg_roles r CROSS JOIN pg_class c
       WHERE r.rolname IN ('f0401_app','f0401_worker','f0401_admin','f0401_other') AND c.relnamespace = 'vt_adm'::regnamespace
         AND c.relkind = 'r' GROUP BY 1 ORDER BY 1""", db=admlab.DB)
    assert all(l.endswith("|0") for l in rows.strip().splitlines()), rows
    ex = admlab.psql("""
      SELECT r.rolname || ':' || string_agg(p.proname, ',' ORDER BY p.proname)
        FROM pg_roles r CROSS JOIN pg_proc p
       WHERE r.rolname IN ('f0401_app','f0401_worker','f0401_admin','f0401_other') AND p.pronamespace = 'vt_adm'::regnamespace
         AND has_function_privilege(r.rolname, p.oid, 'EXECUTE') GROUP BY r.rolname ORDER BY 1""", db=admlab.DB)
    got = dict(l.split(":") for l in ex.strip().splitlines())
    assert got == {"f0401_app": "cancel,status,submit,tenant_usage",
                   "f0401_worker": "complete,confirm_terminated,heartbeat,lease,reap",
                   "f0401_admin": "force_release,reconcile,set_global_config,set_tenant_quota"}, got
    cat = admlab.psql("""SELECT count(*) FILTER (WHERE NOT p.prosecdef AND p.proname NOT IN ('_tenant','decision_immutable')),
                                count(*) FILTER (WHERE p.prosecdef AND NOT (p.proconfig::text LIKE '%search_path=pg_catalog, pg_temp%')),
                                count(*) FILTER (WHERE pg_get_userbyid(p.proowner) <> 'f0401_definer')
                           FROM pg_proc p WHERE p.pronamespace='vt_adm'::regnamespace""", db=admlab.DB).strip()
    assert cat == "0|0|0", cat
    rls = admlab.psql("SELECT count(*) FROM pg_class WHERE relnamespace='vt_adm'::regnamespace AND relkind='r' "
                      "AND NOT (relrowsecurity AND relforcerowsecurity)", db=admlab.DB).strip()
    assert rls == "0"


def test_direct_table_access_and_quota_modification_are_denied(fresh):
    admlab.configure(tenants={TENANT_A: quota(max_running=1)})
    for role in ("f0401_app", "f0401_worker", "f0401_other"):
        for sql in ("UPDATE vt_adm.tenant_quota SET max_running = 1000",
                    "INSERT INTO vt_adm.byte_window VALUES ('%s', now(), 60, 0)" % TENANT_A,
                    "SELECT * FROM vt_adm.admission",
                    "SELECT vt_adm.set_tenant_quota('%s', 1000, 1000, 1, 60, 1, 60, 'x')" % TENANT_A,
                    "SELECT vt_adm.set_global_config(1000, 1000, 60, 3, 'x')"):
            c = admlab.connect(role)
            try:
                with pytest.raises(pgwire.DatabaseError) as e:
                    c.execute(sql)
                assert e.value.sqlstate == "42501", (role, sql, e.value.sqlstate)
            finally:
                c.close()
    assert admlab.owner_query("SELECT max_running FROM vt_adm.tenant_quota") == [["1"]]


def test_decision_log_is_append_only_even_for_its_writer(fresh):
    admlab.configure(tenants={TENANT_A: quota()})
    submit(TENANT_A, "j1")
    # the definer (the only writer) has no UPDATE/DELETE privilege at all
    for sql in ("UPDATE vt_adm.decision SET outcome = 'NOOP'", "DELETE FROM vt_adm.decision"):
        with pytest.raises(RuntimeError, match="permission denied"):
            admlab.psql(f"SET ROLE f0401_definer; {sql}", db=admlab.DB)
    # the table OWNER holds every privilege: only the trigger stops it (tenant bound so row security exposes rows)
    for sql in ("UPDATE vt_adm.decision SET outcome = 'NOOP'", "DELETE FROM vt_adm.decision", "TRUNCATE vt_adm.decision"):
        with pytest.raises(RuntimeError, match="append-only"):
            admlab.psql(f"SET ROLE f0401_owner; SELECT set_config('veritrace.tenant_id', '{TENANT_A}', false); {sql}",
                        db=admlab.DB)
    assert admlab.owner_query("SELECT count(*) FROM vt_adm.decision WHERE outcome = 'NOOP'") == [["0"]]


# ------------------------------------------------------------------ fail closed
def test_unconfigured_admission_and_unconfigured_tenant_refuse(fresh):
    o = submit(TENANT_A, "j1")
    assert (o.decision, o.reason, o.http_status) == ("REFUSED", "ADMISSION_NOT_CONFIGURED", 503)
    admlab.configure(tenants={})
    o = submit(TENANT_A, "j2")
    assert (o.decision, o.reason, o.http_status) == ("REFUSED", "TENANT_QUOTA_NOT_CONFIGURED", 503)
    assert lease() is None
    assert [d[2] for d in decisions("action='SUBMIT'")] == ["ADMISSION_NOT_CONFIGURED", "TENANT_QUOTA_NOT_CONFIGURED"]
    assert admlab.owner_query("SELECT count(*) FROM vt_adm.admission") == [["0"]]


def test_missing_tenant_context_is_an_error_not_a_default(fresh):
    admlab.configure(tenants={TENANT_A: quota()})
    with pytest.raises(AdmissionUnavailable, match="ADM_NO_TENANT_CONTEXT"):
        with Tx("f0401_app") as t:  # no tenant bound
            ST.submit(t, job_kind="NLP_EXTRACT", job_ref="j", idempotency_key="j", request_sha256=D("j"),
                      input_bytes=1, actor="x")
    with pytest.raises(ValueError):
        AdmissionStore.set_tenant(object(), "not-a-uuid")


def test_invalid_resource_configuration_is_rejected(fresh):
    for bad in (dict(max_running=-1), dict(byte_budget=-5), dict(window_seconds=0), dict(max_run_seconds=0)):
        q = quota(**bad)
        with pytest.raises(AdmissionUnavailable, match="23514"):
            with Tx("f0401_admin") as t:
                ST.set_tenant_quota(t, tenant_id=TENANT_A, actor="admin", **q)
    with pytest.raises(AdmissionUnavailable, match="23514"):
        with Tx("f0401_admin") as t:
            ST.set_global_config(t, max_running=0, max_queued=1, lease_seconds=1, max_attempts=1, actor="admin")
    for bad in (dict(input_bytes=-1), dict(request_sha256=b"short")):
        with pytest.raises(ValueError):
            with Tx("f0401_app", TENANT_A) as t:
                ST.submit(t, job_kind="NLP_EXTRACT", job_ref="j", idempotency_key="j",
                          **{"request_sha256": D("j"), "input_bytes": 1, **bad}, actor="x")
    with pytest.raises(AdmissionUnavailable, match="22023"):
        with Tx("f0401_app", TENANT_A) as t:
            ST.submit(t, job_kind="bad kind", job_ref="j", idempotency_key="j", request_sha256=D("j"), input_bytes=1,
                      actor="x")


# ------------------------------------------------------------------ quotas, queues, windows, idempotency
def test_queue_bounds_and_job_size(fresh):
    admlab.configure(max_queued=5, tenants={TENANT_A: quota(max_queued=3, max_job_bytes=1000),
                                            TENANT_B: quota(max_queued=10)})
    assert [submit(TENANT_A, f"a{i}").decision for i in range(4)] == ["QUEUED"] * 3 + ["REFUSED"]
    o = submit(TENANT_A, "a9")
    assert (o.reason, o.http_status, o.public_reason) == ("TENANT_QUEUE_FULL", 429, "NLP_TENANT_QUOTA")
    outs = [submit(TENANT_B, f"b{i}") for i in range(4)]
    assert [o.decision for o in outs] == ["QUEUED", "QUEUED", "REFUSED", "REFUSED"]
    assert outs[-1].reason == "GLOBAL_QUEUE_FULL"
    admlab.configure(max_queued=50, tenants={TENANT_A: quota(max_queued=50, max_job_bytes=1000)})
    o = submit(TENANT_A, "big", nbytes=1001)
    assert (o.reason, o.http_status) == ("JOB_INPUT_TOO_LARGE", 413)


def test_byte_budget_exhaustion_and_window_rollover(fresh):
    admlab.configure(tenants={TENANT_A: quota(byte_budget=1000, window_seconds=2, max_job_bytes=1000)})
    # align to the start of a fresh 2-second database window
    now = float(admlab.psql("SELECT extract(epoch FROM now())", db=admlab.DB))
    time.sleep(2 - (now % 2) + 0.05)
    assert submit(TENANT_A, "x1", 600).decision == "QUEUED"
    assert submit(TENANT_A, "x2", 400).decision == "QUEUED"          # exactly at budget
    o = submit(TENANT_A, "x3", 1)
    assert (o.decision, o.reason, o.http_status) == ("REFUSED", "TENANT_BYTE_BUDGET_EXHAUSTED", 429)
    assert 1 <= o.retry_after_seconds <= 2
    assert submit(TENANT_B, "other", 1).reason == "TENANT_QUOTA_NOT_CONFIGURED"  # budgets are per tenant
    time.sleep(o.retry_after_seconds + 0.1)
    assert submit(TENANT_A, "x4", 1000).decision == "QUEUED"          # next window
    windows = admlab.owner_query("SELECT bytes_charged FROM vt_adm.byte_window ORDER BY window_start")
    assert windows == [["1000"], ["1000"]]
    with Tx("f0401_admin") as t:
        assert ST.reconcile(t) == []


def test_idempotent_submission_and_unique_job_identity(fresh):
    admlab.configure(tenants={TENANT_A: quota(byte_budget=1000)})
    o1 = submit(TENANT_A, "job-1", 300, key="k1")
    o2 = submit(TENANT_A, "job-1", 300, key="k1")
    assert (o2.decision, o2.admission_id, o2.http_status) == ("DUPLICATE", o1.admission_id, 202)
    assert submit(TENANT_A, "job-1", 300, key="k1", digest=D("other")).reason == "IDEMPOTENCY_CONFLICT"
    assert submit(TENANT_A, "job-1", 300, key="k2").reason == "JOB_ALREADY_SUBMITTED"
    assert admlab.owner_query("SELECT bytes_charged FROM vt_adm.byte_window") == [["300"]]  # charged once
    assert submit(TENANT_B, "job-1", 300, key="k1").reason == "TENANT_QUOTA_NOT_CONFIGURED"  # identity is per tenant


def test_caller_rollback_leaves_no_admission_charge_or_decision(fresh):
    admlab.configure(tenants={TENANT_A: quota()})
    c = admlab.connect("f0401_app")
    c.execute("BEGIN")
    c.execute("SELECT set_config('veritrace.tenant_id', $1, true)", (TENANT_A,))
    assert ST.submit(c, job_kind="NLP_EXTRACT", job_ref="r1", idempotency_key="r1", request_sha256=D("r1"),
                     input_bytes=50, actor="x").decision == "QUEUED"
    c.execute("ROLLBACK")
    c.close()
    assert admlab.owner_query("SELECT (SELECT count(*) FROM vt_adm.admission), (SELECT count(*) FROM vt_adm.byte_window), "
                              "(SELECT count(*) FROM vt_adm.decision WHERE action='SUBMIT')") == [["0", "0", "0"]]


# ------------------------------------------------------------------ leases, fencing, stale workers
def test_capacity_caps_in_one_process(fresh):
    admlab.configure(max_running=3, tenants={TENANT_A: quota(max_running=2), TENANT_B: quota(max_running=2)})
    for i in range(3):                      # all of A first: FIFO alone would hand A three slots
        submit(TENANT_A, f"a{i}")
    for i in range(3):
        submit(TENANT_B, f"b{i}")
    got = [lease(f"w{i}") for i in range(5)]
    held = [g for g in got if g]
    assert len(held) == 3
    per = {t: sum(1 for g in held if g.tenant_id == t) for t in (TENANT_A, TENANT_B)}
    assert per == {TENANT_A: 2, TENANT_B: 1}, per   # A capped at 2; the third slot goes to B


def test_expired_lease_keeps_capacity_and_fences_the_old_worker(fresh):
    admlab.configure(max_running=1, lease_seconds=1, tenants={TENANT_A: quota(max_running=1)})
    submit(TENANT_A, "j1")
    submit(TENANT_A, "j2")
    old = lease("old", pid=999991, start="111")
    time.sleep(1.2)
    assert worker(lambda t: ST.heartbeat(t, old, worker_id="old")).reason == "LEASE_EXPIRED"
    assert worker(lambda t: ST.complete(t, old, worker_id="old", outcome="COMPLETED")).reason == "LEASE_EXPIRED"
    drained = worker(lambda t: ST.reap(t, actor="sup"))
    assert [d["admission_id"] for d in drained] == [old.admission_id]
    assert lease("new") is None                       # capacity still held: termination not confirmed
    bad = {"worker_host": "testhost", "worker_pid": 999991, "worker_pid_start": "999"}
    assert worker(lambda t: ST.confirm_terminated(t, admission_id=old.admission_id, fence=old.fence, actor="sup",
                                                  evidence=bad))["reason"] == "EPOCH_MISMATCH"
    ok = {"worker_host": "testhost", "worker_pid": 999991, "worker_pid_start": "111"}
    r = worker(lambda t: ST.confirm_terminated(t, admission_id=old.admission_id, fence=old.fence, actor="sup", evidence=ok))
    assert (r["accepted"], r["new_state"]) == (True, "QUEUED")        # requeued, attempts remain
    new = lease("new")
    assert new is not None and new.fence > old.fence
    assert worker(lambda t: ST.complete(t, old, worker_id="old", outcome="COMPLETED")).reason == "STALE_FENCE"
    assert worker(lambda t: ST.complete(t, new, worker_id="new", outcome="COMPLETED")).accepted
    assert worker(lambda t: ST.complete(t, new, worker_id="new", outcome="COMPLETED")).reason == "DUPLICATE_COMPLETION"


def test_refused_completion_rolls_back_the_workers_result(fresh):
    admlab.configure(max_running=1, lease_seconds=1, tenants={TENANT_A: quota()})
    submit(TENANT_A, "j1")
    l = lease("w")
    time.sleep(1.2)
    c = admlab.connect("f0401_worker")
    c.execute("BEGIN")
    c.execute("INSERT INTO adm_testing.results VALUES ($1::uuid, $2::bigint, 'late')", (l.admission_id, l.fence))
    r = ST.complete(c, l, worker_id="w", outcome="COMPLETED")
    assert not r.accepted
    c.execute("ROLLBACK")  # contract: refused completion => roll back the result
    c.close()
    assert admlab.psql("SELECT count(*) FROM adm_testing.results", db=admlab.DB).strip() == "0"


def test_run_deadline_cannot_be_extended_and_is_not_retried(fresh):
    admlab.configure(max_running=1, lease_seconds=5, tenants={TENANT_A: quota(max_run_seconds=1)})
    submit(TENANT_A, "j1")
    l = lease("w", pid=999992, start="5")
    assert l.lease_expires_at == l.run_deadline           # lease capped by the run deadline
    time.sleep(1.1)
    assert worker(lambda t: ST.heartbeat(t, l, worker_id="w")).reason in ("LEASE_EXPIRED", "RUN_DEADLINE_EXCEEDED")
    d = worker(lambda t: ST.reap(t, actor="sup"))
    assert d[0]["drain_reason"] == "RUN_DEADLINE"
    r = worker(lambda t: ST.confirm_terminated(t, admission_id=l.admission_id, fence=l.fence, actor="sup",
                                               evidence={"worker_host": "testhost", "worker_pid": 999992,
                                                         "worker_pid_start": "5"}))
    assert r["new_state"] == "FINISHED"
    with Tx("f0401_app", TENANT_A) as t:
        s = ST.status(t, l.admission_id)
    assert (s["outcome"], s["outcome_reason"]) == ("FAILED", "RUN_DEADLINE_EXCEEDED")


def test_attempts_are_bounded(fresh):
    admlab.configure(max_running=1, lease_seconds=1, max_attempts=2, tenants={TENANT_A: quota()})
    submit(TENANT_A, "j1")
    for attempt in (1, 2):
        l = lease("w", pid=999993, start=str(attempt))
        assert l.attempt == attempt
        time.sleep(1.1)
        worker(lambda t: ST.reap(t, actor="sup"))
        r = worker(lambda t: ST.confirm_terminated(t, admission_id=l.admission_id, fence=l.fence, actor="sup",
                                                   evidence={"worker_host": "testhost", "worker_pid": 999993,
                                                             "worker_pid_start": str(attempt)}))
    assert r["new_state"] == "FINISHED"
    assert lease("w") is None


# ------------------------------------------------------------------ cancellation and tenant isolation
def test_cancellation_of_queued_and_running_jobs(fresh):
    admlab.configure(max_running=1, tenants={TENANT_A: quota()})
    q = submit(TENANT_A, "queued-1")
    with Tx("f0401_app", TENANT_A) as t:
        assert ST.cancel(t, q.admission_id, actor="p")["result"] == "CANCELLED"
    r = submit(TENANT_A, "run-1")
    l = lease("w", pid=999994, start="7")
    with Tx("f0401_app", TENANT_A) as t:
        assert ST.cancel(t, r.admission_id, actor="p")["result"] == "DRAINING"
    assert worker(lambda t: ST.heartbeat(t, l, worker_id="w")).reason == "AUTHORITY_REVOKED_CANCELLED"
    assert worker(lambda t: ST.complete(t, l, worker_id="w", outcome="COMPLETED")).reason == "AUTHORITY_REVOKED_CANCELLED"
    submit(TENANT_A, "next")
    assert lease("w2") is None                                       # capacity held until termination proven
    worker(lambda t: ST.confirm_terminated(t, admission_id=l.admission_id, fence=l.fence, actor="sup",
                                           evidence={"worker_host": "testhost", "worker_pid": 999994, "worker_pid_start": "7"}))
    assert lease("w2") is not None
    with Tx("f0401_app", TENANT_A) as t:
        assert ST.status(t, r.admission_id)["outcome_reason"] == "CANCELLED_RUNNING"


def test_cross_tenant_status_cancel_and_usage_are_denied(fresh):
    admlab.configure(tenants={TENANT_A: quota(), TENANT_B: quota()})
    a = submit(TENANT_A, "secret-a", 777)
    with Tx("f0401_app", TENANT_B) as t:
        assert ST.status(t, a.admission_id) is None
        assert ST.cancel(t, a.admission_id, actor="intruder")["result"] == "NOT_FOUND"
        u = ST.usage(t)
    assert (u["queued"], u["bytes_charged"]) == (0, 0)
    with Tx("f0401_app", TENANT_A) as t:
        assert ST.status(t, a.admission_id)["state"] == "QUEUED"
    assert decisions("action='CANCEL'")[-1][1:] == ["REFUSED", "NOT_FOUND"]


def test_force_release_requires_reason_and_is_audited(fresh):
    admlab.configure(max_running=1, lease_seconds=1, tenants={TENANT_A: quota()})
    submit(TENANT_A, "j1")
    l = lease("w", pid=999995, start="9")
    time.sleep(1.1)
    worker(lambda t: ST.reap(t, actor="sup"))
    with pytest.raises(AdmissionUnavailable, match="ADM_REASON_REQUIRED"):
        with Tx("f0401_admin") as t:
            ST.force_release(t, l.admission_id, reason="short", actor="ops")
    with Tx("f0401_admin") as t:
        assert ST.force_release(t, l.admission_id, reason="host lost; operator accepts risk", actor="ops")
    assert decisions("action='FORCE_RELEASE'") == [["FORCE_RELEASE", "ACCEPTED", "FORCED_RELEASE_UNCONFIRMED"]]


def test_every_refusal_is_audited_without_payload(fresh):
    admlab.configure(tenants={TENANT_A: quota(max_queued=1)})
    submit(TENANT_A, "j1")
    submit(TENANT_A, "j2")
    rows = admlab.owner_query("SELECT outcome, reason, detail::text FROM vt_adm.decision WHERE action='SUBMIT' ORDER BY seq")
    assert [r[:2] for r in rows] == [["ACCEPTED", ""], ["REFUSED", "TENANT_QUEUE_FULL"]]
    assert all(set(__import__("json").loads(r[2])) <= {"job_kind", "job_ref", "input_bytes", "window_start", "used_after",
                                                       "queued", "max_queued"} for r in rows)
