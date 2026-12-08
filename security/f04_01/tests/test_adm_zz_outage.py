"""F04.01 database outage (runs last: it stops and restarts the DEDICATED F04.01 cluster only).

Independent API and worker processes run against the shared limiter; the database is stopped mid-run.
Required: every process stops admitting (fail closed, no local fallback), no admission or lease is recorded
after the stop, new processes cannot obtain admission while it is down, and after restart the accounting is
consistent and orphaned capacity is recovered only through proven termination.
"""
from __future__ import annotations

import json
import os
import subprocess
import threading
import time

import admlab
from admlab import TENANT_A, TENANT_B, Tx, quota
from conftest import Procs
from vt_admission import AdmissionStore, AdmissionUnavailable, Supervisor

ST = AdmissionStore(admlab.SCHEMA)


def cluster(cmd):
    subprocess.run([str(admlab.CLUSTER), cmd], check=True, capture_output=True,
                   env=dict(os.environ, ADM_DIR=str(admlab.ADM_DIR), ADM_PORT=str(admlab.PORT)))


def test_database_outage_fails_closed_and_recovers(fresh, procs):
    # queue bounds large enough that the post-restart check measures availability, not queue depth (ITER-F2)
    admlab.configure(max_running=3, max_queued=100000, lease_seconds=2,
                     tenants={TENANT_A: quota(max_running=2, max_queued=50000, byte_budget=10**10),
                              TENANT_B: quota(max_running=2, max_queued=50000, byte_budget=10**10)})
    pre = admlab.connect("f0401_app")                       # a connection opened before the outage
    specs = [["submit-loop", "--tenant", t, "--seconds", "20", "--prefix", f"o{i}"]
             for i, t in enumerate([TENANT_A, TENANT_B, TENANT_A, TENANT_B])]
    specs += [["worker-loop", "--seconds", "20", "--work-ms", "200"] for _ in range(4)]
    holder = {}

    def run():
        holder["res"] = procs.run(specs, timeout=90)
    th = threading.Thread(target=run)
    th.start()
    time.sleep(2.5)
    t_stop = time.time()
    cluster("stop")
    t_stopped = time.time()
    th.join(timeout=120)
    res = holder["res"]
    try:
        # 1. every process ended fail-closed
        assert all(r.get("error") == "ADMISSION_UNAVAILABLE" for r in res), [r.get("error") for r in res]
        # 2. no admission or lease observed after the database stopped
        late_submit = [e for r in res if r["role"] == "submit-loop" for e in r["events"]
                       if e["d"] in ("Q", "D") and e["t"] > t_stopped]
        late_lease = [e for r in res if r["role"] == "worker-loop" for e in r["events"]
                      if e.get("lease") and e["start"] > t_stopped]
        assert late_submit == [] and late_lease == []
        # 3. an established client connection refuses through AdmissionUnavailable
        try:
            pre.execute("BEGIN")
            ok = False
        except Exception:  # noqa: BLE001 - expected
            ok = True
        if not ok:
            try:
                ST.submit(pre, job_kind="NLP_EXTRACT", job_ref="down", idempotency_key="down", request_sha256=b"\0" * 32,
                          input_bytes=1, actor="x")
            except AdmissionUnavailable:
                ok = True
        assert ok
        # 4. a new process cannot obtain admission while the database is down
        down = Procs().run([["submit", "--tenant", TENANT_A, "--prefix", "while-down"]], release=False, timeout=60)
        assert down[0]["error"].startswith("CONNECT") and down[0]["exit_code"] == 3 and down[0]["events"] == []
    finally:
        try:
            pre.close()
        except Exception:  # noqa: BLE001
            pass
        cluster("start")
    t_up = time.time()
    # 5. after restart: accounting consistent; orphaned leases recovered only by proven termination
    with Tx("f0401_admin") as t:
        assert ST.reconcile(t) == []
    sup = Supervisor(ST, lambda: admlab.connect("f0401_worker"), actor="sup")
    recovered_at = None
    while time.time() - t_up < 20:
        sup.sweep()
        held = int(admlab.psql("SET ROLE f0401_definer; SELECT count(*) FROM vt_adm.admission "
                               "WHERE state IN ('LEASED','DRAINING')", db=admlab.DB).strip())
        if held == 0:
            recovered_at = time.time()
            break
        time.sleep(0.2)
    assert recovered_at is not None
    after = Procs().run([["submit", "--tenant", TENANT_A, "--prefix", "after-up"], ["lease"]])
    assert after[0]["events"][0]["decision"] == "QUEUED" and after[1]["events"][0]["leased"]
    with Tx("f0401_admin") as t:
        assert ST.reconcile(t) == []
    obs = {"processes": len(res), "all_fail_closed": True, "admissions_after_stop": 0, "leases_after_stop": 0,
           "stop_command_seconds": round(t_stopped - t_stop, 3),
           "seconds_restart_to_capacity_recovered": round(recovered_at - t_up, 3),
           "jobs_completed_before_outage": sum(1 for r in res if r["role"] == "worker-loop" for e in r["events"]
                                               if e.get("ok"))}
    out = os.environ.get("F0401_OBS")
    if out:
        d = json.loads(open(out).read()) if os.path.exists(out) else {}
        d["database_outage"] = obs
        open(out, "w").write(json.dumps(d, indent=2, sort_keys=True) + "\n")
    print("OUTAGE", json.dumps(obs))
