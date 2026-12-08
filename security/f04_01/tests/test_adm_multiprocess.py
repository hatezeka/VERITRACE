"""F04.01 DISTRIBUTED qualification: independent OS processes, each with its own PostgreSQL connection.

Every test here starts separate `python -I probes/adm_proc.py` processes, waits until all have connected, then
releases them at once through a start file. Expected outcomes are fixed from the configured limits before the run.
Observations (counts, latencies, recovery times) are written to $F0401_OBS when set.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

import admlab
from admlab import TENANT_A, TENANT_B, TENANT_C, Tx, quota
from conftest import PROC
from vt_admission import AdmissionStore, Supervisor

ST = AdmissionStore(admlab.SCHEMA)
OBS: dict = {}


def record(name, **kw):
    OBS[name] = kw
    out = os.environ.get("F0401_OBS")
    if out:
        Path(out).write_text(json.dumps(OBS, indent=2, sort_keys=True, default=str) + "\n")


def q(sql):
    return admlab.psql(f"SET ROLE f0401_definer; {sql}", db=admlab.DB).strip()


def reconcile():
    with Tx("f0401_admin") as t:
        return ST.reconcile(t)


def submit_direct(tenant, ref, nbytes=100):
    import hashlib
    with Tx("f0401_app", tenant) as t:
        return ST.submit(t, job_kind="NLP_EXTRACT", job_ref=ref, idempotency_key=ref,
                         request_sha256=hashlib.sha256(ref.encode()).digest(), input_bytes=nbytes, actor="setup")


def lease_direct(wid, pid=1, start="1"):
    with Tx("f0401_worker") as t:
        return ST.lease(t, worker_id=wid, worker_host="setup", worker_pid=pid, worker_pid_start=start,
                        job_kinds=("NLP_EXTRACT",))


def events(results):
    return [e for r in results for e in r["events"]]


def lat(evts, key="latency_ms"):
    v = sorted(e[key] for e in evts if key in e)
    return {"n": len(v), "p50": v[len(v) // 2], "p95": v[int(len(v) * 0.95) - 1], "max": v[-1]} if v else {}


# ------------------------------------------------------------------ races for the final slot
def test_mp_final_queue_slot(fresh, procs):
    admlab.configure(tenants={TENANT_A: quota(max_queued=5)})
    for i in range(4):
        submit_direct(TENANT_A, f"pre{i}")
    res = procs.run([["submit", "--tenant", TENANT_A, "--prefix", f"r{i}"] for i in range(16)])
    ev = events(res)
    assert all(r["exit_code"] == 0 and "error" not in r for r in res)
    won = [e for e in ev if e["decision"] == "QUEUED"]
    assert len(won) == 1, ev
    assert sorted({e["reason"] for e in ev if e["decision"] == "REFUSED"}) == ["TENANT_QUEUE_FULL"]
    assert q("SELECT count(*) FROM vt_adm.admission WHERE state='QUEUED'") == "5"
    record("final_queue_slot", processes=16, winners=len(won), refused=len(ev) - len(won), latency=lat(ev))


def test_mp_final_running_slot(fresh, procs):
    admlab.configure(max_running=3, tenants={TENANT_A: quota(max_running=10)})
    for i in range(12):
        submit_direct(TENANT_A, f"j{i}")
    assert lease_direct("pre1") and lease_direct("pre2")
    res = procs.run([["lease"] for _ in range(12)])
    ev = events(res)
    won = [e for e in ev if e["leased"]]
    assert len(won) == 1, ev
    assert q("SELECT count(*) FROM vt_adm.admission WHERE state IN ('LEASED','DRAINING')") == "3"
    fences = q("SELECT string_agg(fence::text, ',' ORDER BY fence) FROM vt_adm.admission WHERE state='LEASED'")
    assert len(set(fences.split(","))) == 3                          # unique fencing tokens
    record("final_running_slot", processes=12, winners=len(won), latency=lat(ev))


# ------------------------------------------------------------------ same tenant, shared budget
def test_mp_same_tenant_byte_budget(fresh, procs):
    admlab.configure(tenants={TENANT_A: quota(max_queued=1000, byte_budget=10_000, max_job_bytes=1000)})
    res = procs.run([["submit", "--tenant", TENANT_A, "--n", "4", "--bytes", "1000", "--prefix", f"b{i}"]
                     for i in range(16)])
    ev = events(res)
    acc = [e for e in ev if e["decision"] == "QUEUED"]
    assert len(acc) == 10, len(acc)                                   # 64 attempts x 1000 B, budget 10,000 B
    assert {e["reason"] for e in ev if e["decision"] == "REFUSED"} == {"TENANT_BYTE_BUDGET_EXHAUSTED"}
    assert q("SELECT sum(bytes_charged) FROM vt_adm.byte_window") == "10000"
    assert reconcile() == []
    record("same_tenant_byte_budget", processes=16, attempts=len(ev), accepted=len(acc), budget=10000,
           charged=10000, latency=lat(ev))


def test_mp_tenants_share_global_capacity(fresh, procs):
    admlab.configure(max_running=4, tenants={t: quota(max_running=3) for t in (TENANT_A, TENANT_B, TENANT_C)})
    for t in (TENANT_A, TENANT_B, TENANT_C):
        for i in range(6):
            submit_direct(t, f"{t[:4]}-{i}")
    res = procs.run([["lease"] for _ in range(16)])
    ev = events(res)
    won = [e for e in ev if e["leased"]]
    per = {t: sum(1 for e in won if e["tenant_id"] == t) for t in (TENANT_A, TENANT_B, TENANT_C)}
    assert len(won) == 4 and max(per.values()) <= 3, per
    assert reconcile() == []
    record("tenants_share_global", processes=16, leased=len(won), per_tenant=per, global_max=4, tenant_max=3)


def test_mp_duplicate_submission(fresh, procs):
    admlab.configure(tenants={TENANT_A: quota()})
    res = procs.run([["submit", "--tenant", TENANT_A, "--key", "same-job-1", "--bytes", "500"] for _ in range(12)])
    ev = events(res)
    assert sorted(e["decision"] for e in ev) == ["DUPLICATE"] * 11 + ["QUEUED"]
    assert len({e["admission_id"] for e in ev}) == 1
    assert q("SELECT count(*) FROM vt_adm.admission") == "1" and q("SELECT sum(bytes_charged) FROM vt_adm.byte_window") == "500"
    record("duplicate_submission", processes=12, queued=1, duplicate=11, distinct_ids=1, bytes_charged=500)


def test_mp_global_queue_exhaustion(fresh, procs):
    admlab.configure(max_queued=10, tenants={t: quota(max_queued=100) for t in (TENANT_A, TENANT_B, TENANT_C)})
    res = procs.run([["submit", "--tenant", t, "--n", "2", "--prefix", f"g{i}"]
                     for i, t in enumerate([TENANT_A, TENANT_B, TENANT_C] * 4)])
    ev = events(res)
    assert sum(e["decision"] == "QUEUED" for e in ev) == 10
    assert {e["reason"] for e in ev if e["decision"] == "REFUSED"} == {"GLOBAL_QUEUE_FULL"}
    record("global_queue_exhaustion", processes=12, attempts=len(ev), queued=10)


# ------------------------------------------------------------------ crash, stale worker, recovery
def spawn_hold(procs, hold, hb):
    out = procs.dir / f"hold{time.monotonic_ns()}.json"
    p = subprocess.Popen([sys.executable, str(PROC), "hold", "--hold", str(hold), "--hb", str(hb), "--out", str(out)],
                         stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    lf = Path(str(out) + ".lease")
    deadline = time.monotonic() + 20
    while not lf.exists():
        assert time.monotonic() < deadline and p.poll() is None, p.stderr.read().decode()[-500:]
        time.sleep(0.01)
    return p, out, json.loads(lf.read_text())


def test_mp_worker_sigkill_is_recovered_only_after_proven_termination(fresh, procs):
    admlab.configure(max_running=1, lease_seconds=1, tenants={TENANT_A: quota(max_running=1)})
    submit_direct(TENANT_A, "victim")
    p, _out, lease = spawn_hold(procs, hold=60, hb=0.2)
    sup = Supervisor(ST, lambda: admlab.connect("f0401_worker"), actor="sup")
    t_kill = time.monotonic()
    p.send_signal(signal.SIGKILL)
    p.wait()
    released = None
    while time.monotonic() - t_kill < 10:
        rep = sup.sweep()
        if rep.confirmed:
            released = time.monotonic() - t_kill
            break
        time.sleep(0.1)
    assert released is not None and released >= 0.8          # not before the 1 s lease could expire
    assert q(f"SELECT state || ':' || attempts FROM vt_adm.admission WHERE admission_id='{lease['admission_id']}'") == "QUEUED:1"
    p2, out2, lease2 = spawn_hold(procs, hold=0.3, hb=0.1)
    p2.wait(timeout=20)
    assert lease2["admission_id"] == lease["admission_id"] and lease2["fence"] > lease["fence"]
    assert json.loads(out2.read_text())["complete"] == {"accepted": True}
    assert reconcile() == []
    record("worker_sigkill_recovery", lease_seconds=1, seconds_kill_to_capacity_release=round(released, 3),
           old_fence=lease["fence"], new_fence=lease2["fence"])


def test_mp_stopped_worker_keeps_capacity_and_cannot_publish(fresh, procs):
    admlab.configure(max_running=1, lease_seconds=1, tenants={TENANT_A: quota(max_running=1)})
    submit_direct(TENANT_A, "stalled")
    submit_direct(TENANT_A, "waiting")
    p, out, lease = spawn_hold(procs, hold=4.0, hb=0.2)
    sup = Supervisor(ST, lambda: admlab.connect("f0401_worker"), actor="sup")
    os.kill(p.pid, signal.SIGSTOP)                       # alive but not heartbeating: lease expires
    time.sleep(1.5)
    rep = sup.sweep()
    assert rep.alive_held == [lease["admission_id"]] and rep.confirmed == []
    other = procs.run([["lease"]])                       # an independent worker cannot take the held capacity
    assert events(other)[0]["leased"] is False
    os.kill(p.pid, signal.SIGCONT)                       # the stale worker resumes and tries to publish
    p.wait(timeout=30)
    r = json.loads(out.read_text())
    assert r["complete"]["accepted"] is False and r["complete"]["reason"].startswith("AUTHORITY_REVOKED")
    assert any(e["heartbeat"] is False for e in r["events"])
    assert admlab.psql("SELECT count(*) FROM adm_testing.results", db=admlab.DB).strip() == "0"
    rep2 = sup.sweep()                                   # now it has exited: termination proven, capacity released
    assert rep2.confirmed == [lease["admission_id"]]
    nxt = procs.run([["lease"]])
    assert events(nxt)[0]["leased"] is True and events(nxt)[0]["fence"] > lease["fence"]
    record("stopped_worker", lease_seconds=1, held_while_alive=True, stale_publish_refused=r["complete"]["reason"],
           results_rows=0)


def test_mp_parent_process_crash_mid_admission_rolls_back(fresh, procs):
    admlab.configure(tenants={TENANT_A: quota()})
    out = procs.dir / "crash.json"
    p = subprocess.Popen([sys.executable, str(PROC), "submit-crash", "--tenant", TENANT_A, "--out", str(out)],
                         stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    marker = Path(str(out) + ".submitted")
    deadline = time.monotonic() + 20
    while not marker.exists():
        assert time.monotonic() < deadline and p.poll() is None
        time.sleep(0.01)
    assert json.loads(marker.read_text())["decision"] == "QUEUED"   # decided inside the uncommitted transaction
    t0 = time.monotonic()
    p.send_signal(signal.SIGKILL)
    p.wait()
    nxt = procs.run([["submit", "--tenant", TENANT_A, "--prefix", "after"]], timeout=30)
    blocked_for = time.monotonic() - t0
    assert events(nxt)[0]["decision"] == "QUEUED"
    assert q("SELECT count(*) FROM vt_adm.admission WHERE job_ref LIKE '%crash'") == "0"
    assert reconcile() == []
    record("parent_crash", crashed_submission_persisted=False, seconds_until_next_admission=round(blocked_for, 3))


def test_mp_occupancy_under_bounded_load(fresh, procs):
    admlab.configure(max_running=4, max_queued=400,
                     tenants={t: quota(max_running=2, max_queued=200, byte_budget=10**9)
                              for t in (TENANT_A, TENANT_B, TENANT_C)})
    samples, stop = [], threading.Event()

    def sampler():
        c = admlab.connect("f0401_admin")
        try:
            while not stop.is_set():
                rows = admlab.psql("SET ROLE f0401_definer; SELECT tenant_id, count(*) FROM vt_adm.admission "
                                   "WHERE state IN ('LEASED','DRAINING') GROUP BY 1", db=admlab.DB)
                per = {l.split("|")[0]: int(l.split("|")[1]) for l in rows.strip().splitlines() if l}
                samples.append(per)
                time.sleep(0.02)
        finally:
            c.close()
    th = threading.Thread(target=sampler)
    th.start()
    specs = [["submit-loop", "--tenant", t, "--seconds", "3", "--prefix", f"l{i}"]
             for i, t in enumerate([TENANT_A, TENANT_B, TENANT_C, TENANT_A])]
    specs += [["worker-loop", "--seconds", "4", "--work-ms", "30"] for _ in range(8)]
    res = procs.run(specs, timeout=60)
    stop.set()
    th.join()
    worker_ev = [e for r in res if r["role"] == "worker-loop" for e in r["events"] if e.get("lease")]
    assert worker_ev and all(e["ok"] for e in worker_ev)
    peak = max(sum(s.values()) for s in samples)
    peak_t = max((v for s in samples for v in s.values()), default=0)
    assert peak <= 4 and peak_t <= 2
    # interval overlap check from the workers' own timestamps (independent of the sampler)
    edges = sorted([(e["start"], 1) for e in worker_ev] + [(e["end"], -1) for e in worker_ev])
    cur = mx = 0
    for _, d in edges:
        cur += d
        mx = max(mx, cur)
    assert mx <= 4
    assert reconcile() == []
    record("occupancy_bounded_load", producers=4, workers=8, jobs_completed=len(worker_ev), sampler_samples=len(samples),
           sampled_peak_running=peak, sampled_peak_per_tenant=peak_t, worker_interval_peak=mx,
           submit_latency=lat([e for r in res if r["role"] == "submit-loop" for e in r["events"]], "ms"),
           lease_latency=lat(worker_ev, "ms"), complete_latency=lat(worker_ev, "complete_ms"))
