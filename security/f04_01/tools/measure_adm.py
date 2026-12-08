"""F04.01 laboratory measurements (bounded synthetic workloads on the dedicated cluster; no production claims).

Measures admission latency, concurrent throughput and lock contention versus process count, lease/complete cycle
throughput, worker occupancy, crash-recovery duration and resource consumption. Writes one JSON document.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import signal
import statistics
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parents[1] / "tests"
sys.path.insert(0, str(HERE))
import admlab  # noqa: E402
from admlab import TENANT_A, TENANT_B, TENANT_C, Tx, quota  # noqa: E402
from conftest import PROC, Procs  # noqa: E402
from vt_admission import AdmissionStore, Supervisor  # noqa: E402

ST = AdmissionStore(admlab.SCHEMA)
TENANTS = (TENANT_A, TENANT_B, TENANT_C)


def pct(v, p):
    v = sorted(v)
    return round(v[min(len(v) - 1, max(0, int(round(p / 100 * len(v))) - 1))], 3) if v else None


def summary(v):
    return {"n": len(v), "p50": pct(v, 50), "p95": pct(v, 95), "p99": pct(v, 99), "max": round(max(v), 3) if v else None}


def big_config(max_running=4):
    admlab.configure(max_running=max_running, max_queued=1_000_000, lease_seconds=30,
                     tenants={t: quota(max_running=max_running, max_queued=1_000_000, byte_budget=10**12) for t in TENANTS})


class LockSampler(threading.Thread):
    """Samples sessions of the F04.01 roles waiting on a heavyweight lock (pg_stat_activity), every 20 ms."""

    def __init__(self):
        super().__init__(daemon=True)
        self.stop, self.samples = threading.Event(), []

    def run(self):
        while not self.stop.is_set():
            out = admlab.psql("SELECT count(*) FILTER (WHERE wait_event_type = 'Lock'), count(*) FILTER (WHERE state = 'active') "
                              "FROM pg_stat_activity WHERE usename LIKE 'f0401_%'", db=admlab.DB).strip()
            w, a = out.split("|")
            self.samples.append((int(w), int(a)))
            time.sleep(0.02)

    def result(self):
        if not self.samples:
            return {}
        w = [s[0] for s in self.samples]
        return {"samples": len(w), "mean_lock_waiting_sessions": round(statistics.mean(w), 3), "max_lock_waiting": max(w),
                "fraction_samples_with_waiters": round(sum(1 for x in w if x) / len(w), 3)}


def m_sequential(n=300):
    admlab.apply_schema()
    big_config()
    lat = []
    c = admlab.connect("f0401_app")
    try:
        for i in range(n):
            t0 = time.perf_counter()
            c.execute("BEGIN")
            c.execute("SELECT set_config('veritrace.tenant_id', $1, true)", (TENANT_A,))
            ST.submit(c, job_kind="NLP_EXTRACT", job_ref=f"s{i}", idempotency_key=f"s{i}",
                      request_sha256=hashlib.sha256(str(i).encode()).digest(), input_bytes=1000, actor="m")
            c.execute("COMMIT")
            lat.append((time.perf_counter() - t0) * 1000)
    finally:
        c.close()
    return {"what": "one process, BEGIN + tenant bind + submit + COMMIT over loopback", "latency_ms": summary(lat)}


def m_throughput(levels=(1, 2, 4, 8, 16), seconds=3.0):
    out = []
    for p in levels:
        admlab.apply_schema()
        big_config()
        smp = LockSampler()
        smp.start()
        res = Procs().run([["submit-loop", "--tenant", TENANTS[i % 3], "--seconds", str(seconds), "--prefix", f"t{i}"]
                           for i in range(p)], timeout=120)
        smp.stop.set()
        smp.join()
        ev = [e for r in res for e in r["events"]]
        acc = sum(1 for e in ev if e["d"] == "Q")
        out.append({"processes": p, "submissions": len(ev), "accepted": acc,
                    "accepted_per_second": round(acc / seconds, 1), "latency_ms": summary([e["ms"] for e in ev]),
                    "contention": smp.result(),
                    "client_max_rss_kib": max(r["max_rss_kib"] for r in res)})
    return out


def prefill(n):
    c = admlab.connect("f0401_app")
    try:
        for i in range(n):
            c.execute("BEGIN")
            c.execute("SELECT set_config('veritrace.tenant_id', $1, true)", (TENANTS[i % 3],))
            ST.submit(c, job_kind="NLP_EXTRACT", job_ref=f"f{i}", idempotency_key=f"f{i}",
                      request_sha256=hashlib.sha256(f"f{i}".encode()).digest(), input_bytes=1000, actor="prefill")
            c.execute("COMMIT")
    finally:
        c.close()


def m_cycles(levels=(1, 4, 8), seconds=3.0, work_ms=0, max_running=8):
    out = []
    for w in levels:
        admlab.apply_schema()
        big_config(max_running=max_running)
        prefill(1500)
        smp = LockSampler()
        smp.start()
        t0 = time.time()
        res = Procs().run([["worker-loop", "--seconds", str(seconds), "--work-ms", str(work_ms)] for _ in range(w)], timeout=120)
        wall = time.time() - t0
        smp.stop.set()
        smp.join()
        jobs = [e for r in res for e in r["events"] if e.get("lease")]
        busy = sum(e["end"] - e["start"] for e in jobs)
        out.append({"workers": w, "max_running": max_running, "work_ms": work_ms, "jobs_completed": len(jobs),
                    "jobs_per_second": round(len(jobs) / seconds, 1),
                    "lease_ms": summary([e["ms"] for e in jobs]), "complete_ms": summary([e["complete_ms"] for e in jobs]),
                    "occupancy_of_capacity": round(busy / (min(w, max_running) * seconds), 3) if work_ms else None,
                    "contention": smp.result(), "wall_seconds": round(wall, 2)})
        with Tx("f0401_admin") as t:
            assert ST.reconcile(t) == []
    return out


def m_recovery(reps=5, lease_seconds=1):
    times = []
    for _ in range(reps):
        admlab.apply_schema()
        admlab.configure(max_running=1, lease_seconds=lease_seconds, tenants={TENANT_A: quota(max_running=1)})
        with Tx("f0401_app", TENANT_A) as t:
            ST.submit(t, job_kind="NLP_EXTRACT", job_ref="v", idempotency_key="v", request_sha256=b"\1" * 32,
                      input_bytes=1, actor="m")
        d = Procs().dir
        out = d / "h.json"
        p = subprocess.Popen([sys.executable, str(PROC), "hold", "--hold", "60", "--hb", "0.2", "--out", str(out)],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        while not Path(str(out) + ".lease").exists():
            time.sleep(0.01)
        sup = Supervisor(ST, lambda: admlab.connect("f0401_worker"), actor="m")
        t0 = time.monotonic()
        p.send_signal(signal.SIGKILL)
        p.wait()
        while not sup.sweep().confirmed:
            time.sleep(0.05)
        times.append(time.monotonic() - t0)
    return {"lease_seconds": lease_seconds, "supervisor_sweep_interval_s": 0.05, "reps": reps,
            "seconds_sigkill_to_capacity_release": [round(x, 3) for x in times],
            "mean": round(statistics.mean(times), 3), "max": round(max(times), 3),
            "note": "bounded below by the lease (expiry is required before reaping); then by the sweep interval"}


def m_storage():
    admlab.apply_schema()
    big_config()
    prefill(2000)
    sizes = admlab.psql("SELECT c.relname, pg_total_relation_size(c.oid) FROM pg_class c "
                        "WHERE c.relnamespace='vt_adm'::regnamespace AND c.relkind='r' ORDER BY 1", db=admlab.DB)
    rows = {l.split("|")[0]: int(l.split("|")[1]) for l in sizes.strip().splitlines()}
    dec = int(admlab.psql("SET ROLE f0401_definer; SELECT count(*) FROM vt_adm.decision", db=admlab.DB).strip())
    return {"admissions": 2000, "table_bytes": rows, "bytes_per_admission_incl_indexes":
            round((rows["admission"] + rows["decision"] + rows["byte_window"]) / 2000, 1),
            "decision_rows_per_submit": round(dec / 2000, 3)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    ver = admlab.psql("SELECT version()").strip()
    res = {"schema": "veritrace.f04_01.measurements/v1",
           "environment": {"postgresql": ver, "cpus": os.cpu_count(), "python": platform.python_version(),
                           "transport": "TCP loopback, SCRAM", "cluster": "dedicated F04.01 cluster, shared_buffers 128MB",
                           "caveat": "Laboratory figures on a 2-vCPU cloud workspace with client and server on one host. "
                                     "They show relative behaviour (serialization cost, contention growth), not production "
                                     "capacity. No production performance guarantee is made."},
           "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    res["sequential_admission"] = m_sequential()
    res["concurrent_admission"] = m_throughput()
    res["lease_complete_cycles"] = m_cycles()
    res["occupancy_20ms_jobs"] = m_cycles(levels=(4, 8), work_ms=20, max_running=4)
    res["crash_recovery"] = m_recovery()
    res["storage"] = m_storage()
    res["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    Path(a.out).write_text(json.dumps(res, indent=2) + "\n")
    print(json.dumps({k: v for k, v in res.items() if k in ("sequential_admission", "crash_recovery", "storage")}, indent=1))


if __name__ == "__main__":
    main()
