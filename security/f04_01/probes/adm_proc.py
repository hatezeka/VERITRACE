"""Independent application process for F04.01 multi-process qualification.

Each invocation is a separate OS process with its own database connection(s). It connects first, then waits for
the shared start file (--go) so that all processes contend at the same moment, performs its role, and writes one
JSON document to --out.

Roles:
  submit       N submissions as the API role for one tenant (tenant bound from the argument, as the server would
               bind it from the authenticated principal)
  lease        one lease attempt as the worker role; optionally holds the lease (--hold) then completes
  hold         lease, report the lease, heartbeat every --hb seconds until killed or --hold elapses, then complete
               with a result row in the same transaction (used for SIGKILL / SIGSTOP / stale-completion tests)
  worker-loop  lease -> simulated bounded work (--work-ms) -> complete, until --seconds elapse
  submit-loop  submit continuously until --seconds elapse (for throughput measurements)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import socket
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
import admlab  # noqa: E402
from vt_admission import AdmissionStore, AdmissionUnavailable, process_start_ticks  # noqa: E402

KINDS = ("NLP_EXTRACT", "ML_SCORE")
from veritrace.db import pgwire as _pg  # noqa: E402
_DB_ERRORS = tuple(getattr(_pg, n) for n in ("DatabaseError", "InterfaceError") if hasattr(_pg, n))


def wait_go(go: str | None):
    if not go:
        return
    while not os.path.exists(go):
        time.sleep(0.001)


def tx(conn, fn, tenant=None):
    conn.execute("BEGIN")
    try:
        if tenant:
            conn.execute("SELECT set_config('veritrace.tenant_id', $1, true)", (tenant,))
        out = fn(conn)
        conn.execute("COMMIT")
        return out
    except BaseException:
        try:
            conn.execute("ROLLBACK")
        except Exception:  # noqa: BLE001
            pass
        raise


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("role")
    ap.add_argument("--tenant")
    ap.add_argument("--n", type=int, default=1)
    ap.add_argument("--bytes", type=int, default=100)
    ap.add_argument("--key", default=None, help="fixed idempotency key (duplicate test)")
    ap.add_argument("--prefix", default="p")
    ap.add_argument("--kind", default="NLP_EXTRACT")
    ap.add_argument("--go")
    ap.add_argument("--out", required=True)
    ap.add_argument("--hold", type=float, default=0.0)
    ap.add_argument("--hb", type=float, default=0.0)
    ap.add_argument("--seconds", type=float, default=0.0)
    ap.add_argument("--work-ms", type=int, default=0)
    a = ap.parse_args()
    st = AdmissionStore(admlab.SCHEMA)
    me = {"pid": os.getpid(), "pid_start": process_start_ticks(os.getpid()), "host": socket.gethostname()}
    res: dict = {"role": a.role, **me, "events": []}
    try:
        role = "f0401_app" if a.role.startswith("submit") else "f0401_worker"
        conn = admlab.connect(role)
        conn.execute("SELECT 1")
        Path(a.out + ".ready").write_text(str(os.getpid()))
    except Exception as e:  # noqa: BLE001
        res["error"] = f"CONNECT:{type(e).__name__}"
        Path(a.out).write_text(json.dumps(res))
        return 3
    wid = f"w{os.getpid()}"
    try:
        if a.role == "submit":
            wait_go(a.go)
            for i in range(a.n):
                key = a.key or f"{a.prefix}-{os.getpid()}-{i}"
                digest = hashlib.sha256(f"{a.kind}|{key}|{a.bytes}".encode()).digest()
                t0 = time.perf_counter()
                o = tx(conn, lambda c: st.submit(c, job_kind=a.kind, job_ref=key, idempotency_key=key,
                                                 request_sha256=digest, input_bytes=a.bytes, actor=f"proc-{os.getpid()}"),
                       tenant=a.tenant)
                res["events"].append({"decision": o.decision, "reason": o.reason, "admission_id": o.admission_id,
                                      "latency_ms": round((time.perf_counter() - t0) * 1000, 3)})
        elif a.role == "submit-loop":
            wait_go(a.go)
            end = time.monotonic() + a.seconds
            i = 0
            while time.monotonic() < end:
                key = f"{a.prefix}-{os.getpid()}-{i}"
                i += 1
                digest = hashlib.sha256(key.encode()).digest()
                t0 = time.perf_counter()
                o = tx(conn, lambda c: st.submit(c, job_kind=a.kind, job_ref=key, idempotency_key=key,
                                                 request_sha256=digest, input_bytes=a.bytes, actor="loop"), tenant=a.tenant)
                res["events"].append({"d": o.decision[0], "r": o.reason, "ms": round((time.perf_counter() - t0) * 1000, 3),
                                      "t": time.time()})
        elif a.role == "submit-crash":
            # API process that dies mid-transaction: BEGIN, submit (global row lock held), never COMMIT
            conn.execute("BEGIN")
            conn.execute("SELECT set_config('veritrace.tenant_id', $1, true)", (a.tenant,))
            key = f"{a.prefix}-crash"
            o = st.submit(conn, job_kind=a.kind, job_ref=key, idempotency_key=key,
                          request_sha256=hashlib.sha256(key.encode()).digest(), input_bytes=a.bytes, actor="crash")
            res["events"].append({"decision": o.decision, "admission_id": o.admission_id})
            Path(a.out + ".submitted").write_text(json.dumps(res["events"][-1]))
            time.sleep(3600)
        elif a.role == "lease":
            wait_go(a.go)
            t0 = time.perf_counter()
            l = tx(conn, lambda c: st.lease(c, worker_id=wid, worker_host=me["host"], worker_pid=me["pid"],
                                            worker_pid_start=me["pid_start"], job_kinds=KINDS))
            res["events"].append({"leased": l is not None, "admission_id": l.admission_id if l else None,
                                  "tenant_id": l.tenant_id if l else None, "fence": l.fence if l else None,
                                  "latency_ms": round((time.perf_counter() - t0) * 1000, 3)})
            if l and a.hold:
                time.sleep(a.hold)
                c = tx(conn, lambda c: st.complete(c, l, worker_id=wid, outcome="COMPLETED"))
                res["events"].append({"complete": c.accepted, "reason": c.reason})
        elif a.role == "hold":
            l = tx(conn, lambda c: st.lease(c, worker_id=wid, worker_host=me["host"], worker_pid=me["pid"],
                                            worker_pid_start=me["pid_start"], job_kinds=KINDS))
            res["lease"] = None if l is None else {"admission_id": l.admission_id, "fence": l.fence}
            Path(a.out + ".lease").write_text(json.dumps(res["lease"]))
            end = time.monotonic() + a.hold
            while time.monotonic() < end:
                time.sleep(a.hb or 0.2)
                if l and a.hb:
                    h = tx(conn, lambda c: st.heartbeat(c, l, worker_id=wid))
                    res["events"].append({"heartbeat": h.accepted, "reason": h.reason, "t": time.time()})
            if l:
                def finish(c):
                    c.execute("INSERT INTO adm_testing.results (admission_id, fence, payload) VALUES ($1::uuid, $2::bigint, $3)",
                              (l.admission_id, l.fence, f"result-from-{wid}"))
                    r = st.complete(c, l, worker_id=wid, outcome="COMPLETED",
                                    result_sha256=hashlib.sha256(wid.encode()).digest())
                    if not r.accepted:
                        raise RuntimeError(f"REFUSED:{r.reason}")
                    return r
                try:
                    tx(conn, finish)
                    res["complete"] = {"accepted": True}
                except RuntimeError as e:
                    res["complete"] = {"accepted": False, "reason": str(e).split(":", 1)[1]}
        elif a.role == "worker-loop":
            wait_go(a.go)
            end = time.monotonic() + a.seconds
            while time.monotonic() < end:
                t0 = time.perf_counter()
                l = tx(conn, lambda c: st.lease(c, worker_id=wid, worker_host=me["host"], worker_pid=me["pid"],
                                                worker_pid_start=me["pid_start"], job_kinds=KINDS))
                lease_ms = (time.perf_counter() - t0) * 1000
                if l is None:
                    res["events"].append({"lease": None, "ms": round(lease_ms, 3)})
                    time.sleep(0.005)
                    continue
                start = time.time()
                time.sleep(a.work_ms / 1000)
                t1 = time.perf_counter()
                c = tx(conn, lambda c: st.complete(c, l, worker_id=wid, outcome="COMPLETED"))
                res["events"].append({"lease": l.admission_id, "tenant": l.tenant_id, "start": start, "end": time.time(),
                                      "ms": round(lease_ms, 3), "complete_ms": round((time.perf_counter() - t1) * 1000, 3),
                                      "ok": c.accepted})
        else:
            raise SystemExit(f"unknown role {a.role}")
    except AdmissionUnavailable as e:
        res["error"] = "ADMISSION_UNAVAILABLE"
        res["detail"] = str(e)[:200]
        res["error_at"] = time.time()
    except (OSError, EOFError, ConnectionError) + _DB_ERRORS as e:  # transport/driver failure outside the store
        res["error"] = "ADMISSION_UNAVAILABLE"
        res["detail"] = f"{type(e).__name__}: {str(e)[:150]}"
        res["error_at"] = time.time()
    finally:
        try:
            conn.close()
        except Exception:  # noqa: BLE001
            pass
        import resource
        res["max_rss_kib"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        Path(a.out).write_text(json.dumps(res))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
