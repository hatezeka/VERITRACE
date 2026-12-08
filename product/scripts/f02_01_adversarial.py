"""F02.01 adversarial operating measurements through the bounded NLP gateway (laboratory, synthetic only).

Measures elapsed time, worker peak RSS and outcome for: malformed UTF-8, boundary sizes (R1 and R1 + 1), a forced
wall-clock kill, a forced memory kill, cancellation, concurrency across tenants (admission outcomes), and recovery
after each failure. Afterwards it checks that no ``vt-nlp-*`` working directory and no worker process is left.

Every limit lowered here (1 s wall clock, 160 MiB) is a *test* setting used to force the failure path; the
laboratory provisional limits themselves are in ``veritrace_ai.nlp.limits.LAB_PROVISIONAL``.

Usage (from ``product/``): PYTHONPATH=src python3 scripts/f02_01_adversarial.py --json OUT.json
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import tempfile
import threading
import time

from veritrace_ai.authz import AIRequestContext
from veritrace_ai.nlp.limits import LAB_PROVISIONAL
from veritrace_ai.nlp.worker import NLPAdmissionRefused, NLPWorkerGateway

NOBREAK = "APT28 exploited CVE-2023-23397 and suspected FIN7 used 198.51.100.4 and possibly evil.example "
PROSE = "APT28 exploited CVE-2023-23397 against the mail server. Analysts confirmed beaconing to 203.0.113.50. "


def text(unit: str, size: int) -> bytes:
    u = unit.encode()
    return (u * (size // len(u) + 1))[:size]


def ctx(tenant="tenant-alpha", who="perf"):
    return AIRequestContext(tenant, who, ("ACT-FORENSIC",), "PERF", "case-1")


def ev(b: bytes, tenant="tenant-alpha", eid="adv-1"):
    return {"evidenceId": eid, "evidenceVersion": "1", "tenantId": tenant, "sha256": hashlib.sha256(b).hexdigest(),
            "classification": "INTERNAL"}


def run(gw, label, b, c=None, e=None, cancel=None):
    c = c or ctx()
    t = time.perf_counter()
    try:
        r = gw.extract(c, evidence=e or ev(b, c.tenant_id), content=b, cancel=cancel)
    except NLPAdmissionRefused as x:
        return {"case": label, "bytes": len(b), "elapsedSeconds": round(time.perf_counter() - t, 3),
                "status": "ADMISSION_REFUSED_429", "reasonCodes": [x.reason]}
    w = (r.get("timing") or {}).get("worker") or {}
    return {"case": label, "bytes": len(b), "elapsedSeconds": round(time.perf_counter() - t, 3), "status": r["jobState"],
            "reasonCodes": r["reasonCodes"], "findings": len(r["findings"]), "workerPeakRssMiB": w.get("peakRssMiB"),
            "workerSeconds": w.get("seconds"), "termination": w.get("termination"), "spawned": bool(w)}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", required=True)
    a = ap.parse_args()
    tmp = tempfile.gettempdir()
    before_dirs = set(glob.glob(os.path.join(tmp, "vt-nlp-*")))
    rows = []
    gw = NLPWorkerGateway()
    lim = LAB_PROVISIONAL.max_input_bytes
    rows.append(run(gw, "malformed_utf8", b"APT28 \xc3\x28 exploited CVE-2023-23397"))
    rows.append(run(gw, "boundary_at_R1_prose", text(PROSE, lim)))
    rows.append(run(gw, "boundary_R1_plus_1_prose", text(PROSE, lim + 1)))
    rows.append(run(gw, "oversized_16MiB", b"A" * (16 << 20)))

    slow = NLPWorkerGateway(LAB_PROVISIONAL.replace(max_job_seconds=1.0, max_output_bytes=1 << 30))
    rows.append(run(slow, "forced_wall_clock_kill_1s", text(NOBREAK, lim)))
    rows.append(run(slow, "recovery_after_kill", text(PROSE, 10_000)))
    small = NLPWorkerGateway(LAB_PROVISIONAL.replace(max_worker_bytes=160 << 20, max_output_bytes=1 << 30))
    rows.append(run(small, "forced_memory_limit_160MiB", text(NOBREAK, lim)))
    rows.append(run(small, "recovery_after_memory_limit", text(PROSE, 10_000)))

    cancel = threading.Event()
    threading.Timer(0.5, cancel.set).start()
    rows.append(run(gw, "cancellation_after_0.5s", text(NOBREAK, 200_000), cancel=cancel))

    # concurrency: 3 tenants x 2 requests at once (limits: 2 workers, queue depth 4, 1 concurrent job per tenant)
    out, threads = [], []
    t0 = time.perf_counter()
    for i in range(6):
        tenant = f"tenant-{'abc'[i % 3]}"
        b = text(PROSE, 100_000)
        th = threading.Thread(target=lambda tn=tenant, bb=b, k=i: out.append(
            run(gw, f"concurrent_{k}_{tn}", bb, ctx(tn, f"u{k}"), ev(bb, tn, f"adv-c{k}"))))
        threads.append(th)
    for th in threads:
        th.start()
    for th in threads:
        th.join(120)
    conc = {"requests": 6, "wallSeconds": round(time.perf_counter() - t0, 3),
            "outcomes": sorted(out, key=lambda r: r["case"]),
            "admitted": sum(r["status"] != "ADMISSION_REFUSED_429" for r in out),
            "refused429": sum(r["status"] == "ADMISSION_REFUSED_429" for r in out),
            "maxWorkerPeakRssMiB": max((r.get("workerPeakRssMiB") or 0) for r in out)}
    time.sleep(0.5)
    left_dirs = sorted(set(glob.glob(os.path.join(tmp, "vt-nlp-*"))) - before_dirs)
    left_procs = [l for l in os.popen("pgrep -af veritrace_ai.nlp.worker").read().splitlines() if "pgrep" not in l]
    doc = {"schema": "veritrace.f02-01.nlp_adversarial_measurements.v1", "limits": LAB_PROVISIONAL.as_dict(),
           "enforcement": gw.enforcement(), "rows": rows, "concurrency": conc,
           "cleanup": {"leftoverWorkDirs": left_dirs, "leftoverWorkerProcesses": left_procs},
           "metrics": gw.metrics(), "laboratoryOnly": True}
    with open(a.json, "w") as fh:
        json.dump(doc, fh, indent=1)
    for r in rows:
        print(json.dumps(r))
    print(json.dumps({k: v for k, v in conc.items() if k != "outcomes"}))
    print(json.dumps(doc["cleanup"]), json.dumps(doc["metrics"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
