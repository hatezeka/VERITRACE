"""F02.01 NLP resource measurements: before (published F02 code) and after (bounded gateway).

Laboratory only. Every workload is synthetic and bounded, and runs in a fresh child process so that the shared
workspace is never exhausted:

* ``--impl baseline --src DIR``: the published F02 ``NLPService`` (``DIR`` = an export of fa9b4ca ``product/src``)
  runs in a child under a *safety* address-space cap (``--safety-bytes``, default 3 GiB) and a wall-clock limit
  (``--safety-seconds``). The cap protects the workspace; it is not part of the published implementation, so a
  baseline case that reaches it is recorded as ``SAFETY_CAP_REACHED`` (the unbounded code would have used more).
* ``--impl candidate``: the F02.01 ``NLPWorkerGateway`` (current ``src``) with the laboratory limits. The gateway
  itself enforces the limits; the harness only records what it returns plus the worker's peak RSS.

Peak memory is the child's ``ru_maxrss`` from ``wait4``. Latency is wall-clock from spawn to exit (it includes
interpreter start-up, which the in-process F02 figures did not).

Usage (from ``product/``):
  python3 scripts/f02_01_resource.py --impl baseline --src /tmp/f02base/product/src --json before.json
  PYTHONPATH=src python3 scripts/f02_01_resource.py --impl candidate --json after.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import resource
import subprocess
import sys
import time
from pathlib import Path

PROSE = ("APT28 exploited CVE-2023-23397 against the mail server. Researchers suspect APT29 exploited CVE-2021-44228. "
         "Analysts confirmed beaconing to 203.0.113.50 from host web-01. FIN7 did not use CVE-2017-11882. ")
NOBREAK = "APT28 exploited CVE-2023-23397 and suspected FIN7 used 198.51.100.4 and possibly evil.example "
UNICODE = "Ünïcödé APT28 ëxplöïtëd CVE-2023-23397 ✓ 東京 サーバー FIN7 198.51.100.4 "
SIZES = (10_000, 100_000, 262_144, 262_145, 500_000, 1_900_000)
KINDS = {"prose": PROSE, "unbroken": NOBREAK, "unicode_unbroken": UNICODE,
         # adversarial shapes (select with --kinds)
         "many_tokens": "a b c d e f g h ", "repeated_pattern": "CVE-2023-23397 ",
         "entity_dense": "APT28 CVE-2023-23397 198.51.100.4 FIN7 APT29 CVE-2021-44228 203.0.113.50 "}


def make_text(kind: str, size: int) -> bytes:
    unit = KINDS[kind].encode()
    return (unit * (size // len(unit) + 1))[:size].decode("utf-8", "ignore").encode()


def _ctx():
    from veritrace_ai.authz import AIRequestContext
    return AIRequestContext("tenant-alpha", "perf", ("ACT-FORENSIC",), "PERF", "case-1")


def _ev(b: bytes):
    return {"evidenceId": "perf-1", "evidenceVersion": "1", "tenantId": "tenant-alpha",
            "sha256": hashlib.sha256(b).hexdigest(), "classification": "INTERNAL"}


def child_baseline(kind: str, size: int) -> None:
    from veritrace_ai.nlp.service import NLPService
    b = make_text(kind, size)
    t = time.perf_counter()
    try:
        r = NLPService().extract(_ctx(), evidence=_ev(b), content=b)
        out = {"status": r["jobState"], "reasonCodes": r["reasonCodes"], "findings": len(r["findings"]),
               "inProcessSeconds": round(time.perf_counter() - t, 3)}
    except MemoryError:
        out = {"status": "SAFETY_CAP_REACHED", "inProcessSeconds": round(time.perf_counter() - t, 3)}
    print(json.dumps(out), flush=True)


def run_baseline(src: str, kind: str, size: int, cap: int, seconds: int) -> dict:
    def limits():
        resource.setrlimit(resource.RLIMIT_AS, (cap, cap))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    env = {"PATH": "/usr/bin:/bin", "PYTHONPATH": src, "PYTHONDONTWRITEBYTECODE": "1"}
    t = time.perf_counter()
    p = subprocess.Popen([sys.executable, __file__, "--child", kind, str(size)], stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, env=env, preexec_fn=limits)
    deadline, out = time.monotonic() + seconds, b""
    status = None
    while True:
        pid, st, ru = os.wait4(p.pid, os.WNOHANG)
        if pid:
            break
        if time.monotonic() > deadline:
            p.kill()
            pid, st, ru = os.wait4(p.pid, 0)
            status = "SAFETY_TIMEOUT"
            break
        time.sleep(0.05)
    elapsed = time.perf_counter() - t
    out = p.stdout.read()
    rec = {"kind": kind, "bytes": size, "elapsedSeconds": round(elapsed, 3), "peakRssMiB": round(ru.ru_maxrss / 1024, 1),
           "exit": os.waitstatus_to_exitcode(st)}
    if status:
        rec["status"] = status
    else:
        try:
            rec.update(json.loads(out.decode().strip().splitlines()[-1]))
        except Exception:  # noqa: BLE001 - killed by the safety cap before printing
            rec["status"] = "SAFETY_CAP_REACHED" if rec["exit"] != 0 else "NO_OUTPUT"
    return rec


def run_candidate(kind: str, size: int, gw) -> dict:
    b = make_text(kind, size)
    t = time.perf_counter()
    r = gw.extract(_ctx(), evidence=_ev(b), content=b)
    w = (r.get("timing") or {}).get("worker") or {}
    return {"kind": kind, "bytes": size, "elapsedSeconds": round(time.perf_counter() - t, 3), "status": r["jobState"],
            "reasonCodes": r["reasonCodes"], "findings": len(r["findings"]),
            "workerPeakRssMiB": w.get("peakRssMiB"), "workerSeconds": w.get("seconds"),
            "workerTermination": w.get("termination"), "spawned": bool(w)}


def environment() -> dict:
    mem = next((l.split()[1] for l in open("/proc/meminfo") if l.startswith("MemTotal")), None)
    return {"python": platform.python_version(), "platform": platform.platform(), "cpus": os.cpu_count(),
            "memTotalKiB": int(mem) if mem else None, "machine": platform.machine()}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--child", nargs=2)
    ap.add_argument("--impl", choices=("baseline", "candidate"))
    ap.add_argument("--src")
    ap.add_argument("--json")
    ap.add_argument("--kinds", default="prose,unbroken,unicode_unbroken")
    ap.add_argument("--sizes", default=",".join(map(str, SIZES)))
    ap.add_argument("--safety-bytes", type=int, default=3 << 30)
    ap.add_argument("--safety-seconds", type=int, default=180)
    a = ap.parse_args()
    if a.child:
        child_baseline(a.child[0], int(a.child[1]))
        return 0
    rows = []
    gw = None
    if a.impl == "candidate":
        from veritrace_ai.nlp.limits import LAB_PROVISIONAL
        from veritrace_ai.nlp.worker import NLPWorkerGateway
        gw = NLPWorkerGateway(LAB_PROVISIONAL)
    for kind in a.kinds.split(","):
        for size in map(int, a.sizes.split(",")):
            rec = run_baseline(a.src, kind, size, a.safety_bytes, a.safety_seconds) if a.impl == "baseline" \
                else run_candidate(kind, size, gw)
            print(json.dumps(rec), flush=True)
            rows.append(rec)
    doc = {"schema": "veritrace.f02-01.nlp-resource-measurement/1", "impl": a.impl, "environment": environment(),
           "workload": {"kinds": {k: KINDS[k] for k in a.kinds.split(",")}, "sizesBytes": list(map(int, a.sizes.split(","))),
                        "construction": "unit repeated and truncated to size (UTF-8 boundary respected)"},
           "safetyCap": {"addressSpaceBytes": a.safety_bytes, "seconds": a.safety_seconds} if a.impl == "baseline" else None,
           "limits": gw.limits.as_dict() if gw else None, "rows": rows}
    if a.json:
        Path(a.json).write_text(json.dumps(doc, indent=1) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
