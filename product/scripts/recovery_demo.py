#!/usr/bin/env python3
"""MEC03 §12 restart and recovery demonstration on the running laboratory (ordinary controlled restart only).

1. Start the API with the worker disabled; accept evidence (DURABLE, SEAL_EVIDENCE queued).
2. SIGKILL the process. 3. Restart with the worker enabled; the queued seal completes.
4. Repeat for a queued Registry commitment intent. 5. Confirm no evidence or intent was lost and no
   duplicate external write occurred (one TAR per intent).
Not a destructive or concurrent-writer experiment: one process, one controlled kill, synthetic data.

    python3 scripts/recovery_demo.py --credentials FILE --out DIR
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import time
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from e2e_workflow import Run, login, wait_for  # noqa: E402


def start(worker: bool) -> subprocess.Popen:
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"), VERITRACE_WORKER_ENABLED="true" if worker else "false")
    p = subprocess.Popen([sys.executable, "-m", "veritrace", "serve"], env=env, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL)
    for _ in range(100):
        try:
            urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:8780/health/live",
                                                          headers={"Host": "127.0.0.1"}), timeout=1)
            return p
        except OSError:
            time.sleep(0.1)
    raise SystemExit("server did not start")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--credentials", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    a = ap.parse_args()
    subprocess.run(["pkill", "-f", "veritrace serve"])
    time.sleep(1)
    run = Run("http://127.0.0.1:8780", a.out)
    creds = json.loads(a.credentials.read_text())

    proc = start(worker=False)
    run.record("R0 server started with worker disabled", "pid", proc.pid, True)
    f, c = login(run, creds, "lab-alpha", "forensic"), login(run, creds, "lab-alpha", "custodian")
    st, body, _ = run.http("POST", "/api/v1/evidence?source_id=recovery-host&media_type=text/plain", f,
                           f"RECOVERY SYNTHETIC {uuid.uuid4()}".encode(), {"Idempotency-Key": f"rec-{uuid.uuid4().hex[:12]}"})
    eid = json.loads(body)["evidence_id"]
    d = json.loads(run.http("GET", f"/api/v1/evidence/{eid}", c)[1])
    run.record("R1 evidence accepted durably before crash", "DURABLE", d["state"], st == 201 and d["state"] == "DURABLE")
    os.kill(proc.pid, signal.SIGKILL)
    proc.wait()
    run.record("R2 process killed (SIGKILL) with sealing queued", -9, proc.returncode, proc.returncode == -9)

    proc = start(worker=True)
    c = login(run, creds, "lab-alpha", "custodian")
    d = wait_for(run, lambda: json.loads(run.http("GET", f"/api/v1/evidence/{eid}", c)[1]),
                 lambda x: x["state"] == "PUBLISHED", timeout=30)
    run.record("R3 queued sealing completed after restart", "PUBLISHED", d["state"], d["state"] == "PUBLISHED")
    os.kill(proc.pid, signal.SIGTERM)
    proc.wait()

    proc = start(worker=False)
    c = login(run, creds, "lab-alpha", "custodian")
    iid = json.loads(run.http("POST", f"/api/v1/evidence/{eid}/commitments", c)[1])["intent_id"]
    i = json.loads(run.http("GET", f"/api/v1/registry/intents/{iid}", c)[1])
    run.record("R4 commitment intent durable before crash", "QUEUED", i["state"], i["state"] == "QUEUED")
    os.kill(proc.pid, signal.SIGKILL)
    proc.wait()
    proc = start(worker=True)
    c = login(run, creds, "lab-alpha", "custodian")
    i = wait_for(run, lambda: json.loads(run.http("GET", f"/api/v1/registry/intents/{iid}", c)[1]),
                 lambda x: x["state"] in ("VERIFIED", "MANUAL_REVIEW", "INVALID"), timeout=45)
    dispatches = [x for x in i["attempts"] if x["kind"] == "DISPATCH"]
    run.record("R5 intent processed after restart and independently verified", "VERIFIED", i["state"],
               i["state"] == "VERIFIED", reason=i["reason"])
    run.record("R6 exactly one Registry dispatch for the intent", 1, len(dispatches), len(dispatches) == 1)
    st, body, _ = run.http("GET", "/api/v1/audit", login(run, creds, "lab-alpha", "auditor"))
    chain = json.loads(body)["chain"]
    run.record("R7 audit chain intact across restarts", True, chain["valid"], chain["valid"], entries=chain["entries"])
    (a.out / "summary.json").write_text(json.dumps({"steps": len(run.steps), "failures": run.failures,
                                                    "evidence_id": eid, "intent_id": iid}, indent=2))
    return 0 if run.failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
