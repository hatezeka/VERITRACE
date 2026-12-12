"""CAP-17-01 end-to-end BCBCTI submission through the product API (one synthetic TLP:CLEAR indicator).

    PYTHONPATH=src VERITRACE_ENV_FILE=$LAB_DIR/app.env python3 scripts/bcbcti_submission_run.py \\
        --credentials $LAB_DIR/credentials.json --upstream-collection ID --out DIR [--require-genuine]

Steps (each recorded in DIR/steps.jsonl, summary in DIR/summary.json):
  1. create a requester (ACT-CTI) and an executor (ACT-WORKER) with generated passwords (owner CLI; the
     passwords are kept in memory only); the approver is the bootstrap custodian;
  2. receive one synthetic STIX 2.1 indicator for a reserved ``.invalid`` domain into a new TLP:CLEAR collection;
     the custodian activates it;
  3. prepare (requester) -> PREPARED with the frozen RFC 8785 envelope;
  4. approve (custodian) -> QUEUED; stops here unless the product's configuration enables writes;
  5. dispatch (executor) -> exactly ONE POST to the upstream; a timeout is AMBIGUOUS and never resent;
  6. status tracking (executor) and manifest reconciliation (requester), both read-only. Tracking continues for up
     to ``--track-timeout`` seconds (default 420), because BCBCTI reconciles on a cycle (Production: 5 minutes).
     Reconciliation resolves the manifest entry's TAR via the Registry and binds it to the chain (BCB-03): VERIFIED
     on a genuine laboratory, VERIFIED_SIMULATED against a TEST DOUBLE.

``--require-genuine`` refuses to dispatch unless the intent records upstream_kind GENUINE_LAB. Every external
write needs the owner's authorization (exactly ONE BCBCTI submission, which also creates its TAR through the
BCBCTI laboratory's own Registry). The script never retries a write.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
TAXII = "application/taxii+json; version=2.1"


class Run:
    def __init__(self, base: str, out: Path):
        self.base, self.out, self.steps, self.failures = base.rstrip("/"), out, [], 0
        out.mkdir(parents=True, exist_ok=False)

    def http(self, method, path, token=None, body=None, ctype="application/json"):
        data = None if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
        h = {"Host": "127.0.0.1"}
        if data is not None:
            h["Content-Type"] = ctype
        if token:
            h["Authorization"] = "Bearer " + token
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=h)
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                return e.code, json.loads(raw)
            except ValueError:
                return e.code, {"raw": raw[:300].decode(errors="replace")}

    def record(self, step, expected, observed, ok, **detail):
        self.failures += 0 if ok else 1
        entry = {"step": step, "expected": expected, "observed": observed, "result": "PASS" if ok else "FAIL",
                 **detail}
        self.steps.append(entry)
        with open(self.out / "steps.jsonl", "a") as f:
            f.write(json.dumps(entry, default=str) + "\n")
        print(f"[{entry['result']}] {step}: expected={expected} observed={observed}", flush=True)
        return ok


def create_principal(tenant_slug, username, roles) -> str:
    pw = secrets.token_urlsafe(24)
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    subprocess.run([sys.executable, "-m", "veritrace", "principal", "create", "--tenant", tenant_slug,
                    "--username", username, "--display", username, "--roles", roles], input=pw + "\n", text=True,
                   check=True, env=env, capture_output=True)
    return pw


def login(run, tenant, user, pw):
    st, body = run.http("POST", "/api/v1/auth/login", body={"tenant": tenant, "username": user, "password": pw})
    if st != 200:
        raise SystemExit(f"login failed for {user}: {st}")
    return body["token"]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--base", default="http://127.0.0.1:8780")
    ap.add_argument("--credentials", type=Path, required=True)
    ap.add_argument("--tenant", default="lab-alpha")
    ap.add_argument("--upstream-collection", required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--require-genuine", action="store_true")
    ap.add_argument("--track-timeout", type=float, default=420.0,
                    help="seconds of read-only status tracking after the dispatch; must exceed the upstream's "
                         "reconciliation cycle (genuine BCBCTI Production default 300 s)")
    ap.add_argument("--track-interval", type=float, default=5.0)
    a = ap.parse_args(argv)
    run = Run(a.base, a.out)
    creds = json.loads(a.credentials.read_text())["tenants"][a.tenant]["principals"]
    sfx = uuid.uuid4().hex[:8]
    users = {"cti": (f"cti-sub-{sfx}", "ACT-CTI"), "worker": (f"worker-sub-{sfx}", "ACT-WORKER,ACT-INTEGRATION")}
    tok = {k: login(run, a.tenant, u, create_principal(a.tenant, u, r)) for k, (u, r) in users.items()}
    tok["custodian"] = login(run, a.tenant, "custodian", creds["custodian"]["password"])

    col, src = f"bcbcti-share-{sfx}", f"bcbcti-src-{sfx}"
    st, _ = run.http("POST", "/api/v1/cti/collections", tok["cti"],
                     {"collection_id": col, "name": "Shared synthetic intelligence", "classification": "TLP:CLEAR"})
    run.record("1a TLP:CLEAR collection created", 201, st, st == 201)
    st, _ = run.http("POST", "/api/v1/cti/sources", tok["cti"],
                     {"source_id": src, "name": "VERITRACE synthetic feed", "reliability": "UNKNOWN",
                      "basis": "Synthetic laboratory indicator (reserved .invalid namespace)"})
    run.record("1b source registered", 201, st, st == 201)
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    stix = {"type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.uuid4()}", "created": now,
            "modified": now, "name": "VERITRACE synthetic reserved domain",
            "description": "Synthetic laboratory indicator for the reserved .invalid namespace.",
            "pattern": f"[domain-name:value = 'veritrace-{sfx}.invalid']", "pattern_type": "stix",
            "valid_from": now, "labels": ["laboratory"]}
    st, body = run.http("POST", f"/api/v1/cti/collections/{col}/objects?source_id={src}"
                        "&assertion_kind=REPORTED_INDICATOR", tok["cti"], json.dumps({"objects": [stix]}).encode(),
                        TAXII)
    key = ((body.get("data") or {}).get("items") or [{}])[0].get("key")
    run.record("2a synthetic indicator received", 200, st, st == 200 and bool(key), stix_id=stix["id"])
    obj = f"/api/v1/cti/objects/{quote(key, safe='')}"
    rev = run.http("GET", obj, tok["custodian"])[1]["data"]["revision"]
    st, body = run.http("POST", obj + "/actions/activate", tok["custodian"],
                        {"expected_revision": rev, "policy_ref": "lab-cti-policy-1",
                         "reason": "Synthetic CLEAR indicator reviewed for BCBCTI submission"})
    run.record("2b custodian activated the version", 200, st, st == 200)

    st, body = run.http("POST", obj + "/bcbcti-submissions", tok["cti"], {"upstream_collection": a.upstream_collection})
    sub = body.get("data") or {}
    run.record("3 prepared with frozen envelope", "201 PREPARED", f"{st} {sub.get('state')}",
               st == 201 and sub.get("state") == "PREPARED", submission=sub)
    if sub.get("state") != "PREPARED":
        return finish(run, sub)
    kind = sub.get("upstream_kind")
    if a.require_genuine and kind != "GENUINE_LAB":
        run.record("3b genuine upstream required", "GENUINE_LAB", kind, False)
        return finish(run, sub)
    iid = sub["intent_id"]
    st, body = run.http("POST", f"/api/v1/bcbcti/submissions/{iid}/approval", tok["custodian"],
                        {"reason": "Distinct approver: synthetic TLP:CLEAR indicator, owner-authorized submission",
                         "expected_revision": sub["revision"]})
    sub = body.get("data") or {}
    run.record("4 approved by a distinct custodian", "200 QUEUED", f"{st} {sub.get('state')} {sub.get('reason')}",
               st == 200 and sub.get("state") == "QUEUED", submission=sub)
    if sub.get("state") != "QUEUED":
        return finish(run, sub)
    st, body = run.http("POST", f"/api/v1/bcbcti/submissions/{iid}/dispatch", tok["worker"], {})
    sub = body.get("data") or {}
    run.record("5 dispatched exactly once", "200 STATUS_PENDING|MANIFEST_PENDING external_writes=1",
               f"{st} {sub.get('state')} external_writes={sub.get('external_writes')}",
               st == 200 and sub.get("state") in ("STATUS_PENDING", "MANIFEST_PENDING")
               and sub.get("external_writes") == 1, submission=sub)
    st, body = run.http("POST", f"/api/v1/bcbcti/submissions/{iid}/dispatch", tok["worker"], {})
    run.record("5b a second dispatch is refused (no resend)", 409, st, st == 409)
    if sub.get("status_id"):
        # BCBCTI updates status and manifest only on its reconciliation pass (Production default: every 5 minutes;
        # AUTH-05 stopped tracking after about 70 s). Keep tracking, read-only, until the pass or --track-timeout.
        started, rounds = time.monotonic(), 0
        while True:
            st, body = run.http("POST", f"/api/v1/bcbcti/submissions/{iid}/status-tracking", tok["worker"], {})
            sub, rounds = body.get("data") or sub, rounds + 1
            waited = time.monotonic() - started
            if sub.get("state") != "STATUS_PENDING" or waited >= a.track_timeout:
                break
            time.sleep(min(a.track_interval, max(0.0, a.track_timeout - waited)))
        run.record("6a status tracked (read-only)", "MANIFEST_PENDING", sub.get("state"),
                   sub.get("state") == "MANIFEST_PENDING", submission=sub,
                   tracking={"rounds": rounds, "seconds": round(time.monotonic() - started, 1),
                             "timeout_seconds": a.track_timeout})
    st, body = run.http("POST", obj + "/bcbcti-reconciliation", tok["cti"],
                        {"upstream_collection": a.upstream_collection})
    rec = body.get("data") or {}
    binding = (rec.get("binding") or {})
    # BCB-03 / BCB-04: the manifest entry's TAR is resolved via the Registry and bound to the chain (read-only).
    # VERIFIED needs a genuine BCBCTI, Registry and chain; against any TEST DOUBLE the best result is VERIFIED_SIMULATED.
    want = "VERIFIED" if sub.get("upstream_kind") == "GENUINE_LAB" else "VERIFIED_SIMULATED"
    m12 = binding.get("m12") or {}
    run.record("6b exact version reconciled with the upstream manifest; its TAR resolved via the Registry and bound "
               "to the chain (read-only)", f"{want} M12_REGISTRY_AND_CHAIN_VERIFIED",
               f"{binding.get('binding')} {binding.get('reason')} (M12 {m12.get('result')} {m12.get('reason')})",
               binding.get("binding") == want and binding.get("reason") == "M12_REGISTRY_AND_CHAIN_VERIFIED",
               reconciliation=rec)
    return finish(run, sub, rec)


def finish(run, sub, rec=None) -> int:
    summary = {"steps": len(run.steps), "failures": run.failures, "submission": sub, "reconciliation": rec,
               "statement": ("TEST DOUBLE run: product logic only; not genuine BCBCTI evidence."
                             if sub.get("upstream_kind") == "TEST_DOUBLE" else
                             f"Upstream kind declared by configuration: {sub.get('upstream_kind')}.")}
    (run.out / "summary.json").write_text(json.dumps(summary, indent=2, default=str))
    print(json.dumps({k: summary[k] for k in ("steps", "failures", "statement")}, indent=2))
    return 0 if run.failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
