"""Harness self-test: checks the evaluator's own guards against deliberately misbehaving targets
(timeouts, CPU spin, memory exhaustion, oversize responses, crashes, exits, exceptions, stdout
noise, network attempts, setup failure), the leakage guard, sealing and the unavailable-target path.
These are HARNESS_SELFTEST observations only."""
from __future__ import annotations

import time

from .adapters import PRODUCT_TARGETS, ExternalCommandAdapter, Limits, TargetSpec, make_adapter
from .protocol import LeakageError, check_request
from .sealing import RevealError, SealedReferences
from .vocab import TargetKind

EXPECT = {
    "Echo": "OK", "Hang": "TIMEOUT", "Spin": "TIMEOUT", "Alloc": "RESOURCE_LIMIT", "Huge": "RESOURCE_LIMIT",
    "Crash": "TARGET_ERROR", "Exit": "TARGET_ERROR", "Raises": "TARGET_ERROR", "NoisyStdout": "OK",
    "NetworkAttempt": "TARGET_ERROR",
}


def _one(cls: str, limits: Limits) -> dict:
    spec = TargetSpec(f"selftest/{cls}", TargetKind.HARNESS_SELFTEST, "veritrace_d02.targets.selftest", cls)
    ad = make_adapter(spec, limits)
    t0 = time.monotonic()
    avail = ad.open()
    rec = {"target": cls, "open": avail}
    if avail == "AVAILABLE":
        b = ad.begin_case({"stateDir": None, "resume": False})
        rec["beginCase"] = b.status
        if b.status == "OK":
            o = ad.request({"scenario": "SELFTEST", "case": "c", "step": 0, "op": "echo", "payload": {"x": 1}, "meta": {}})
            rec.update({"status": o.status, "error": o.error, "response": o.response})
            if o.status != "OK":  # a failed worker must be replaced cleanly for the next case
                rec["recoveredAfter"] = ad.begin_case({"stateDir": None, "resume": False}).status
    ad.close()
    rec["seconds"] = round(time.monotonic() - t0, 2)
    return rec


def run(limits: Limits | None = None) -> dict:
    limits = limits or Limits(request_timeout_s=2.0, address_space_bytes=512 * 1024 * 1024)
    checks = []
    for cls, want in EXPECT.items():
        r = _one(cls, limits)
        ok = r.get("status") == want
        if cls == "NoisyStdout":
            ok = ok and r.get("response") == {"echo": {"x": 1}}
        if cls == "NetworkAttempt":
            ok = ok and r.get("error") == "PermissionError"
        if want != "OK":
            ok = ok and r.get("recoveredAfter") == "OK"
        checks.append({"name": f"guard-{cls}", "expected": want, "observed": r.get("status"), "ok": ok, "detail": r})
    bad = _one("BadBeginCase", limits)
    checks.append({"name": "guard-setup-failure", "expected": "TARGET_ERROR", "observed": bad.get("beginCase"),
                   "ok": bad.get("beginCase") == "TARGET_ERROR", "detail": bad})
    # leakage guard
    leak_cases = [({"expectedOutcome": "VALID"}, []), ({"nested": [{"Hidden_Answer": 1}]}, []),
                  ({"note": "contains SENTINEL-abc"}, ["SENTINEL-abc"])]
    for payload, sentinels in leak_cases:
        try:
            check_request({"scenario": "S", "case": "c", "step": 0, "op": "x", "payload": payload, "meta": {}}, sentinels)
            ok = False
        except LeakageError:
            ok = True
        checks.append({"name": f"leak-guard-blocks-{list(payload)[0]}", "ok": ok})
    try:
        check_request({"scenario": "S", "case": "c", "step": 0, "op": "x", "payload": {"labelText": "ok"}, "meta": {}}, [])
        checks.append({"name": "leak-guard-allows-benign", "ok": True})
    except LeakageError:
        checks.append({"name": "leak-guard-allows-benign", "ok": False})
    # sealing
    s = SealedReferences({"c": {"v": 1}}, b"k")
    try:
        s.get("c")
        sealed_ok = False
    except RevealError:
        sealed_ok = True
    s.open(executions_complete=True)
    checks.append({"name": "references-sealed-until-executions-complete", "ok": sealed_ok and s.get("c") == {"v": 1}})
    checks.append({"name": "commitment-verifies", "ok": SealedReferences.verify({"c": {"v": 1}}, s.salt_hex(), s.commitment)})
    # product targets unavailable, external commands refused without authorization
    for spec in PRODUCT_TARGETS:
        ad = make_adapter(spec, limits)
        checks.append({"name": f"product-target-unavailable-{spec.kind.value}", "ok": ad.open() == "UNAVAILABLE"})
    try:
        ExternalCommandAdapter(TargetSpec("x", TargetKind.EXTERNAL_COMMAND, "", "", argv=["/bin/true"]), limits)
        checks.append({"name": "external-command-requires-authorization", "ok": False})
    except PermissionError:
        checks.append({"name": "external-command-requires-authorization", "ok": True})
    return {"schema": "veritrace-d02-harness-selftest/1", "evidenceLevel": "HARNESS_SELF_TEST",
            "status": "PASS" if all(c["ok"] for c in checks) else "FAIL", "checks": checks,
            "limits": limits.to_dict()}
