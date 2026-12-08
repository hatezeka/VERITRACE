"""F02.01: NLP resource boundary (F02_NLP_RESOURCE_BOUNDARY_REQUIREMENT.md R1-R9, RL-01 to RL-10).

Synthetic, bounded inputs only. Every worker runs under kernel limits; the largest workload here is 1.9 MB that is
refused before decoding, so no test can exhaust the shared workspace. Time-bounded throughout.
"""

from __future__ import annotations

import hashlib
import os
import threading
import time
from pathlib import Path

import pytest

from veritrace_ai.contracts import validate_result
from veritrace_ai.nlp import worker as W
from veritrace_ai.nlp.limits import LAB_PROVISIONAL, NLPLimits
from veritrace_ai.nlp.service import NLPService
from veritrace_ai.nlp.worker import NLPAdmissionRefused, NLPWorkerGateway

from .f02_helpers import ctx

PROSE = ("APT28 exploited CVE-2023-23397 against the mail server. Researchers suspect APT29 exploited CVE-2021-44228. "
         "Analysts confirmed beaconing to 203.0.113.50 from host web-01. FIN7 did not use CVE-2017-11882. ")
NOBREAK = "APT28 exploited CVE-2023-23397 and suspected FIN7 used 198.51.100.4 and possibly evil.example "
MARKER = "ZZMARKERZZ"  # must never appear in an audit event


def text_of(unit: str, size: int) -> bytes:
    raw = unit.encode()
    return (raw * (size // len(raw) + 1))[:size].decode("utf-8", "ignore").encode()


def ev(b: bytes, tenant="tenant-alpha", eid="ev-r"):
    return {"evidenceId": eid, "evidenceVersion": "1", "tenantId": tenant, "sha256": hashlib.sha256(b).hexdigest(),
            "classification": "INTERNAL"}


@pytest.fixture
def forensic():
    return ctx("for-a", "tenant-alpha", "ACT-FORENSIC")


@pytest.fixture
def forensic_b():
    return ctx("for-b", "tenant-beta", "ACT-FORENSIC")


def gateway(**kw) -> NLPWorkerGateway:
    return NLPWorkerGateway(LAB_PROVISIONAL.replace(**kw) if kw else LAB_PROVISIONAL)


def worker_children() -> list[int]:
    """PIDs of NLP worker processes whose parent is this test process (must be empty after every job)."""
    me, out = os.getpid(), []
    for d in Path("/proc").iterdir():
        if not d.name.isdigit():
            continue
        try:
            stat = (d / "stat").read_text().split()
            cmd = (d / "cmdline").read_bytes()
        except OSError:
            continue
        if int(stat[3]) == me and b"_worker_main" in cmd:
            out.append(int(d.name))
    return out


def leftover_dirs(before: set[str]) -> set[str]:
    import tempfile
    now = {p.name for p in Path(tempfile.gettempdir()).glob("vt-nlp-*")}
    return now - before


def tmp_dirs() -> set[str]:
    import tempfile
    return {p.name for p in Path(tempfile.gettempdir()).glob("vt-nlp-*")}


# ------------------------------------------------------------------ limits object
def test_limits_are_provisional_validated_and_configurable():
    assert LAB_PROVISIONAL.approval == "LABORATORY_PROVISIONAL_NOT_APPROVED"
    assert LAB_PROVISIONAL.limiter_scope == "PER_PROCESS"
    with pytest.raises(ValueError):
        LAB_PROVISIONAL.replace(unbroken_policy="TRUNCATE")
    with pytest.raises(ValueError):
        LAB_PROVISIONAL.replace(max_job_seconds=0)
    with pytest.raises(ValueError):
        LAB_PROVISIONAL.replace(max_decoded_chars=LAB_PROVISIONAL.max_input_bytes + 1)


# ------------------------------------------------------------------ RL-01 / RL-02 (R1 admission)
class _SpyPipeline:
    calls = 0

    def process(self, *a, **k):
        _SpyPipeline.calls += 1
        raise AssertionError("B02 must not run for an oversized input")


def test_rl01_oversize_refused_before_decode_and_b02(forensic, monkeypatch):
    lim = LAB_PROVISIONAL
    bad_utf8 = b"\xff" * (lim.max_input_bytes + 1)  # decoding it would give UNSUPPORTED_ENCODING instead
    svc = NLPService(pipeline=_SpyPipeline(), limits=lim)
    r = svc.extract(forensic, evidence=ev(bad_utf8), content=bad_utf8)
    assert r["jobState"] == "FAILED" and r["reasonCodes"] == ["NLP_INPUT_TOO_LARGE"] and r["findings"] == []
    assert _SpyPipeline.calls == 0
    assert r["native"]["resourceLimits"]["refusal"]["observed"] == {"inputBytes": lim.max_input_bytes + 1}
    # through the gateway: refused in the parent, no worker is spawned
    monkeypatch.setattr(W, "_spawn", lambda *a, **k: (_ for _ in ()).throw(AssertionError("spawned")))
    g = gateway()
    g._probe = {"enforced": True}
    r2 = g.extract(forensic, evidence=ev(bad_utf8), content=bad_utf8)
    assert r2["reasonCodes"] == ["NLP_INPUT_TOO_LARGE"] and validate_result(r2) == []


def test_rl02_input_exactly_at_limit_is_processed(forensic):
    b = text_of(PROSE, 64 * 1024)
    g = gateway(max_input_bytes=len(b), max_decoded_chars=len(b))
    r = g.extract(forensic, evidence=ev(b), content=b)
    assert r["jobState"] == "RESULT_READY" and r["findings"]
    assert r["timing"]["worker"]["termination"] == "EXITED"
    assert validate_result(r, sources={("ev-r", "1"): b.decode()}) == []
    r2 = g.extract(forensic, evidence=ev(b + b"x"), content=b + b"x")
    assert r2["reasonCodes"] == ["NLP_INPUT_TOO_LARGE"]


def test_decoded_text_limit(forensic):
    b = "é".encode() * 3000  # 6,000 bytes, 3,000 characters
    r = NLPService(limits=LAB_PROVISIONAL.replace(max_decoded_chars=2999)).extract(forensic, evidence=ev(b), content=b)
    assert r["reasonCodes"] == ["NLP_DECODED_TEXT_LIMIT"] and r["findings"] == []


# ------------------------------------------------------------------ RL-03 (long unbroken text)
def test_rl03_unbroken_text_refused_or_segmented_within_limits(forensic):
    g = gateway()
    big = text_of(NOBREAK, 1_900_000)
    t = time.monotonic()
    r = g.extract(forensic, evidence=ev(big), content=big)
    assert r["reasonCodes"] == ["NLP_INPUT_TOO_LARGE"] and time.monotonic() - t < 5
    # an admitted dense unbroken document is abandoned by the output bound, inside R3 and below R4
    dense = text_of(NOBREAK, 120_000)
    r = g.extract(forensic, evidence=ev(dense), content=dense)
    w = r["timing"]["worker"]
    assert r["reasonCodes"] == ["NLP_OUTPUT_LIMIT"] and r["findings"] == []
    assert w["seconds"] < LAB_PROVISIONAL.max_job_seconds
    assert w["peakRssMiB"] * 1024 * 1024 < LAB_PROVISIONAL.max_worker_bytes
    # the REFUSE policy refuses instead of segmenting
    small = text_of(NOBREAK, 5_000)
    rr = NLPService(limits=LAB_PROVISIONAL.replace(unbroken_policy="REFUSE")).extract(
        forensic, evidence=ev(small), content=small)
    assert rr["reasonCodes"] == ["NLP_UNBROKEN_TEXT_LIMIT"]


# ------------------------------------------------------------------ RL-04 / RL-05 (time, memory, recovery)
def test_rl04_wall_clock_kill_and_recovery(forensic):
    before = tmp_dirs()
    g = gateway(max_job_seconds=1.0, max_output_bytes=1 << 30)
    slow = text_of(NOBREAK, 60_000)
    r = g.extract(forensic, evidence=ev(slow), content=slow)
    assert r["jobState"] == "FAILED" and r["reasonCodes"] == ["NLP_PROCESSING_TIME_LIMIT"] and r["findings"] == []
    assert r["timing"]["worker"]["termination"] == "KILLED_WALL_CLOCK" and r["timing"]["worker"]["seconds"] < 3
    assert worker_children() == [] and leftover_dirs(before) == set()
    ok = text_of(PROSE, 2_000)
    assert g.extract(forensic, evidence=ev(ok), content=ok)["jobState"] == "RESULT_READY"


def test_rl05_memory_limit_and_recovery(forensic):
    g = gateway(max_worker_bytes=160 * 1024 * 1024, max_output_bytes=1 << 30, max_job_seconds=60)
    dense = text_of(NOBREAK, 100_000)
    r = g.extract(forensic, evidence=ev(dense), content=dense)
    assert r["jobState"] == "FAILED" and r["reasonCodes"] == ["NLP_MEMORY_LIMIT"] and r["findings"] == []
    assert worker_children() == []
    ok = text_of(PROSE, 2_000)
    assert g.extract(forensic, evidence=ev(ok), content=ok)["jobState"] == "RESULT_READY"


# ------------------------------------------------------------------ RL-06 (entity limits, never silent)
@pytest.mark.parametrize("kw, observed", [({"max_mentions": 5}, "mentions"), ({"max_relations": 1}, "relations"),
                                          ({"max_cues_per_assertion": 3}, "cues")])
def test_rl06_entity_limit_refuses_without_truncation(forensic, kw, observed):
    b = text_of(PROSE if observed != "cues" else NOBREAK, 4_000)
    r = NLPService(limits=LAB_PROVISIONAL.replace(**kw)).extract(forensic, evidence=ev(b), content=b)
    assert r["jobState"] == "FAILED" and r["reasonCodes"] == ["NLP_ENTITY_LIMIT"] and r["findings"] == []
    assert observed in r["native"]["resourceLimits"]["refusal"]["observed"]
    assert r["native"]["digest"] is None  # no partial native result


def test_output_limit_during_finding_assembly(forensic):
    b = text_of(PROSE, 20_000)
    svc = NLPService(limits=LAB_PROVISIONAL.replace(max_output_bytes=600_000))
    r = svc.extract(forensic, evidence=ev(b), content=b)
    assert r["reasonCodes"] == ["NLP_OUTPUT_LIMIT"] and r["findings"] == []
    assert r["stateHistory"] == ["REQUESTED", "QUEUED", "RUNNING", "FAILED"] and validate_result(r) == []


# ------------------------------------------------------------------ RL-07 / RL-08 (quotas, queue, limiter scope)
def _hold_worker(g, c, cancel, box, eid="hold"):
    slow = text_of(NOBREAK, 60_000)
    box["r"] = g.extract(c, evidence=ev(slow, tenant=c.tenant_id, eid=eid), content=slow, cancel=cancel)


def _wait_running(g, tenant, timeout=10):
    t = time.monotonic()
    while time.monotonic() - t < timeout:
        if g.limiter.snapshot()["tenantsActive"].get(tenant) and worker_children():
            return
        time.sleep(0.02)
    raise AssertionError("worker did not start")


def test_rl07_tenant_quota_refuses_a_while_b_is_served(forensic, forensic_b):
    g = gateway(max_output_bytes=1 << 30)
    cancel, box = threading.Event(), {}
    th = threading.Thread(target=_hold_worker, args=(g, forensic, cancel, box))
    th.start()
    try:
        _wait_running(g, "tenant-alpha")
        b = text_of(PROSE, 1_000)
        with pytest.raises(NLPAdmissionRefused) as ei:
            g.extract(forensic, evidence=ev(b), content=b)
        assert ei.value.reason == "NLP_TENANT_QUOTA" and ei.value.status == 429
        rb = g.extract(forensic_b, evidence=ev(b, tenant="tenant-beta"), content=b)
        assert rb["jobState"] == "RESULT_READY" and rb["tenantId"] == "tenant-beta"
    finally:
        cancel.set()
        th.join(30)
    assert box["r"]["jobState"] == "CANCELLED" and box["r"]["reasonCodes"] == ["CANCELLED_BY_REQUEST"]
    assert worker_children() == []


def test_concurrent_requests_bounded_queue(forensic):
    g = gateway(max_concurrent_workers=1, max_queue_depth=1, max_tenant_concurrent_jobs=10,
                max_output_bytes=1 << 30, max_queue_wait_seconds=30)
    cancel, boxes = threading.Event(), [{}, {}]
    t1 = threading.Thread(target=_hold_worker, args=(g, forensic, cancel, boxes[0], "q1"))
    t1.start()
    try:
        _wait_running(g, "tenant-alpha")
        t2 = threading.Thread(target=_hold_worker, args=(g, forensic, cancel, boxes[1], "q2"))
        t2.start()  # waits in the queue (QUEUED; never runs in-process)
        deadline = time.monotonic() + 10
        while g.limiter.snapshot()["waiting"] < 1 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert len(worker_children()) == 1
        b = text_of(PROSE, 1_000)
        with pytest.raises(NLPAdmissionRefused) as ei:
            g.extract(forensic, evidence=ev(b), content=b)
        assert ei.value.reason == "NLP_QUEUE_FULL"
    finally:
        cancel.set()
        t1.join(30)
        t2.join(60)
    assert worker_children() == [] and g.limiter.snapshot() == {"waiting": 0, "tenantsActive": {}}


def test_rl08_shared_limiter_not_claimed():
    r = gateway().exposure_readiness()
    assert r["osLimitsEnforced"] is True and r["singleProcessExposureReady"] is True
    assert r["sharedLimiter"] is False and r["multiProcessExposureReady"] is False  # RL-08 open


# ------------------------------------------------------------------ RL-09 (one sanitized audit event per refusal)
def test_rl09_each_refusal_audits_once_without_text(forensic, forensic_b):
    g = gateway(max_output_bytes=1 << 30)
    marker_doc = (MARKER + " " + PROSE).encode()
    big = marker_doc * (LAB_PROVISIONAL.max_input_bytes // len(marker_doc) + 1)
    r1 = g.extract(forensic, evidence=ev(big), content=big)
    r2 = NLPService(audit=g.audit, limits=LAB_PROVISIONAL.replace(max_mentions=1)).extract(
        forensic, evidence=ev(marker_doc), content=marker_doc)
    cancel, box = threading.Event(), {}
    th = threading.Thread(target=_hold_worker, args=(g, forensic, cancel, box))
    th.start()
    try:
        _wait_running(g, "tenant-alpha")
        with pytest.raises(NLPAdmissionRefused):
            g.extract(forensic, evidence=ev(marker_doc), content=marker_doc)
    finally:
        cancel.set()
        th.join(30)
    by_job = {}
    for e in g.audit.events:
        assert MARKER not in repr(e) and PROSE[:20] not in repr(e)
        by_job.setdefault(e["detail"].get("jobId", "admission"), []).append(e)
    for r in (r1, r2, box["r"]):
        assert len(by_job[r["jobId"]]) == 1
    denied = [e for e in g.audit.events if e["outcome"] == "DENIED"]
    assert len(denied) == 1 and denied[0]["detail"]["reasonCodes"] == ["NLP_TENANT_QUOTA"]
    # R8 metric: every gateway refusal is counted once by reason code (no text, no identifiers)
    m = g.metrics()
    assert m["nlpRefusalsByReason"]["NLP_INPUT_TOO_LARGE"] == 1
    assert m["nlpRefusalsByReason"]["NLP_TENANT_QUOTA"] == 1
    assert sum(m["nlpRefusalsByReason"].values()) == 3 and MARKER not in repr(m)


# ------------------------------------------------------------------ adversarial inputs through the gateway
@pytest.mark.parametrize("label, content, expect", [
    ("malformed_utf8", b"APT28 \xc3\x28 exploited", "UNSUPPORTED_ENCODING"),
    ("unicode_heavy", text_of("Ünïcödé 東京 サーバー ✓ APT28 ", 30_000), "RESULT_READY"),
    ("many_tokens", text_of("a b c d e f g h ", 120_000), "RESULT_READY"),
    ("repeated_pattern", text_of("CVE-2023-23397 ", 60_000), None),
], ids=["malformed_utf8", "unicode_heavy", "many_tokens", "repeated_pattern"])
def test_adversarial_inputs_bounded(forensic, label, content, expect):
    g = gateway()
    r = g.extract(forensic, evidence=ev(content), content=content)
    w = r["timing"]["worker"]
    assert w["seconds"] < LAB_PROVISIONAL.max_job_seconds and w["peakRssMiB"] * 1048576 < LAB_PROVISIONAL.max_worker_bytes
    if expect == "RESULT_READY":
        assert r["jobState"] == "RESULT_READY"
    elif expect:
        assert expect in r["reasonCodes"] and r["findings"] == []
    else:  # dense repetition: processed, or refused with an explicit limit reason, never silently truncated
        assert r["jobState"] == "RESULT_READY" or set(r["reasonCodes"]) & {"NLP_OUTPUT_LIMIT", "NLP_ENTITY_LIMIT"}
    assert validate_result(r) == []


def test_digest_mismatch_and_authorization_checked_in_parent(forensic, monkeypatch):
    from veritrace.errors import Forbidden, NotVisible
    g = gateway()
    monkeypatch.setattr(W, "_spawn", lambda *a, **k: (_ for _ in ()).throw(AssertionError("spawned")))
    g._probe = {"enforced": True}
    b = text_of(PROSE, 500)
    with pytest.raises(NotVisible):
        g.extract(forensic, evidence=ev(b, tenant="tenant-beta"), content=b)
    with pytest.raises(Forbidden):
        g.extract(ctx("aud", "tenant-alpha", "ACT-AUDITOR"), evidence=ev(b), content=b)


def test_worker_digest_mismatch_extracts_nothing(forensic):
    b = text_of(PROSE, 500)
    e = ev(b)
    e["sha256"] = "0" * 64
    r = gateway().extract(forensic, evidence=e, content=b)
    assert r["reasonCodes"] == ["INPUT_DIGEST_MISMATCH"] and r["findings"] == []


# ------------------------------------------------------------------ fail closed and cleanup
def test_fail_closed_when_os_limits_are_not_enforced(forensic, monkeypatch):
    monkeypatch.setattr(W, "_preexec", lambda lim: (lambda: None))  # simulate a host without enforceable limits
    g = gateway()
    assert g.enforcement()["enforced"] is False
    b = text_of(PROSE, 500)
    r = g.extract(forensic, evidence=ev(b), content=b)
    assert r["reasonCodes"] == ["NLP_RESOURCE_ENFORCEMENT_UNAVAILABLE"] and r["findings"] == []
    assert g.exposure_readiness()["singleProcessExposureReady"] is False


def test_inconsistent_worker_output_is_rejected(forensic, monkeypatch):
    real = W._spawn

    def tamper(argv, lim, work, deadline, cancel):
        o = real(argv, lim, work, deadline, cancel)
        if argv[0] == "--run" and o.output:
            o.output = o.output.replace(b'"tenant-alpha"', b'"tenant-gamma"', 1)
        return o
    monkeypatch.setattr(W, "_spawn", tamper)
    b = text_of(PROSE, 500)
    r = gateway().extract(forensic, evidence=ev(b), content=b)
    assert r["reasonCodes"] == ["NLP_WORKER_FAILED"] and r["findings"] == [] and r["tenantId"] == "tenant-alpha"


def test_cleanup_after_success_refusal_and_cancellation(forensic):
    before = tmp_dirs()
    g = gateway(max_output_bytes=1 << 30)
    ok = text_of(PROSE, 1_000)
    g.extract(forensic, evidence=ev(ok), content=ok)
    g.extract(forensic, evidence=ev(b"\xff\xfe"), content=b"\xff\xfe")
    cancel = threading.Event()
    threading.Timer(0.5, cancel.set).start()
    slow = text_of(NOBREAK, 60_000)
    r = g.extract(forensic, evidence=ev(slow), content=slow, cancel=cancel)
    assert r["jobState"] == "CANCELLED" and r["findings"] == []
    assert worker_children() == [] and leftover_dirs(before) == set()


def test_r9_rag_has_no_nlp_bypass():
    import ast
    src = Path(__file__).resolve().parents[2] / "src" / "veritrace_ai" / "rag" / "service.py"
    names = {a.name for n in ast.walk(ast.parse(src.read_text())) if isinstance(n, (ast.Import, ast.ImportFrom))
             for a in n.names}
    mods = {n.module for n in ast.walk(ast.parse(src.read_text())) if isinstance(n, ast.ImportFrom)}
    assert "NLPService" not in names and not any(m and ("nlp" in m or "veritrace_b02" in m) for m in mods)
