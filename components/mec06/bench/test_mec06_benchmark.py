"""MEC06 laboratory benchmark (not a service-level claim; PD-05 and PD-08 targets are not approved).

Run:  MEC06_BENCH_OUT=/tmp/mec06_bench.json python3 -m pytest -q -p no:cacheprovider bench
It reuses the real-PostgreSQL fixtures from ``tests/conftest.py`` and writes raw timings and percentiles.
"""
from __future__ import annotations

import concurrent.futures as cf
import hashlib
import json
import os
import platform
import statistics
import sys
import time
import uuid
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
from conftest import cid, envelope_for, lab_env, double, make_stream, mec06_env, svc, mec, who  # noqa: E402,F401

OUT = os.environ.get("MEC06_BENCH_OUT")
pytestmark = pytest.mark.skipif(not OUT, reason="set MEC06_BENCH_OUT to run the benchmark")
RESULTS: dict = {"schema": "veritrace.mec06-benchmark/v1", "environment": {
    "python": sys.version.split()[0], "platform": platform.platform(), "cpu_count": os.cpu_count(),
    "postgresql": "16 (laboratory cluster, loopback)", "note": "single host; laboratory profile; not a capacity claim"},
    "results": {}}


def pct(xs, q):
    xs = sorted(xs)
    return round(xs[min(len(xs) - 1, int(round(q / 100 * (len(xs) - 1))))] * 1000, 3)


def summary(xs):
    return {"n": len(xs), "p50_ms": pct(xs, 50), "p95_ms": pct(xs, 95), "p99_ms": pct(xs, 99),
            "mean_ms": round(statistics.mean(xs) * 1000, 3), "max_ms": round(max(xs) * 1000, 3)}


def timed(fn, n):
    out = []
    for i in range(n):
        t = time.perf_counter()
        fn(i)
        out.append(time.perf_counter() - t)
    return out


def test_bench_envelope_and_sequence():
    from vt_mec06 import envelope as E
    from vt_mec06 import sequence as S
    k = E.LabCollectorKey()
    env = E.build(kind="DATA", tenant_id=str(uuid.uuid4()), collector_id=str(uuid.uuid4()), enrollment_version=1,
                  source_id="s", stream_id="s", profile_version=1, epoch_no=1, sequence=1,
                  acquisition_id="acq.00000001",
                  payload={"sha256": "ab" * 32, "size": 10, "media_type": "text/plain"},
                  clocks={"acquired_at_claimed": None, "emitted_at_claimed": None})
    can, sig = E.sign(env, k)
    RESULTS["results"]["envelope_verify"] = summary(timed(lambda i: E.parse_and_verify(can, sig, k.public_key), 2000))
    v = S.StreamView("CONTIGUOUS", "NONE", {1: S.EpochView(1, "ACTIVE", 0)}, {}, {}, 1000)
    RESULTS["results"]["sequence_classify"] = summary(timed(
        lambda i: S.classify_data(v, epoch_no=1, sequence=1001 + i % 7, acquisition_id="acq.x0000001",
                                  digest=b"\1" * 32), 20000))


def test_bench_spool(tmp_path):
    from vt_mec06 import envelope as E
    from vt_mec06 import manifest as M
    from vt_mec06 import spool as SP
    k = E.LabCollectorKey()
    sp = SP.Spool(tmp_path / "s")
    ctx = M.RunContext(str(uuid.uuid4()), str(uuid.uuid4()), 1, "s", "s", 1, 1, k)
    items = [M.SourceItem(i, os.urandom(4096), sequence=i) for i in range(500)]
    t = time.perf_counter()
    M.run_collection(ctx, sp, "bench", items, planned=500)
    cap = time.perf_counter() - t
    t = time.perf_counter()
    rep = sp.recover()
    rec = time.perf_counter() - t
    RESULTS["results"]["spool_capture_500x4KiB"] = {"total_s": round(cap, 3), "per_item_ms": round(cap / 500 * 1000, 3)}
    RESULTS["results"]["spool_recover_500"] = {"total_s": round(rec, 3), "intact": rep.intact_entries}


def test_bench_admission(mec, who, svc):
    s = make_stream(mec, who, max_payload=1 << 16)
    payloads = [os.urandom(1024) for _ in range(300)]
    envs = [envelope_for(s, data=payloads[i], sequence=i) for i in range(300)]

    def one(i):
        can, sig = envs[i]
        mec.collectors.submit(s.principal, canonical=can, signature=sig, payload=[payloads[i]], correlation_id=cid())
    RESULTS["results"]["admission_sequential_1KiB"] = summary(timed(one, 300))
    RESULTS["results"]["admission_duplicate_1KiB"] = summary(timed(lambda i: one(i % 300), 100))
    s2 = make_stream(mec, who, semantics="MONOTONIC", max_payload=1 << 16)
    envs2 = [envelope_for(s2, data=payloads[i], sequence=i) for i in range(300)]

    def two(i):
        can, sig = envs2[i]
        t = time.perf_counter()
        mec.collectors.submit(s2.principal, canonical=can, signature=sig, payload=[payloads[i]], correlation_id=cid())
        return time.perf_counter() - t
    t0 = time.perf_counter()
    with cf.ThreadPoolExecutor(6) as ex:
        lat = list(ex.map(two, range(300)))
    wall = time.perf_counter() - t0
    RESULTS["results"]["admission_concurrent_6_threads_one_stream"] = dict(
        summary(lat), throughput_per_s=round(300 / wall, 1),
        note="per-stream advisory lock serializes classification by design")


def test_bench_vault_read(mec, who, svc):
    s = make_stream(mec, who, max_payload=1 << 20)
    data = os.urandom(1 << 20)
    can, sig = envelope_for(s, data=data, sequence=0)
    r = mec.collectors.submit(s.principal, canonical=can, signature=sig, payload=[data], correlation_id=cid())
    f = who("forensic")
    RESULTS["results"]["vault_read_original_1MiB_audited"] = summary(timed(
        lambda i: mec.vault.read_original(f, r["evidence_id"], purpose="bench", correlation_id=cid()), 100))
    from vt_mec06 import vault_io
    parts = ("objects", s.tenant_id, hashlib.sha256(data).hexdigest()[:2], hashlib.sha256(data).hexdigest())
    RESULTS["results"]["vault_io_read_beneath_1MiB"] = summary(timed(
        lambda i: vault_io.read_beneath(mec.vault.root, parts, max_bytes=1 << 21), 200))


def test_zz_write_results():
    Path(OUT).write_text(json.dumps(RESULTS, indent=2, sort_keys=True))
    assert RESULTS["results"]
