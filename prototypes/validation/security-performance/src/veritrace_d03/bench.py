"""Bounded performance benchmark runner and metric definitions.

Percentile definition (nearest rank): for sorted values x[1..n] and 0 < p <= 100,
P_p = x[ceil(p/100 * n)]; undefined (None) for n = 0.
Throughput = successful operations / measured wall seconds of the repetition.
Latency distributions are reported for successful operations; failed and timed-out
operations are counted separately and are never omitted (timeouts are censored at
their observed duration and also listed in the all-attempts distribution).
Measurements are separate from the deterministic outcome digest.
"""
from __future__ import annotations

import math
import statistics

from .bounded import Limits, run_bounded
from .vocab import ExecStatus


def percentile(values: list[float], p: float) -> float | None:
    if not 0 < p <= 100:
        raise ValueError("p must be in (0, 100]")
    if not values:
        return None
    s = sorted(values)
    return s[math.ceil(p / 100 * len(s)) - 1]


def summarize_rep(rep: dict) -> dict:
    ok = [l for l, s in zip(rep["lat_ns"], rep["status"]) if s == "ok"]
    n_ok = len(ok)
    n_fail = rep["status"].count("fail")
    n_to = rep["status"].count("timeout")
    wall_s = rep["wall_ns"] / 1e9
    ms = lambda v: None if v is None else round(v / 1e6, 6)
    return {
        "attempted": len(rep["status"]), "succeeded": n_ok, "failed": n_fail, "timedOut": n_to,
        "wallSeconds": round(wall_s, 6),
        "throughputOpsPerSecond": round(n_ok / wall_s, 3) if wall_s > 0 else None,
        "latencyMsSuccessful": {"p50": ms(percentile(ok, 50)), "p95": ms(percentile(ok, 95)), "p99": ms(percentile(ok, 99)),
                                "max": ms(max(ok) if ok else None), "n": n_ok},
        "latencyMsAllAttempts": {"p50": ms(percentile(rep["lat_ns"], 50)), "p95": ms(percentile(rep["lat_ns"], 95)),
                                 "p99": ms(percentile(rep["lat_ns"], 99)), "n": len(rep["lat_ns"])},
    }


DEFAULT_SUITE = [
    {"id": "content-hashing-1MiB", "workload": "sha256", "params": {"bytes": 1 << 20}, "iterations": 200, "concurrency": 1},
    {"id": "content-hashing-64KiB-c4", "workload": "sha256", "params": {"bytes": 1 << 16}, "iterations": 2000, "concurrency": 4},
    {"id": "signature-verification", "workload": "ed25519_verify", "params": {"bytes": 256}, "iterations": 2000, "concurrency": 1},
    {"id": "merkle-proof-verification-65536", "workload": "merkle_proof_verify", "params": {"leaves": 65536}, "iterations": 2000, "concurrency": 1},
    {"id": "jcs-canonicalization-1000", "workload": "jcs_canonicalize", "params": {"members": 1000}, "iterations": 100, "concurrency": 1},
    {"id": "manifest-processing-1000", "workload": "manifest_processing", "params": {"members": 1000}, "iterations": 200, "concurrency": 1},
    {"id": "audit-chain-verify-1000", "workload": "audit_chain_verify", "params": {"entries": 1000}, "iterations": 50, "concurrency": 1},
    {"id": "failure-and-timeout-accounting", "workload": "fault_injection", "params": {"slow_seconds": 0.02}, "iterations": 77,
     "concurrency": 1, "op_timeout_s": 0.01},
]

FUTURE_WORKLOADS = [
    ("Evidence ingestion", "M05/M06/M08 integrated ingest path", "BLOCKED"),
    ("Content hashing", "Local reference computation executed (sha256)", "EXECUTED_REFERENCE"),
    ("Manifest processing", "Local reference computation executed", "EXECUTED_REFERENCE"),
    ("Digital signature verification", "Local reference computation executed (Ed25519)", "EXECUTED_REFERENCE"),
    ("Merkle proof verification", "Local reference computation executed (RFC 9162)", "EXECUTED_REFERENCE"),
    ("Provenance queries", "M09/M10 graph store (Package C C02 published benchmarks only)", "BLOCKED"),
    ("Missing-evidence processing", "M14 integrated (Package C C02 published benchmarks only)", "BLOCKED"),
    ("SOC event processing", "M15/M16 integrated pipeline", "BLOCKED"),
    ("CTI processing", "Genuine BCBCTI integration (P04 NOT_PASSED)", "BLOCKED"),
    ("ML assessment", "B01 models in integrated product; no new run under D03", "BLOCKED"),
    ("NLP extraction", "B02 pipeline (published 455 docs/s); not repeated", "BLOCKED"),
    ("LLM/RAG", "B03 published p50 58.7 s / p95 163.1 s; multi-hour runs not repeated", "BLOCKED"),
    ("Registry operations", "Genuine Compellio Registry (P04 NOT_PASSED)", "BLOCKED"),
    ("Reporting", "M23 integrated reports", "BLOCKED"),
    ("API and frontend responsiveness", "Integrated API + Package A frontend with genuine backend", "BLOCKED"),
    ("Audit-chain verification", "Local reference computation executed", "EXECUTED_REFERENCE"),
]


def run_benchmark(spec: dict, seed: int, limits: Limits, warmup: int = 20, repetitions: int = 5) -> dict:
    req = {"kind": "bench", "workload": spec["workload"], "params": spec["params"], "seed": seed,
           "warmup": warmup, "repetitions": repetitions, "iterations": spec["iterations"],
           "concurrency": spec["concurrency"], "op_timeout_s": spec.get("op_timeout_s")}
    res = run_bounded(req, limits)
    out = {"id": spec["id"], "workload": spec["workload"], "params": spec["params"], "iterations": spec["iterations"],
           "concurrency": spec["concurrency"], "warmup": warmup, "repetitions": repetitions,
           "opTimeoutSeconds": spec.get("op_timeout_s"), "execution": res.status.value,
           "evidenceClass": "LOCAL_REFERENCE_COMPUTATION"}
    if res.status is not ExecStatus.COMPLETED:
        out["error"] = res.stderr_tail[-300:]
        return out
    p = res.payload
    reps = [summarize_rep(r) for r in p["reps"]]
    out.update({
        "outcomeDigest": p["outcome"],
        "measurement": {
            "coldFirstOpMs": round(p["cold"]["lat_ns"] / 1e6, 6), "coldFirstOpStatus": p["cold"]["status"],
            "setupMs": round(p["setup_ns"] / 1e6, 3),
            "repetitions": reps,
            "medianThroughputOpsPerSecond": statistics.median(r["throughputOpsPerSecond"] or 0 for r in reps),
            "medianP50Ms": statistics.median(r["latencyMsSuccessful"]["p50"] or 0 for r in reps),
            "medianP95Ms": statistics.median(r["latencyMsSuccessful"]["p95"] or 0 for r in reps),
            "medianP99Ms": statistics.median(r["latencyMsSuccessful"]["p99"] or 0 for r in reps),
            "totals": {k: sum(r[k] for r in reps) for k in ("attempted", "succeeded", "failed", "timedOut")},
            "peakRssKiB": p["peak_rss_kib"], "cpuUserSeconds": round(p["cpu_user_s"], 3),
            "workerWallSeconds": round(res.wall_seconds, 3),
        }})
    return out


def resource_limit_suite(limits: Limits) -> list[dict]:
    """Verify that each configured bound is actually enforced (expected outcome first)."""
    tight = Limits(address_space_mib=256, cpu_seconds=2, wall_seconds=3.0, file_size_mib=4, max_output_bytes=64 * 1024)
    probes = [
        ("memory-within-limit", {"probe": "memory", "mib": 16}, tight, "COMPLETED"),
        ("memory-above-RLIMIT_AS", {"probe": "memory", "mib": 512}, tight, "RESOURCE_LIMIT"),
        ("cpu-above-RLIMIT_CPU", {"probe": "cpu", "seconds": 10}, Limits(cpu_seconds=1, wall_seconds=8.0), "RESOURCE_LIMIT"),
        ("wall-clock-timeout", {"probe": "sleep", "seconds": 10}, tight, "TIMEOUT"),
        ("file-size-above-RLIMIT_FSIZE", {"probe": "file", "mib": 16}, tight, "RESOURCE_LIMIT"),
        ("output-above-cap", {"probe": "output", "bytes": 200_000}, tight, "OUTPUT_LIMIT"),
    ]
    out = []
    for name, probe, lim, expect in probes:
        r = run_bounded({"kind": "probe", **probe}, lim)
        out.append({"probe": name, "expected": expect, "observed": r.status.value, "signal": r.signal_name,
                    "pass": r.status.value == expect, "wallSeconds": round(r.wall_seconds, 3), "limits": lim.as_dict()})
    return out
