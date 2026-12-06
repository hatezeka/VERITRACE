"""B03 performance and resource measurements (deterministic pipeline only).

Measures document validation, chunking, index construction (throughput and
traced memory), retrieval latency, context construction, citation validation
and end-to-end extractive pipeline latency at increasing bounded corpus sizes,
plus boundary-free long-document chunking. Results are saved after every step.
No genuine model latency is measured (no authorized model exists).

Usage: python scripts/benchmark.py --out results.json [--sizes 100,1000,5000,20000]
"""
from __future__ import annotations

import argparse
import gc
import json
import os
import platform
import random
import statistics
import sys
import time
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from veritrace_b03.chunking import chunk_document  # noqa: E402
from veritrace_b03.context import build_context  # noqa: E402
from veritrace_b03.contracts import AnalysisLimits, AuthorizationContext  # noqa: E402
from veritrace_b03.corpus import long_unbounded_text, scale_corpus  # noqa: E402
from veritrace_b03.documents import EvidenceStore, parse_document  # noqa: E402
from veritrace_b03.extractive import extractive_answer  # noqa: E402
from veritrace_b03.output_schema import parse_model_output  # noqa: E402
from veritrace_b03.pipeline import GroundedPipeline, GroundedQuery  # noqa: E402
from veritrace_b03.retrieval import LexicalRetriever  # noqa: E402
from veritrace_b03.verification import assess_claim  # noqa: E402

AUTH = AuthorizationContext("tenant-bench", "bench", "BENCHMARK", "case-1")


def stats(xs: list[float]) -> dict[str, float]:
    s = sorted(xs)

    def pct(p: float) -> float:
        k = (len(s) - 1) * p
        lo, hi = int(k), min(int(k) + 1, len(s) - 1)
        return s[lo] + (s[hi] - s[lo]) * (k - lo)

    return {
        "n": len(s),
        "mean_ms": statistics.fmean(s) * 1e3,
        "stdev_ms": (statistics.stdev(s) * 1e3) if len(s) > 1 else 0.0,
        "min_ms": s[0] * 1e3,
        "p50_ms": pct(0.5) * 1e3,
        "p95_ms": pct(0.95) * 1e3,
        "p99_ms": pct(0.99) * 1e3,
        "max_ms": s[-1] * 1e3,
    }


def environment() -> dict[str, object]:
    cpu = ""
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    mem = ""
    try:
        mem = next(ln for ln in Path("/proc/meminfo").read_text().splitlines() if ln.startswith("MemTotal"))
    except (OSError, StopIteration):
        pass
    load = os.getloadavg()
    return {
        "python": sys.version.split()[0],
        "implementation": platform.python_implementation(),
        "os": " ".join((os.uname().sysname, os.uname().release, os.uname().machine)),
        "cpuCount": os.cpu_count(),
        "cpuModel": cpu,
        "memTotal": mem,
        "loadAverageAtStart": load,
        "note": "Shared cloud container; no competing project workloads were started during measurement.",
    }


def save(out: Path, data: dict) -> None:
    out.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")


def bench_size(n: int, queries: int, reps: int) -> dict:
    raws = scale_corpus(n)
    text_bytes = sum(len(r["text"].encode("utf-8")) for r in raws)
    lim = AnalysisLimits()
    # validation
    t = []
    for _ in range(reps):
        t0 = time.perf_counter()
        docs = [parse_document(r) for r in raws]
        t.append(time.perf_counter() - t0)
    validation = stats(t)
    # chunking only
    t = []
    for _ in range(reps):
        t0 = time.perf_counter()
        chunks = sum(len(chunk_document(d, lim).chunks) for d in docs)
        t.append(time.perf_counter() - t0)
    chunking = stats(t)
    store = EvidenceStore()
    store.register_all(docs)
    # index build (includes chunking + tokenization)
    t = []
    for _ in range(reps):
        r = LexicalRetriever(store, lim)
        gc.collect()
        t0 = time.perf_counter()
        r.build()
        t.append(time.perf_counter() - t0)
    build = stats(t)
    # traced memory of one index build (separate run; tracing slows execution)
    gc.collect()
    tracemalloc.start()
    base = tracemalloc.get_traced_memory()[0]
    r_mem = LexicalRetriever(store, lim)
    r_mem.build()
    cur, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    del r_mem
    gc.collect()
    # queries
    rng = random.Random(97)
    retriever = LexicalRetriever(store, lim)
    retriever.build()
    qs = []
    for _ in range(queries):
        i = rng.randrange(n)
        qs.append(rng.choice([f"Which IP address did host bench-{i:04d} connect to?", f"What scheduled task was created on bench-{i:04d}?",
                              f"Which user account logged on to bench-{i:04d}?"]))
    lat_ret, lat_ctx, lat_cit, lat_e2e = [], [], [], []
    warm = retriever.search(AUTH, qs[0], use_cache=False)  # warm the scope-universe cache once
    del warm
    for q in qs:
        t0 = time.perf_counter()
        res = retriever.search(AUTH, q, use_cache=False)
        lat_ret.append(time.perf_counter() - t0)
        t0 = time.perf_counter()
        ctx = build_context(q, res.hits, AUTH, (), lim)
        lat_ctx.append(time.perf_counter() - t0)
        out = parse_model_output(extractive_answer(ctx))
        t0 = time.perf_counter()
        for c in out.claims:
            assess_claim(c, ctx, store, AUTH)
        lat_cit.append(time.perf_counter() - t0)
    pipe = GroundedPipeline(store, limits=lim, retriever=retriever)
    for k, q in enumerate(qs):
        t0 = time.perf_counter()
        pipe.run(AUTH, GroundedQuery(f"b{k}", q), mode="EXTRACTIVE_BASELINE")
        lat_e2e.append(time.perf_counter() - t0)
    return {
        "documents": n,
        "textBytes": text_bytes,
        "chunks": chunks,
        "repetitions": reps,
        "validation": validation,
        "chunkingOnly": chunking,
        "indexBuild": build,
        "indexBuildThroughputDocsPerSecond": n / (build["p50_ms"] / 1e3),
        "indexBuildThroughputMiBPerSecond": text_bytes / 2**20 / (build["p50_ms"] / 1e3),
        "indexTracedMemory": {"retainedBytes": cur - base, "peakBytes": peak - base, "method": "tracemalloc, Python allocations only, separate run"},
        "queries": queries,
        "retrievalLatency": stats(lat_ret),
        "contextConstructionLatency": stats(lat_ctx),
        "citationValidationLatencyPerQuery": stats(lat_cit),
        "endToEndExtractivePipelineLatency": stats(lat_e2e),
    }


def bench_long(sizes: list[int], reps: int) -> list[dict]:
    out = []
    lim = AnalysisLimits(max_chunks_per_document=100_000)
    for n in sizes:
        raw = scale_corpus(1)[0]
        raw["text"] = long_unbounded_text(n)
        raw["declaredSha256"] = None
        d = parse_document(raw, max_bytes=lim.max_document_bytes)
        t = []
        for _ in range(reps):
            t0 = time.perf_counter()
            rep = chunk_document(d, lim)
            t.append(time.perf_counter() - t0)
        out.append({"chars": n, "chunks": len(rep.chunks), "complete": rep.complete, "chunking": stats(t)})
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--sizes", default="100,1000,5000,20000")
    ap.add_argument("--queries", type=int, default=200)
    ap.add_argument("--reps", type=int, default=3)
    args = ap.parse_args()
    out = Path(args.out)
    data: dict = {"schema": "veritrace.b03.benchmark.v1", "startedUtc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "environment": environment(),
                  "scope": "Deterministic pipeline only; no genuine model inference measured.", "sizes": [], "longNoBoundaryDocuments": None}
    save(out, data)
    data["longNoBoundaryDocuments"] = bench_long([100_000, 500_000, 2_000_000], 5)
    save(out, data)
    for n in [int(x) for x in args.sizes.split(",")]:
        data["sizes"].append(bench_size(n, args.queries, args.reps))
        save(out, data)
        print(f"size {n} done", flush=True)
    data["finishedUtc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    data["loadAverageAtEnd"] = os.getloadavg()
    save(out, data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
