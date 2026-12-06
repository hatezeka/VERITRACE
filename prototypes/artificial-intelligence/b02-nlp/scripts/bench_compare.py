"""Before/after benchmark for PERF-B02-01 under one protocol for both implementations.

Usage:
  python scripts/bench_compare.py --ref <original src> --new src --out runs/correction/benchmark_compare.json

Each (implementation, workload, size) cell runs in a fresh subprocess, so peak RSS is that cell's own.
* Timing: the full pipeline (gazetteer and model) via ``process``, wall-clock ``perf_counter``,
  ``reps`` repetitions after one untimed warm-up on a 1,000-character document.
* Allocations: a separate run of the same cell under tracemalloc, because tracemalloc slows execution.
* Equivalence: the normalized result digest (job.elapsedSeconds, job.pipelineVersion and job.recipeDigest
  excluded) must match between the implementations.
* Index construction: for the corrected code, the time spent inside ``intervals`` structures and
  ``seed_occurrences``, measured with a profiler in a separate run.
Results are written after every cell.
"""
from __future__ import annotations

import argparse
import json
import platform
import statistics
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SIZES = [1_000, 10_000, 100_000, 500_000, 1_000_000]


def _pct(v, q):
    v = sorted(v)
    k = (len(v) - 1) * q
    lo, hi = int(k), min(int(k) + 1, len(v) - 1)
    return v[lo] + (v[hi] - v[lo]) * (k - lo)


def worker(impl: str, wl: str, n: int, reps: int, mode: str) -> dict:
    import resource
    sys.path[:0] = [impl, str(HERE)]
    import veritrace_b02
    from make_golden import normalized_digest
    from veritrace_b02.entities import GazetteerNER
    from veritrace_b02.perceptron import Perceptron
    from veritrace_b02.pipeline import NLPPipeline, PipelineConfig
    from workloads import WORKLOADS
    man = json.loads(Path("runs/cyner/model_manifest.json").read_text())
    pipe = NLPPipeline(PipelineConfig(), GazetteerNER.from_file(Path("data/derived/attack_gazetteer.json")),
                       Perceptron.load(Path("artifacts/perceptron_ner.json"), man["sha256"]), man["sha256"])
    text = WORKLOADS[wl](n)
    pipe.process(WORKLOADS[wl](1_000), "warmup")
    out = {"impl": veritrace_b02.__version__, "workload": wl, "chars": len(text)}
    if mode == "time":
        ts, r = [], None
        for _ in range(reps):
            t0 = time.perf_counter()
            r = pipe.process(text, "bench")
            ts.append(time.perf_counter() - t0)
        out.update({"reps": reps, "timesS": ts, "meanS": statistics.mean(ts), "medianS": statistics.median(ts),
                    "p95S": _pct(ts, 0.95), "minS": min(ts), "maxS": max(ts),
                    "stdevS": statistics.stdev(ts) if len(ts) > 1 else 0.0,
                    "charsPerSecond": len(text) / statistics.median(ts),
                    "mentions": len(r["mentions"]), "relations": len(r["relations"]), "status": r["status"],
                    "normalizedDigest": normalized_digest(r),
                    "peakRssKiB": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss})
    elif mode == "alloc":
        import tracemalloc
        tracemalloc.start()
        pipe.process(text, "bench")
        out["tracemallocPeakBytes"] = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
    elif mode == "index":
        import cProfile
        import pstats
        pr = cProfile.Profile()
        pr.enable()
        pipe.process(text, "bench")
        pr.disable()
        st = pstats.Stats(pr).stats
        total = max(v[3] for v in st.values())
        idx = sum(v[2] for (f, _, fn), v in st.items() if f.endswith("intervals.py"))
        seeds = sum(v[3] for (f, _, fn), v in st.items() if fn == "seed_occurrences")
        out.update({"profiledTotalS": total, "intervalsSelfS": idx, "seedOccurrencesCumS": seeds})
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ref", type=Path)
    ap.add_argument("--new", type=Path)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--workloads", default="DENSE_REPEAT,DENSE_VARIED,SPARSE")
    ap.add_argument("--worker", nargs=5, metavar=("IMPL", "WL", "N", "REPS", "MODE"))
    a = ap.parse_args(argv)
    if a.worker:
        impl, wl, n, reps, mode = a.worker
        print(json.dumps(worker(impl, wl, int(n), int(reps), mode)))
        return 0
    res = {"protocol": __doc__, "environment": {"python": platform.python_version(), "platform": platform.platform(),
                                                 "processor": platform.processor(), "utcStart": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())},
           "cells": []}

    def save():
        a.out.parent.mkdir(parents=True, exist_ok=True)
        a.out.write_text(json.dumps(res, indent=1))

    for wl in a.workloads.split(","):
        for n in SIZES:
            reps = 5 if n <= 100_000 else 3
            row = {"workload": wl, "chars": n}
            for label, impl in (("original", a.ref), ("corrected", a.new)):
                cell = {}
                for mode in ("time", "alloc") + (("index",) if label == "corrected" else ()):
                    p = subprocess.run([sys.executable, __file__, "--worker", str(impl.resolve()), wl, str(n),
                                        str(reps), mode], capture_output=True, text=True)
                    if p.returncode != 0:
                        cell[mode] = {"error": p.stderr[-2000:]}
                    else:
                        cell[mode] = json.loads(p.stdout.strip().splitlines()[-1])
                row[label] = cell
                res["cells"] = [c for c in res["cells"] if (c["workload"], c["chars"]) != (wl, n)] + [row]
                save()
            o, c = row["original"].get("time", {}), row["corrected"].get("time", {})
            if "medianS" in o and "medianS" in c:
                row["speedupMedian"] = o["medianS"] / c["medianS"]
                row["outputEquivalent"] = o["normalizedDigest"] == c["normalizedDigest"]
            save()
            print(json.dumps({"wl": wl, "n": n, "orig": o.get("medianS"), "new": c.get("medianS"),
                              "eq": row.get("outputEquivalent")}), flush=True)
    res["environment"]["utcEnd"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    save()
    return 0


if __name__ == "__main__":
    sys.exit(main())
