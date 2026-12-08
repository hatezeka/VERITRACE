"""Performance and resource measurement (bounded, CPU only). Results are saved incrementally.

Measures: text-processing throughput, documents/second, single-document latency (p50/p95), batch latency,
indicator-extraction time, statistical-model inference time, scaling with document size, peak RSS and
traced Python allocation peak, model size and training time (from the CyNER manifest).

Usage: python -m veritrace_b02.bench --runs runs --reps 5
Do not run concurrently with other workloads.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import resource
import statistics
import sys
import time
import tracemalloc
from pathlib import Path

from .corpora import load_cyner
from .entities import GazetteerNER
from .indicators import extract_indicators
from .perceptron import Perceptron
from .pipeline import NLPPipeline, PipelineConfig
from .synthetic_eval import generate


def pct(v, q):
    v = sorted(v)
    k = (len(v) - 1) * q
    lo, hi = int(k), min(int(k) + 1, len(v) - 1)
    return v[lo] + (v[hi] - v[lo]) * (k - lo)


def env() -> dict:
    cpu = "unknown"
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    mem = None
    try:
        mem = int(Path("/proc/meminfo").read_text().split()[1]) * 1024
    except OSError:
        pass
    return {"python": sys.version.split()[0], "implementation": platform.python_implementation(),
            "platform": platform.platform(), "cpu": cpu, "logicalCpus": os.cpu_count(), "memTotalBytes": mem,
            "gpu": "none detected", "utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}


def timeit(fn, reps):
    out = []
    for _ in range(reps):
        t0 = time.perf_counter()
        fn()
        out.append(time.perf_counter() - t0)
    return {"reps": reps, "meanS": statistics.mean(out), "stdevS": statistics.stdev(out) if reps > 1 else 0.0,
            "minS": min(out), "p50S": pct(out, 0.5), "p95S": pct(out, 0.95), "maxS": max(out)}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=Path, default=Path("runs"))
    ap.add_argument("--data-dir", type=Path, default=Path("data"))
    ap.add_argument("--artifacts", type=Path, default=Path("artifacts"))
    ap.add_argument("--reps", type=int, default=5)
    a = ap.parse_args(argv)
    out = a.runs / "benchmark_results.json"
    res = {"environment": env(), "reps": a.reps, "notes": "wall-clock perf_counter; single process; CPU only"}

    def save():
        out.write_text(json.dumps(res, indent=1, sort_keys=True))

    gz_path = a.data_dir / "derived" / "attack_gazetteer.json"
    t0 = time.perf_counter()
    gz = GazetteerNER.from_file(gz_path)
    res["gazetteerLoadS"] = time.perf_counter() - t0
    man = json.loads((a.runs / "cyner" / "model_manifest.json").read_text())
    t0 = time.perf_counter()
    model = Perceptron.load(a.artifacts / "perceptron_ner.json", man["sha256"])
    res["model"] = {"loadS": time.perf_counter() - t0, "artifactBytes": man["bytes"], "features": man["features"],
                    "finalTrainSeconds": man["finalTrainSeconds"], "trainingPeakRssKiB": man["peakRssKiB"]}
    save()
    full = NLPPipeline(PipelineConfig(), gz, model, man["sha256"])
    det = NLPPipeline(PipelineConfig(use_statistical=False), gz, None)

    docs = [d["text"] for d in generate(200, seed=7)]
    test_s, _ = load_cyner(a.data_dir, "test")
    real = [s.text for s in test_s]
    for name, pipe in (("FULL_PIPELINE", full), ("DETERMINISTIC_ONLY", det)):
        for corpus, texts in (("SYNTHETIC_200_DOCS", docs), ("CYNER_TEST_748_SENTENCES", real)):
            chars = sum(len(t) for t in texts)
            batch = timeit(lambda: [pipe.process(t, "b") for t in texts], a.reps)
            res.setdefault("batch", {}).setdefault(name, {})[corpus] = {
                **batch, "documents": len(texts), "chars": chars,
                "docsPerSecondMean": len(texts) / batch["meanS"], "charsPerSecondMean": chars / batch["meanS"]}
            save()
        single = []
        for t in docs[:100]:
            t0 = time.perf_counter()
            pipe.process(t, "s")
            single.append(time.perf_counter() - t0)
        res.setdefault("singleDocLatency", {})[name] = {"n": len(single), "p50S": pct(single, 0.5),
                                                        "p95S": pct(single, 0.95), "maxS": max(single),
                                                        "meanChars": statistics.mean(len(t) for t in docs[:100])}
        save()
    blob = " ".join(docs)
    res["indicatorExtractionOnly"] = {**timeit(lambda: extract_indicators(blob), a.reps), "chars": len(blob)}
    save()
    scaling = []
    unit = docs[0] + " "
    for target in (1_000, 10_000, 100_000, 500_000, 1_000_000):
        text = (unit * (target // len(unit) + 1))[:target]
        r = timeit(lambda: full.process(text, "scale"), max(2, a.reps // 2))
        scaling.append({"chars": target, **r, "charsPerSecond": target / r["meanS"]})
        res["scaling"] = scaling
        save()
    tracemalloc.start()
    full.process((unit * 2000)[:1_000_000], "mem")
    cur, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    res["memory"] = {"tracemallocPeakBytes1MChars": peak,
                     "processPeakRssKiB": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}
    save()
    print(json.dumps(res, indent=1)[:4000])
    return 0


if __name__ == "__main__":
    sys.exit(main())
