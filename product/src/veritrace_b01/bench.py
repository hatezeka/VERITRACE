"""Bounded standalone performance measurements (run after the experiment).

Measures, for one dataset: event-key templating throughput, feature-extraction throughput, re-fit time
and peak RSS of each selected model (repetitions), single-unit engine latency (median/p95), engine batch
throughput, model-only batch scoring at increasing volumes, and artifact sizes. Results describe this
standalone prototype on this host only; they are not projections for the integrated system.

Usage: python -m veritrace_b01.bench --dataset BGL [--section all|infer]
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import numpy as np

from .dataset import UnitDataset
from .experiment import EMBARGO, env_info
from .features import FeaturePipeline
from .inference import InferenceEngine, unit_from_lines
from .models import ResourceMonitor, build, model_score
from .split import chronological_split
from .templating import event_key


def pct(v, q):
    return float(np.percentile(np.asarray(v), q))


def raw_sample_units(dataset: str, data_dir: Path, n_lines: int) -> list[dict]:
    """Build engine inputs from the first n_lines of the raw log (real records, no labels)."""
    from .e2e_check import HDFS_LINE, _hdfs_ts, block_ids
    units: dict[str, list] = {}
    if dataset == "HDFS_v1":
        with (data_dir / "extracted/HDFS_v1/HDFS.log").open() as fh:
            for i, line in enumerate(fh):
                if i >= n_lines:
                    break
                m = HDFS_LINE.match(line.rstrip("\n"))
                if m:
                    d, h, _p, lvl, comp, msg = m.groups()
                    for b in block_ids(msg):
                        units.setdefault(b, []).append({"time": _hdfs_ts(d, h), "component": comp, "level": lvl, "message": msg})
    else:
        with (data_dir / "extracted/BGL/BGL.log").open() as fh:
            for i, line in enumerate(fh):
                if i >= n_lines:
                    break
                p = line.rstrip("\n").split(" ", 9)
                units.setdefault(f"w{int(float(p[1]) // 300)}", []).append(
                    {"time": float(p[1]), "component": p[7], "level": p[8], "message": p[9] if len(p) > 9 else "", "node": p[3]})
    return [unit_from_lines(dataset, ev, unit_id=u) for u, ev in units.items()]


def run(dataset: str, data_dir: Path, runs: Path, section: str) -> dict:
    out = {"dataset": dataset, "environment": env_info(), "note": "standalone prototype measurements on this host only"}
    freeze = json.loads((runs / dataset / "FREEZE_RECORD.json").read_text())
    ds = UnitDataset.load(data_dir / "derived" / f"{dataset}.npz")
    sp = chronological_split(ds.t_start, ds.t_end, ds.unit_ids, embargo_seconds=EMBARGO[dataset])
    train = ds.subset(sp.indices["train"])
    test = ds.subset(sp.indices["test"])
    if section == "all":
        # templating throughput on real lines
        log = data_dir / ("extracted/HDFS_v1/HDFS.log" if dataset == "HDFS_v1" else "extracted/BGL/BGL.log")
        with log.open() as fh:
            lines = [next(fh) for _ in range(200_000)]
        t0 = time.perf_counter()
        for ln in lines:
            event_key("c", "INFO", ln)
        out["templatingLinesPerSecond"] = 200_000 / (time.perf_counter() - t0)
        fp = FeaturePipeline().fit(train)
        reps = []
        for _ in range(5):
            t0 = time.perf_counter()
            fp.transform(test)
            reps.append(time.perf_counter() - t0)
        out["featureExtraction"] = {"units": len(test), "repetitions": 5, "medianSeconds": float(np.median(reps)),
                                    "unitsPerSecond": len(test) / float(np.median(reps))}
        Xtr = fp.transform(train)
        fits = {}
        for kind, params in freeze["models"].items():
            n_rep = 3
            rs = []
            for _ in range(n_rep):
                with ResourceMonitor() as r:
                    build(kind, params).fit(Xtr, None if kind == "ISOLATION_FOREST" else train.labels)
                rs.append(r)
            fits[kind] = {"repetitions": n_rep, "trainUnits": int(Xtr.shape[0]), "features": int(Xtr.shape[1]),
                          "fitSecondsMedian": float(np.median([r.wall_s for r in rs])),
                          "fitSecondsAll": [r.wall_s for r in rs],
                          "cpuUtilizationMedian": float(np.median([r.cpu_utilization for r in rs])),
                          "peakRssMiBMax": max(r.peak_rss_mib for r in rs), "rssBeforeMiB": rs[0].start_rss_mib}
        out["training"] = fits
    # inference -----------------------------------------------------------------------------------
    units = raw_sample_units(dataset, data_dir, 300_000)
    inf = {"engineInputUnits": len(units), "models": {}}
    for kind, b in freeze["bundles"].items():
        with ResourceMonitor() as r_load:
            eng = InferenceEngine.load(Path(b["dir"]), b["manifestSha256"])
        lat = []
        for u in units[:1000]:
            t0 = time.perf_counter()
            eng.predict(u)
            lat.append(time.perf_counter() - t0)
        with ResourceMonitor() as r_b:
            eng.predict_many(units)
        X = eng.pipeline.transform(test)
        scaling = []
        for n in (1_000, 10_000, 100_000):
            Xn = X[np.arange(n) % X.shape[0]]
            with ResourceMonitor() as r_s:
                model_score(kind, eng.model, Xn)
            scaling.append({"rows": n, "seconds": r_s.wall_s, "rowsPerSecond": n / r_s.wall_s, "peakRssMiB": r_s.peak_rss_mib})
        files = json.loads((Path(b["dir"]) / "manifest.json").read_text())["files"]
        inf["models"][kind] = {
            "loadVerifySeconds": r_load.wall_s,
            "singleUnitLatencyMs": {"n": len(lat), "median": pct(lat, 50) * 1e3, "p95": pct(lat, 95) * 1e3, "max": max(lat) * 1e3},
            "engineBatch": {"units": len(units), "seconds": r_b.wall_s, "unitsPerSecond": len(units) / r_b.wall_s,
                            "peakRssMiB": r_b.peak_rss_mib},
            "modelOnlyScalingSingleThreadedCaller": scaling,
            "artifactBytes": {k: v["bytes"] for k, v in files.items()},
        }
    out["inference"] = inf
    name = "BENCHMARK" if section == "all" else "BENCHMARK_INFER"
    (runs / dataset / f"{name}.json").write_text(json.dumps(out, indent=1))
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", required=True, choices=["HDFS_v1", "BGL"])
    ap.add_argument("--data-dir", default="data")
    ap.add_argument("--runs", default="runs")
    ap.add_argument("--section", default="all", choices=["all", "infer"])
    a = ap.parse_args(argv)
    print(json.dumps(run(a.dataset, Path(a.data_dir), Path(a.runs), a.section), indent=1)[:4000])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
