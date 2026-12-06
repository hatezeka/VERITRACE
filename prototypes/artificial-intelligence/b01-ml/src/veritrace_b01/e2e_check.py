"""End-to-end parity: raw log lines -> InferenceEngine must reproduce the evaluated scores exactly.

For a seeded sample of held-out units, the raw events are re-read from the original log, wrapped in the
``veritrace.b01.unit.v1`` input contract, scored by the engine loaded from the verified bundle, and
compared with the score computed in the experiment path (derived dataset -> FeaturePipeline.transform).
This verifies that inference uses the exact fitted preprocessing. Runs after the experiment.

Usage: python -m veritrace_b01.e2e_check --dataset BGL [--n 200]
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np

from .adapters import HDFS_LINE, _hdfs_ts
from .dataset import UnitDataset
from .inference import InferenceEngine, unit_from_lines
from .models import model_score
from .split import chronological_split
from .templating import block_ids
from .experiment import EMBARGO


def collect_hdfs(log: Path, wanted: set[str]) -> dict[str, list]:
    ev: dict[str, list] = {b: [] for b in wanted}
    with log.open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            m = HDFS_LINE.match(line.rstrip("\n"))
            if not m:
                continue
            date, hms, _pid, level, comp, msg = m.groups()
            for b in block_ids(msg):
                if b in ev:
                    ev[b].append({"time": _hdfs_ts(date, hms), "component": comp, "level": level, "message": msg})
    return ev


def collect_bgl(log: Path, wanted: set[str], window: int) -> dict[str, list]:
    ev: dict[str, list] = {w: [] for w in wanted}
    with log.open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            parts = line.rstrip("\n").split(" ", 9)
            if len(parts) < 9 or not parts[1].isdigit():
                continue
            w = f"w{int(float(parts[1]) // window)}"
            if w in ev:  # label tag parts[0] deliberately not copied into the unit
                ev[w].append({"time": float(parts[1]), "component": parts[7], "level": parts[8],
                              "message": parts[9] if len(parts) > 9 else "", "node": parts[3]})
    return ev


def run(dataset: str, data_dir: Path, runs: Path, n: int) -> dict:
    ds = UnitDataset.load(data_dir / "derived" / f"{dataset}.npz")
    sp = chronological_split(ds.t_start, ds.t_end, ds.unit_ids, embargo_seconds=EMBARGO[dataset])
    rng = np.random.default_rng(7)
    test_idx = sp.indices["test"]
    pos = test_idx[ds.labels[test_idx] == 1]
    neg = test_idx[ds.labels[test_idx] == 0]
    pick = np.r_[rng.choice(pos, min(pos.size, n // 2), replace=False), rng.choice(neg, min(neg.size, n - n // 2), replace=False)]
    sub = ds.subset(np.sort(pick))
    ids = set(sub.unit_ids.tolist())
    if dataset == "HDFS_v1":
        raw = collect_hdfs(data_dir / "extracted/HDFS_v1/HDFS.log", ids)
    else:
        raw = collect_bgl(data_dir / "extracted/BGL/BGL.log", ids, int(ds.meta["windowSeconds"]))
    freeze = json.loads((runs / dataset / "FREEZE_RECORD.json").read_text())
    report = {"dataset": dataset, "units": len(sub), "positives": int(sub.labels.sum()), "models": {}}
    units = [unit_from_lines(dataset, raw[u], unit_id=u) for u in sub.unit_ids.tolist()]
    for kind, b in freeze["bundles"].items():
        eng = InferenceEngine.load(Path(b["dir"]), b["manifestSha256"])
        expected = model_score(kind, eng.model, eng.pipeline.transform(sub))
        got = np.array([r["raw_score"] for r in eng.predict_many(units)])
        diff = float(np.max(np.abs(got - expected)))
        report["models"][kind] = {"maxAbsScoreDifference": diff, "identical": bool(diff <= 1e-12)}
    report["allIdentical"] = all(v["identical"] for v in report["models"].values())
    (runs / dataset / "08_e2e_parity.json").write_text(json.dumps(report, indent=1))
    return report


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", required=True, choices=["HDFS_v1", "BGL"])
    ap.add_argument("--data-dir", default="data")
    ap.add_argument("--runs", default="runs")
    ap.add_argument("--n", type=int, default=200)
    a = ap.parse_args(argv)
    r = run(a.dataset, Path(a.data_dir), Path(a.runs), a.n)
    print(json.dumps(r, indent=1))
    return 0 if r["allIdentical"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
