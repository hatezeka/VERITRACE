"""Post-hoc diagnostic (no decision is changed): apply the frozen engine policy to the VALIDATION split
to show whether a defect observed on the held-out split was detectable before freezing.

Usage: python -m veritrace_b01.diagnose --dataset HDFS_v1
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np

from .dataset import UnitDataset
from .experiment import EMBARGO
from .inference import InferenceEngine
from .models import model_score
from .split import chronological_split


def run(dataset: str, data_dir: Path, runs: Path) -> dict:
    freeze = json.loads((runs / dataset / "FREEZE_RECORD.json").read_text())
    ds = UnitDataset.load(data_dir / "derived" / f"{dataset}.npz")
    sp = chronological_split(ds.t_start, ds.t_end, ds.unit_ids, embargo_seconds=EMBARGO[dataset])
    val = ds.subset(sp.indices["validation"])
    out = {"dataset": dataset, "split": "validation", "label": "POST_HOC_DIAGNOSTIC_NOT_A_SEALED_RESULT", "models": {}}
    for kind, b in freeze["bundles"].items():
        e = InferenceEngine.load(Path(b["dir"]), b["manifestSha256"])
        X = e.pipeline.transform(val)
        s = model_score(kind, e.model, X)
        st = np.array([e._decide({}, X[i], float(s[i]), False)["state"] for i in range(X.shape[0])])
        y = val.labels
        out["models"][kind] = {"stateCounts": {k: int((st == k).sum()) for k in np.unique(st)},
                               "positivesAbstained": int(((st == "UNCERTAIN") | (st == "UNSUPPORTED"))[y == 1].sum()),
                               "positives": int(y.sum())}
    (runs / dataset / "10_validation_guard_diagnostic.json").write_text(json.dumps(out, indent=1))
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", required=True, choices=["HDFS_v1", "BGL"])
    ap.add_argument("--data-dir", default="data")
    ap.add_argument("--runs", default="runs")
    a = ap.parse_args(argv)
    print(json.dumps(run(a.dataset, Path(a.data_dir), Path(a.runs)), indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
