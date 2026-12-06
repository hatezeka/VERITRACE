"""Deterministic reconstruction check: rebuild the split and feature pipeline from the derived dataset,
refit each frozen configuration from scratch in a fresh process, and compare (a) the feature-pipeline
digest, (b) the split manifest digest and (c) validation scores with the stored, verified artifact.

Usage: python -m veritrace_b01.reproduce --dataset BGL
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

import numpy as np

from .dataset import UnitDataset
from .experiment import EMBARGO
from .features import FeaturePipeline
from .inference import InferenceEngine
from .models import build, model_score
from .sealing import canonical_json
from .split import chronological_split


def run(dataset: str, data_dir: Path, runs: Path) -> dict:
    freeze = json.loads((runs / dataset / "FREEZE_RECORD.json").read_text())
    ds = UnitDataset.load(data_dir / "derived" / f"{dataset}.npz")
    sp = chronological_split(ds.t_start, ds.t_end, ds.unit_ids, embargo_seconds=EMBARGO[dataset])
    man = sp.manifest(ds.unit_ids, ds.labels, ds.t_start, ds.t_end)
    man.update(dataset=dataset, datasetDigest=ds.content_digest(), units=len(ds))
    stored_split = json.loads((runs / dataset / "01_split.json").read_text())
    train, val = ds.subset(sp.indices["train"]), ds.subset(sp.indices["validation"])
    fp = FeaturePipeline().fit(train)
    Xtr, Xv = fp.transform(train), fp.transform(val)
    out = {"dataset": dataset, "datasetDigest": ds.content_digest(),
           "splitManifestIdentical": canonical_json(man) == canonical_json(stored_split),
           "featurePipelineDigestIdentical": fp.digest() == freeze["featurePipelineSha256"], "models": {}}
    for kind, params in freeze["models"].items():
        b = freeze["bundles"][kind]
        stored = InferenceEngine.load(Path(b["dir"]), b["manifestSha256"])
        m = build(kind, params).fit(Xtr, None if kind == "ISOLATION_FOREST" else train.labels)
        d = float(np.max(np.abs(model_score(kind, m, Xv) - model_score(kind, stored.model, Xv))))
        out["models"][kind] = {"maxAbsValidationScoreDifference": d, "identical": d == 0.0,
                               "storedManifestSha256": b["manifestSha256"]}
    out["allIdentical"] = out["splitManifestIdentical"] and out["featurePipelineDigestIdentical"] and all(
        v["identical"] for v in out["models"].values())
    (runs / dataset / "09_reproduction.json").write_text(json.dumps(out, indent=1))
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", required=True, choices=["HDFS_v1", "BGL"])
    ap.add_argument("--data-dir", default="data")
    ap.add_argument("--runs", default="runs")
    a = ap.parse_args(argv)
    r = run(a.dataset, Path(a.data_dir), Path(a.runs))
    print(json.dumps(r, indent=1))
    return 0 if r["allIdentical"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
