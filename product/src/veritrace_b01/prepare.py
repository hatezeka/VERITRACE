"""Parse qualified raw datasets into derived, pickle-free unit datasets.

Usage: python -m veritrace_b01.prepare --data-dir data [--max-lines N]
Raw files under data/extracted are read-only inputs; outputs go to data/derived.
"""

from __future__ import annotations

import argparse
import json
import resource
from pathlib import Path

import numpy as np

from .adapters import parse_bgl, parse_hdfs


def duplicate_report(ds) -> dict:
    sig = {}
    for i in range(len(ds)):
        a, b = ds.indptr[i], ds.indptr[i + 1]
        key = (ds.indices[a:b].tobytes(), ds.counts[a:b].tobytes())
        sig.setdefault(key, []).append(int(ds.labels[i]))
    conflicting = sum(1 for v in sig.values() if len(set(v)) > 1)
    conflicting_units = sum(len(v) for v in sig.values() if len(set(v)) > 1)
    return {"distinctCountVectors": len(sig), "units": len(ds),
            "duplicateUnitShare": round(1 - len(sig) / max(len(ds), 1), 6),
            "labelConflictingVectors": conflicting, "unitsInLabelConflictingVectors": conflicting_units}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", default="data")
    ap.add_argument("--max-lines", type=int, default=None)
    ap.add_argument("--only", choices=["HDFS_v1", "BGL"], default=None)
    a = ap.parse_args(argv)
    d = Path(a.data_dir)
    out = d / "derived"
    report = {}
    if a.only in (None, "HDFS_v1"):
        ds, st = parse_hdfs(d / "extracted/HDFS_v1/HDFS.log", d / "extracted/HDFS_v1/preprocessed/anomaly_label.csv", a.max_lines)
        st["duplicates"] = duplicate_report(ds)
        ds.save(out / "HDFS_v1.npz")
        st["digest"] = ds.content_digest()
        report["HDFS_v1"] = st
    if a.only in (None, "BGL"):
        ds, st = parse_bgl(d / "extracted/BGL/BGL.log", 300, a.max_lines)
        st["duplicates"] = duplicate_report(ds)
        ds.save(out / "BGL.npz")
        st["digest"] = ds.content_digest()
        report["BGL"] = st
    report["peakRssMiB"] = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)
    name = "PREPARATION_REPORT.json" if a.only is None else f"PREPARATION_REPORT_{a.only}.json"
    (out / name).write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
