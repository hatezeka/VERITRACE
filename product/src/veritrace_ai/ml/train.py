"""Candidate training for the B01 model families (US-M18-001, US-M18-002; IF-24 "train authorized candidate").

Protocol (unchanged from B01 ``experiment.py`` / ``correct.py``; reused functions are imported, not copied):
  1. Units -> ``UnitDataset`` with B01 event-key templating (same keys as the inference path).
  2. ``chronological_split`` (train 0.60 / validation 0.15 / calibration 0.10 / test 0.15) with
     straddle purge, verified by ``verify_split``.
  3. Duplicate-content guard across splits (BS-M18-001-E): exact duplicate unit content in train and
     test HOLDS the candidate; it is reported, never silently dropped.
  4. ``FeaturePipeline.fit`` on train only; models from ``veritrace_b01.models.build`` with explicit
     parameters (no search on test).
  5. Platt calibration on the calibration split (classifiers only); threshold = max F1 on validation;
     b01-abstention-v2 margin selected on validation only (``select_margin``).
  6. The test split is opened exactly once by ``evaluate_sealed`` (experiment.py) after freeze.
A candidate is never promoted here: promotion is a separate approval (CAP-18-03 approve, SC-19).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

from veritrace_b01 import metrics as M
from veritrace_b01.calibration import PlattCalibrator
from veritrace_b01.dataset import UnitDataset
from veritrace_b01.features import FeaturePipeline
from veritrace_b01.models import build, model_score
from veritrace_b01.policy import (LOGIT_GRID, SCORE_GRID_FRACTIONS, AbstentionPolicyV2, select_margin)
from veritrace_b01.split import chronological_split
from veritrace_b01.templating import event_key

from .artifact import artifact_sha256, canonical_bytes, export_pipeline
from .engine import F02InferenceEngine, write_bundle

PROB_BAND = 0.10
MAX_OOV_SHARE = 0.5
OOV_UNCERTAIN_SHARE = 0.0
EXTRAPOLATION_MARGIN = 0.5
SEMANTICS = {
    "ISOLATION_FOREST": "UNCALIBRATED_ANOMALY_SCORE (higher = more isolated; not a probability)",
    "LOGISTIC_REGRESSION": "CALIBRATED_PROBABILITY (Platt on calibration split; cohort-specific)",
    "RANDOM_FOREST": "CALIBRATED_PROBABILITY (Platt on calibration split; cohort-specific)",
}
DEFAULT_PARAMS = {
    "ISOLATION_FOREST": {"n_estimators": 100, "max_samples": 256, "max_features": 1.0},
    "LOGISTIC_REGRESSION": {"C": 1.0, "class_weight": "balanced"},
    "RANDOM_FOREST": {"n_estimators": 200, "max_depth": 12, "min_samples_leaf": 5, "class_weight": "balanced_subsample"},
}


class CandidateHeld(RuntimeError):
    """Data guard refused the candidate input (no evaluation success is claimed)."""


def unit_content_digest(unit: dict) -> str:
    """Time-shift-invariant content digest: a replay of the same events at another time is a duplicate
    (relative offsets, component, level, exact message and node)."""
    t0 = min(float(e["time"]) for e in unit["events"])
    ev = sorted((round(float(e["time"]) - t0, 6), e["component"], e["level"], e["message"], e.get("node", ""))
                for e in unit["events"])
    return hashlib.sha256(json.dumps(ev, separators=(",", ":")).encode()).hexdigest()


def to_dataset(name: str, units: list[dict], labels: list[int]) -> UnitDataset:
    key_ix: dict[str, int] = {}
    indptr, indices, counts = [0], [], []
    t0, t1, ids, nodes = [], [], [], []
    for u in units:
        c: dict[int, int] = {}
        for e in u["events"]:
            k = event_key(e["component"], e["level"], e["message"])
            j = key_ix.setdefault(k, len(key_ix))
            c[j] = c.get(j, 0) + 1
        for j in sorted(c):
            indices.append(j)
            counts.append(c[j])
        indptr.append(len(indices))
        ts = [float(e["time"]) for e in u["events"]]
        t0.append(min(ts))
        t1.append(max(ts))
        ids.append(u["unit_id"])
        nodes.append(float(len({e.get("node") for e in u["events"] if e.get("node")})))
    keys = [None] * len(key_ix)
    for k, j in key_ix.items():
        keys[j] = k
    ds = UnitDataset(name, np.array(ids), np.array(t0), np.array(t1), np.array(indptr, dtype=np.int64),
                     np.array(indices, dtype=np.int32), np.array(counts, dtype=np.int32), keys,
                     np.array(labels, dtype=np.int8), side={"distinct_nodes": np.array(nodes)})
    ds.validate()
    return ds


@dataclass
class Candidate:
    kind: str
    bundle_dir: Path
    manifest_sha256: str
    policy_sha256: str
    decision: dict
    lineage: dict
    split_indices: dict = field(default_factory=dict)


def train_candidates(units: list[dict], labels: list[int], *, profile: str, out_dir: Path, dataset_ref: dict,
                     kinds=("ISOLATION_FOREST", "LOGISTIC_REGRESSION", "RANDOM_FOREST"),
                     params: dict | None = None, model_version: str = "0.1.0-f02-candidate") -> tuple[dict, dict]:
    """Train and freeze candidates. Returns (candidates by kind, split record incl. sealed test indices)."""
    params = {**DEFAULT_PARAMS, **(params or {})}
    ds = to_dataset(profile, units, labels)
    sp = chronological_split(ds.t_start, ds.t_end, ds.unit_ids)
    digests = np.array([unit_content_digest(u) for u in units])
    train_d = set(digests[sp.indices["train"]].tolist())
    cross = [i for i in sp.indices["test"].tolist() if digests[i] in train_d]
    split_record = {"boundaries": list(sp.boundaries), "purged": sp.purged, "counts": {k: int(len(v)) for k, v in sp.indices.items()},
                    "anomalies": {k: int(ds.labels[v].sum()) for k, v in sp.indices.items()},
                    "crossSplitDuplicateContent": len(cross), "method": "veritrace_b01.split.chronological_split"}
    if cross:
        raise CandidateHeld(f"{len(cross)} test units duplicate training content (BS-M18-001-E)")
    parts = {k: ds.subset(v) for k, v in sp.indices.items()}
    fp = FeaturePipeline().fit(parts["train"])
    X = {k: fp.transform(p) for k, p in parts.items()}
    y = {k: p.labels.astype(int) for k, p in parts.items()}
    cands: dict[str, Candidate] = {}
    for kind in kinds:
        model = build(kind, params[kind])
        model.fit(X["train"], y["train"]) if kind != "ISOLATION_FOREST" else model.fit(X["train"])
        s_val = model_score(kind, model, X["validation"])
        cal = None
        if kind != "ISOLATION_FOREST":
            cal = PlattCalibrator().fit(model_score(kind, model, X["calibration"]), y["calibration"], "calibration")
            v_val = cal.transform(s_val)
            band, space, grid = PROB_BAND, "logit", LOGIT_GRID
        else:
            v_val = s_val
            q5, q95 = np.percentile(s_val, [5, 95])
            band, space = 0.025 * float(q95 - q5), "score"
            grid = tuple(float(f * (q95 - q5)) for f in SCORE_GRID_FRACTIONS)
        thr, f1v = M.best_f1_threshold(y["validation"], v_val)
        if space == "logit":
            thr = float(min(max(thr, 1e-6), 1 - 1e-6))
        decision = {"kind": kind, "threshold": float(thr), "thresholdRule": "max F1 on validation",
                    "validationF1": f1v, "band": band, "maxOovShare": MAX_OOV_SHARE,
                    "oovUncertainShare": OOV_UNCERTAIN_SHARE, "extrapolationMargin": EXTRAPOLATION_MARGIN,
                    "scoreSemantics": SEMANTICS[kind], "calibrator": cal.to_dict() if cal else None}
        body = export_pipeline(kind, model)
        model_bytes = canonical_bytes(body)
        manifest = {"modelId": f"f02-{profile.lower()}-{kind.lower()}", "modelVersion": model_version,
                    "profile": profile, "algorithm": kind, "params": params[kind], "artifactSha256": artifact_sha256(body),
                    "trainingData": dataset_ref.get("class", "UNKNOWN"), "datasetRef": dataset_ref,
                    "split": split_record, "lineage": {"trainer": "veritrace_ai.ml.train", "b01Commit": "8002504"}}
        bdir = Path(out_dir) / kind
        msha = write_bundle(bdir, manifest, model_bytes, fp.to_json(), decision)
        # validation-only abstention margin (v2), guard states from a margin-0 probe
        probe = F02InferenceEngine.load(bdir, msha)
        if not probe.available:
            raise RuntimeError(f"bundle failed to load: {probe.unavailable_reason}")
        probe.abstention = AbstentionPolicyV2(manifest["modelId"], msha, kind, float(thr), space, 0.0)
        val_units = [units[i] for i in sp.indices["validation"]]
        states = [r["state"] for r in probe.predict_many(val_units)]
        decidable = np.isin(np.array(states), ["NORMAL", "ANOMALOUS"])
        margin, rows = select_margin(v_val, y["validation"], decidable, float(thr), space, grid)
        pol = AbstentionPolicyV2(manifest["modelId"], msha, kind, float(thr), space, float(margin),
                                 selection={"split": "validation", "grid": list(grid), "rows": rows,
                                            "heldOutDataUsed": False})
        (bdir / "policy.json").write_text(pol.to_json())
        psha = hashlib.sha256(pol.to_json().encode()).hexdigest()
        cands[kind] = Candidate(kind, bdir, msha, psha, decision, manifest)
    split_record["indices"] = {k: v.tolist() for k, v in sp.indices.items()}
    return cands, split_record
