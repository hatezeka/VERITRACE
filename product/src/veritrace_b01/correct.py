"""D-B01-01 correction: validation-only development of abstention policy v2.

Data roles (explicit):
* VALIDATION   - used to reproduce D-B01-01 and to SELECT the v2 margin (preregistered rule in policy.py).
* CALIBRATION  - used earlier to fit the Platt calibrator; here only for reporting v1 vs v2 (it was NOT
                 used to select the margin), so it is a secondary, non-independent check.
* TEST         - never loaded by this module. The original held-out test splits were unsealed once in
                 the original B01 run and are not used for, or re-evaluated under, the revised policy.
Frozen model weights, thresholds and calibrators are reused unchanged from the verified bundles.

Usage: python -m veritrace_b01.correct --dataset HDFS_v1 [--policy-dir <dir>]
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np

from . import metrics as M
from .calibration import logit
from .dataset import UnitDataset
from .experiment import EMBARGO
from .inference import InferenceEngine
from .models import model_score
from .policy import (ABSTENTION_BUDGET, LOGIT_GRID, SCORE_GRID_FRACTIONS, AbstentionPolicyV2, save_policy,
                     select_margin, v1_regions_reachable)
from .selective import selective_report
from .split import chronological_split

DEV_SPLITS = ("validation", "calibration")
CURVE_LOGIT = tuple(np.round(np.arange(0, 6.01, 0.25), 2).tolist())
CURVE_SCORE_FRACTIONS = (0.0, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.2, 0.3)


def states_for(engine: InferenceEngine, X: np.ndarray, raw: np.ndarray) -> np.ndarray:
    return np.array([engine._decide({}, X[i], float(raw[i]), False)["state"] for i in range(X.shape[0])])


def run(dataset: str, data_dir: Path, runs: Path, policy_dir: Path) -> dict:
    freeze = json.loads((runs / dataset / "FREEZE_RECORD.json").read_text())
    ds = UnitDataset.load(data_dir / "derived" / f"{dataset}.npz")
    sp = chronological_split(ds.t_start, ds.t_end, ds.unit_ids, embargo_seconds=EMBARGO[dataset])
    stored = json.loads((runs / dataset / "01_split.json").read_text())
    for name in DEV_SPLITS:  # the development partitions are exactly the original ones
        got = sp.manifest(ds.unit_ids, ds.labels, ds.t_start, ds.t_end)["splits"][name]["unitIdSetSha256"]
        if got != stored["splits"][name]["unitIdSetSha256"]:
            raise RuntimeError(f"{name} split differs from the original manifest")
    parts = {k: ds.subset(sp.indices[k]) for k in DEV_SPLITS}
    out = {"dataset": dataset, "dataRoles": {"validation": "defect reproduction + margin selection",
                                             "calibration": "Platt fit (original) + v1/v2 reporting only",
                                             "test": "NOT USED (already unsealed once in the original run)"},
           "models": {}}
    for kind, b in freeze["bundles"].items():
        v1 = InferenceEngine.load(Path(b["dir"]), b["manifestSha256"])
        prob = v1.policy.calibrator is not None
        dec = json.loads((Path(b["dir"]) / "decision.json").read_text())
        res = {"v1": {"policyVersion": "b01-abstention-v1", "threshold": dec["threshold"], "band": dec["band"],
                      "bandSpace": "probability" if prob else "score",
                      "analyticReachability": v1_regions_reachable(dec["threshold"], dec["band"], prob)}}
        data = {}
        for name, part in parts.items():
            X = v1.pipeline.transform(part)
            raw = model_score(kind, v1.model, X)
            val = v1.policy.calibrator.transform(raw) if prob else raw
            data[name] = (X, raw, val, part.labels.astype(int))
        # guard-only states: margin 0 under v2 == states with no near-threshold abstention
        Xv, rawv, valv, yv = data["validation"]
        space = "logit" if prob else "score"
        spread = 0.0
        if prob:
            grid = LOGIT_GRID
        else:
            q5, q95 = np.percentile(valv, [5, 95])
            spread = float(q95 - q5)  # validation-only scale for the score-space grid
            grid = tuple(float(f * spread) for f in SCORE_GRID_FRACTIONS)
        probe = InferenceEngine(v1.manifest, v1.model, v1.pipeline, v1.policy,
                                abstention=AbstentionPolicyV2(v1.manifest["modelId"], b["manifestSha256"], kind,
                                                              dec["threshold"], space, 0.0))
        guard_states = states_for(probe, Xv, rawv)
        decidable = np.isin(guard_states, ["NORMAL", "ANOMALOUS"])
        margin, sel_rows = select_margin(valv, yv, decidable, dec["threshold"], space, grid)
        policy = AbstentionPolicyV2(
            model_id=v1.manifest["modelId"], bundle_manifest_sha256=b["manifestSha256"], kind=kind,
            threshold=dec["threshold"], margin_space=space, margin=float(margin),
            selection={"split": "validation", "rule": "largest grid margin with per-class margin-induced abstention <= budget and both regions reachable",
                       "budget": ABSTENTION_BUDGET, "grid": list(grid), "validationUnits": int(yv.size),
                       "validationAnomalies": int(yv.sum()), "heldOutDataUsed": False})
        ppath = policy_dir / f"{dataset}_{kind}.policy.json"
        psha = save_policy(policy, ppath)
        v2 = InferenceEngine.load(Path(b["dir"]), b["manifestSha256"], ppath, psha)
        if v2.abstention is None:
            raise RuntimeError(f"v2 policy failed to load: {v2.unavailable_reason}")
        res["v2"] = {"policyVersion": policy.version, "policyId": policy.policy_id, "policySha256": psha,
                     "policyFile": ppath.name, "marginSpace": space, "margin": margin,
                     "selectionTable": sel_rows}
        for name, (X, raw, val, y) in data.items():
            s1, s2 = states_for(v1, X, raw), states_for(v2, X, raw)
            res.setdefault("splits", {})[name] = {
                "v1": selective_report(y, s1), "v2": selective_report(y, s2),
                "calibration": {"brier": M.brier(y, val) if prob else None,
                                "ece15": M.reliability(y, val)["ece"] if prob else None,
                                "note": "unchanged by the policy (same model, threshold, calibrator)" if prob
                                else "Isolation Forest score is not a probability; no calibration metric"},
            }
            # risk-coverage curve over margins, through the same guard states (vectorised, then spot-checked)
            curve = []
            cg = CURVE_LOGIT if prob else tuple(float(f * spread) for f in CURVE_SCORE_FRACTIONS)
            gstates = states_for(probe, X, raw)
            base_dec = np.isin(gstates, ["NORMAL", "ANOMALOUS"])
            dist = np.abs(logit(val) - float(logit(np.array([dec["threshold"]]))[0])) if prob else np.abs(val - dec["threshold"])
            for m in cg:
                near = dist < m
                st = np.where(base_dec & near, "UNCERTAIN", gstates)
                r = selective_report(y, st)
                curve.append({"margin": m, "coverage": r["coverage"], "selectiveRisk": r["selectiveRisk"],
                              "endToEndRecall": r["endToEndRecall"], "endToEndFpr": r["endToEndFpr"],
                              "anomalyNotDecided": r["classConditionalNotDecided"]["anomaly"]})
            # consistency: the vectorised curve at the selected margin equals the engine's v2 states
            if not np.array_equal(np.where(base_dec & (dist < margin), "UNCERTAIN", gstates), s2):
                raise RuntimeError("vectorised risk-coverage path disagrees with the engine")
            res["splits"][name]["riskCoverageCurve"] = curve
        out["models"][kind] = res
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", required=True, choices=["HDFS_v1", "BGL"])
    ap.add_argument("--data-dir", default="data")
    ap.add_argument("--runs", default="runs")
    ap.add_argument("--policy-dir", default="runs/policies")
    a = ap.parse_args(argv)
    r = run(a.dataset, Path(a.data_dir), Path(a.runs), Path(a.policy_dir))
    (Path(a.runs) / a.dataset / "11_abstention_correction.json").write_text(json.dumps(r, indent=1, default=float))
    print(json.dumps({k: {"margin": v["v2"]["margin"], **{s: {p: {x: v["splits"][s][p][x] for x in ("coverage", "selectiveRisk", "endToEndRecall", "endToEndFpr")} for p in ("v1", "v2")} for s in DEV_SPLITS}} for k, v in r["models"].items()}, indent=1, default=float))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
