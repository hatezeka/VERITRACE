"""End-to-end B01 experiment for one qualified dataset.

Stages (results saved incrementally under runs/<dataset>/):
 1 split          chronological purge/embargo split + manifest
 2 features       training-only FeaturePipeline, leakage scan, cross-split duplicate analysis
 3 selection      bounded grid per family, fitted on train, scored on validation (PR-AUC)
 4 freeze         calibration on the calibration split, thresholds on validation, bundles, FREEZE_RECORD
 5 held-out       unseal test once; metrics, intervals, calibration, abstention
 6 robustness     post-freeze perturbation and shift analyses (no tuning)
 7 explain        coefficients, impurity and permutation importance (validation)

Usage: python -m veritrace_b01.experiment --dataset HDFS_v1 [--data-dir data] [--out runs]
"""

from __future__ import annotations

import argparse
import json
import platform
import sys
import time
from pathlib import Path

import numpy as np
import scipy
import sklearn
from sklearn.inspection import permutation_importance

from . import metrics as M
from .artifacts import save_bundle
from .calibration import PlattCalibrator
from .dataset import UnitDataset
from .features import FeaturePipeline
from .inference import InferenceEngine
from .leakage import single_feature_scan, vector_overlap
from .models import (MAD_RULE_THRESHOLD, SEARCH_SPACE, SEED, PriorBaseline, ResourceMonitor, RobustMadBaseline,
                     build, grid, model_score)
from .sealing import SealedTestSet, canonical_json
from .split import chronological_split

EMBARGO = {"HDFS_v1": 0.0, "BGL": 3600.0}
PROB_BAND = 0.10
MAX_OOV_SHARE = 0.5
OOV_UNCERTAIN_SHARE = 0.0
EXTRAPOLATION_MARGIN = 0.5
BOOT_BLOCKS = 50
BOOT_REPS = 500
FAMILIES = ("ISOLATION_FOREST", "LOGISTIC_REGRESSION", "RANDOM_FOREST")
SEMANTICS = {
    "ISOLATION_FOREST": "UNCALIBRATED_ANOMALY_SCORE (higher = more isolated; not a probability)",
    "LOGISTIC_REGRESSION": "CALIBRATED_PROBABILITY (Platt on calibration split; cohort-specific)",
    "RANDOM_FOREST": "CALIBRATED_PROBABILITY (Platt on calibration split; cohort-specific)",
    "ROBUST_MAD": "UNCALIBRATED_DEVIATION_SCORE (max robust z; not a probability)",
    "PRIOR": "CONSTANT_TRAINING_PREVALENCE",
}


def env_info() -> dict:
    return {"python": sys.version.split()[0], "numpy": np.__version__, "scipy": scipy.__version__,
            "scikit-learn": sklearn.__version__, "platform": platform.platform(), "cpus": __import__("os").cpu_count()}


class Recorder:
    def __init__(self, out: Path):
        self.out = out
        out.mkdir(parents=True, exist_ok=True)

    def save(self, name: str, obj) -> None:
        tmp = self.out / f"{name}.json.tmp"
        tmp.write_text(json.dumps(obj, indent=1, default=float))
        tmp.replace(self.out / f"{name}.json")

    def load(self, name: str):
        p = self.out / f"{name}.json"
        return json.loads(p.read_text()) if p.exists() else None


def time_blocks(t: np.ndarray, k: int) -> np.ndarray:
    order = np.argsort(t, kind="mergesort")
    b = np.empty(t.size, int)
    b[order] = np.minimum(np.arange(t.size) * k // max(t.size, 1), k - 1)
    return b


def ranking(y, s) -> dict:
    return {"pr_auc": M.average_precision(y, s), "roc_auc": M.roc_auc(y, s), "prevalence": float(np.mean(y))}


def run(dataset: str, data_dir: Path, out_root: Path, sizes: dict | None = None) -> dict:
    rec = Recorder(out_root / dataset)
    t_all = time.perf_counter()
    ds = UnitDataset.load(data_dir / "derived" / f"{dataset}.npz")
    if sizes and sizes.get("max_units"):
        ds = ds.subset(np.arange(min(len(ds), sizes["max_units"])))

    # 1 split -------------------------------------------------------------------------------------
    sp = chronological_split(ds.t_start, ds.t_end, ds.unit_ids, embargo_seconds=EMBARGO.get(dataset, 0.0))
    split_manifest = sp.manifest(ds.unit_ids, ds.labels, ds.t_start, ds.t_end)
    split_manifest.update(dataset=dataset, datasetDigest=ds.content_digest(), units=len(ds))
    rec.save("01_split", split_manifest)
    parts = {k: ds.subset(v) for k, v in sp.indices.items()}

    # 2 features ----------------------------------------------------------------------------------
    t0 = time.perf_counter()
    fp = FeaturePipeline().fit(parts["train"])
    fit_s = time.perf_counter() - t0
    t0 = time.perf_counter()
    X = {k: fp.transform(v) for k, v in parts.items()}
    tf_s = time.perf_counter() - t0
    y = {k: v.labels.astype(int) for k, v in parts.items()}
    names = fp.feature_names
    leak = single_feature_scan(X["train"], y["train"], names)
    overlap_val, _ = vector_overlap(X["train"], X["validation"], y["validation"], y["train"])
    overlap_test, novel_test = vector_overlap(X["train"], X["test"], y["test"], y["train"])
    mad = RobustMadBaseline().fit_from_stats(fp.stats["median"], fp.stats["mad"], fp.stats["meanAbsDev"])
    rec.save("02_features", {
        "featureCount": len(names), "vocabulary": len(fp.vocabulary), "featureNames": names,
        "featurePipelineSha256": fp.digest(), "fitSeconds": fit_s, "transformSeconds": tf_s,
        "transformUnitsPerSecond": sum(len(v) for v in parts.values()) / tf_s,
        "leakageScanTrain": leak, "trainToValidationIdenticalVectors": overlap_val,
        "trainToTestIdenticalVectors": overlap_test,
        "excludedAsFeatures": ["unit identifier (block ID / window ID)", "BGL alert-category label field",
                               "absolute timestamps", "node identifiers (BGL: only distinct count)"],
    })

    # 3 selection ---------------------------------------------------------------------------------
    sel = rec.load("03_selection") or {"candidates": []}
    done = {(c["kind"], json.dumps(c["params"], sort_keys=True)) for c in sel["candidates"]}
    fitted: dict = {}
    for kind in FAMILIES:
        for params in grid(kind):
            key = (kind, json.dumps(params, sort_keys=True))
            model = build(kind, params)
            with ResourceMonitor() as r:
                model.fit(X["train"], None if kind == "ISOLATION_FOREST" else y["train"])
            s_val = model_score(kind, model, X["validation"])
            fitted[key] = model
            if key in done:
                continue
            sel["candidates"].append({
                "kind": kind, "params": params, "trainUnits": int(X["train"].shape[0]), "features": len(names),
                "fitSeconds": r.wall_s, "cpuSeconds": r.cpu_s, "cpuUtilization": r.cpu_utilization,
                "peakRssMiB": r.peak_rss_mib, "rssBeforeMiB": r.start_rss_mib,
                "validation": ranking(y["validation"], s_val),
                "labelsUsedInFit": kind != "ISOLATION_FOREST",
            })
            rec.save("03_selection", sel)
    best = {}
    for kind in FAMILIES:
        cands = [c for c in sel["candidates"] if c["kind"] == kind]
        c = max(cands, key=lambda c: (c["validation"]["pr_auc"] or -1, -c["fitSeconds"]))
        best[kind] = c
    sel["selected"] = {k: v["params"] for k, v in best.items()}
    sel["selectionRule"] = "max validation PR-AUC per family (ties: faster fit); test split sealed"
    sel["searchSpace"] = SEARCH_SPACE
    rec.save("03_selection", sel)

    # 4 freeze ------------------------------------------------------------------------------------
    prior = PriorBaseline().fit(None, y["train"])
    frozen_models = {}
    decisions = {}
    bundles = {}
    for kind in FAMILIES:
        model = fitted[(kind, json.dumps(best[kind]["params"], sort_keys=True))]
        s_val = model_score(kind, model, X["validation"])
        cal = None
        if kind != "ISOLATION_FOREST":
            cal = PlattCalibrator().fit(model_score(kind, model, X["calibration"]), y["calibration"], "calibration")
            v_val = cal.transform(s_val)
            band = PROB_BAND
        else:
            v_val = s_val
            q5, q95 = np.percentile(s_val, [5, 95])
            band = 0.025 * float(q95 - q5)
        thr, f1v = M.best_f1_threshold(y["validation"], v_val)
        decision = {"kind": kind, "threshold": thr, "thresholdRule": "max F1 on validation", "validationF1": f1v,
                    "band": band, "maxOovShare": MAX_OOV_SHARE, "oovUncertainShare": OOV_UNCERTAIN_SHARE,
                    "extrapolationMargin": EXTRAPOLATION_MARGIN, "scoreSemantics": SEMANTICS[kind],
                    "calibrator": cal.to_dict() if cal else None}
        model_id = f"b01-{dataset.lower()}-{kind.lower()}"
        manifest = {
            "modelId": model_id, "modelVersion": "0.1.0-research", "profile": dataset, "algorithm": kind,
            "task": "unsupervised novelty scoring" if kind == "ISOLATION_FOREST" else "supervised binary classification",
            "hyperparameters": best[kind]["params"], "randomSeed": SEED,
            "datasetDigest": ds.content_digest(), "splitManifestSha256": __import__("hashlib").sha256(canonical_json(split_manifest)).hexdigest(),
            "featurePipelineSha256": fp.digest(), "featureCount": len(names), "trainUnits": int(X["train"].shape[0]),
            "software": env_info(), "intendedUse": "research reference for EXP-10 / BB-13 preparation",
            "unsupportedUse": ["production alerting", "cryptographic or authenticity decisions", "risk scoring",
                               "other log sources or profiles"],
            "redistribution": "LOCAL_ONLY: derived from CC-BY-4.0 / research-licence data; publication needs separate authorization",
        }
        bdir = rec.out / "bundles" / kind
        msha = save_bundle(bdir, model, fp.to_json(), decision, manifest)
        bundles[kind] = {"dir": str(bdir), "manifestSha256": msha}
        decisions[kind] = decision
        frozen_models[kind] = model
    q5, q95 = np.percentile(mad.score(X["validation"]), [5, 95])
    decisions["ROBUST_MAD"] = {"threshold": MAD_RULE_THRESHOLD, "thresholdRule": "predeclared, not tuned"}
    decisions["PRIOR"] = {"threshold": None, "thresholdRule": "majority class (predict normal)"}
    sealed = SealedTestSet(X["test"], y["test"], time_blocks(parts["test"].t_start, BOOT_BLOCKS), rec.out / "UNSEAL_LOG.jsonl")
    freeze = {"dataset": dataset, "frozenAt": time.time(), "models": sel["selected"], "decisions": decisions,
              "bundles": bundles, "featurePipelineSha256": fp.digest(), "testContentSha256": sealed.content_sha256,
              "testUnits": sealed.n, "prevalenceTrain": prior.prevalence_}
    freeze_path = rec.out / "FREEZE_RECORD.json"
    freeze_path.write_text(json.dumps(freeze, indent=1, default=float))

    # 5 held-out ----------------------------------------------------------------------------------
    Xt, yt, blocks = sealed.unseal(freeze_path)
    engines = {k: InferenceEngine.load(Path(b["dir"]), b["manifestSha256"]) for k, b in bundles.items()}
    for k, e in engines.items():
        if not e.available:
            raise RuntimeError(f"verified reload failed for {k}: {e.unavailable_reason}")
    raw_scores = {"PRIOR": prior.score(Xt), "ROBUST_MAD": mad.score(Xt)}
    eval_scores = dict(raw_scores)
    timings = {}
    for kind in FAMILIES:
        m = engines[kind].model  # the reloaded, verified artifact is what gets evaluated
        t0 = time.perf_counter()
        s = model_score(kind, m, Xt)
        timings[kind] = {"batchSeconds": time.perf_counter() - t0, "unitsPerSecond": Xt.shape[0] / (time.perf_counter() - t0)}
        raw_scores[kind] = s
        cal = engines[kind].policy.calibrator
        eval_scores[kind] = cal.transform(s) if cal else s
    held = {"testUnits": int(yt.size), "testPositives": int(yt.sum()), "prevalence": float(yt.mean()), "models": {}}
    for k, s in eval_scores.items():
        thr = decisions[k]["threshold"]
        pred = np.zeros_like(yt) if thr is None else (s >= thr).astype(int)
        entry = {"scoreSemantics": SEMANTICS[k], "threshold": thr, "ranking": ranking(yt, s),
                 "atThreshold": M.classification_report(yt, pred), "inferenceTiming": timings.get(k)}
        if k in ("LOGISTIC_REGRESSION", "RANDOM_FOREST"):
            rel = M.reliability(yt, s)
            rel_un = M.reliability(yt, raw_scores[k])
            entry["calibration"] = {"brierCalibrated": M.brier(yt, s), "brierUncalibrated": M.brier(yt, raw_scores[k]),
                                    "brierPrevalenceReference": M.brier(yt, np.full(yt.size, prior.prevalence_)),
                                    "eceCalibrated": rel["ece"], "eceUncalibrated": rel_un["ece"],
                                    "reliabilityCalibrated": rel["bins"], "eceBins": M.ECE_BINS}
        held["models"][k] = entry
    held["bootstrap_pr_auc"] = M.block_bootstrap(
        yt, eval_scores, M.average_precision, blocks, BOOT_REPS,
        pairs=[(k, "ROBUST_MAD") for k in FAMILIES] + [(k, "LOGISTIC_REGRESSION") for k in ("RANDOM_FOREST", "ISOLATION_FOREST")])
    # abstention / unknown-input states through the verified engine decision logic
    states = {}
    for kind in FAMILIES:
        e = engines[kind]
        res = [e._decide({}, Xt[i], float(raw_scores[kind][i]), False) for i in range(Xt.shape[0])]
        st = np.array([r["state"] for r in res])
        decided = np.isin(st, ["NORMAL", "ANOMALOUS"])
        pred = (st == "ANOMALOUS").astype(int)
        reasons = {}
        for r in res:
            for c in r["reason_codes"]:
                reasons[c] = reasons.get(c, 0) + 1
        states[kind] = {"stateCounts": {s: int((st == s).sum()) for s in np.unique(st)},
                        "abstentionRate": float(1 - decided.mean()),
                        "positivesAbstained": int(((~decided) & (yt == 1)).sum()),
                        "decidedSubset": M.classification_report(yt[decided], pred[decided]) if decided.any() else None,
                        "reasonCodeCounts": reasons}
    held["engineStates"] = states
    rec.save("05_heldout", held)

    # 6 robustness (post-freeze, descriptive) -----------------------------------------------------
    rng = np.random.default_rng(SEED)
    V = len(fp.vocabulary)

    def score_all(Xp):
        out = {"ROBUST_MAD": mad.score(Xp)}
        for kind in FAMILIES:
            s = model_score(kind, engines[kind].model, Xp)
            cal = engines[kind].policy.calibrator
            out[kind] = cal.transform(s) if cal else s
        return out

    def summary(Xp, yp):
        sc = score_all(Xp)
        res = {}
        for k, s in sc.items():
            thr = decisions[k]["threshold"]
            res[k] = {"pr_auc": M.average_precision(yp, s), "recall_at_threshold": M.classification_report(yp, (s >= thr).astype(int))["recall"],
                      "fpr_at_threshold": M.classification_report(yp, (s >= thr).astype(int))["fpr"]}
        return res

    rob = {"note": "Computed after freeze on the held-out split; no decision was revised from these results."}
    pos, neg = np.flatnonzero(yt == 1), np.flatnonzero(yt == 0)
    prev_res = {}
    for target in (0.005, 0.01, 0.05, 0.2):
        vals = {k: [] for k in ("ROBUST_MAD",) + FAMILIES}
        for _ in range(10):
            n_pos = max(1, int(round(target * neg.size / (1 - target))))
            if n_pos > pos.size:
                n_neg = int(round(pos.size * (1 - target) / target))
                idx = np.r_[pos, rng.choice(neg, n_neg, replace=False)]
            else:
                idx = np.r_[rng.choice(pos, n_pos, replace=False), neg]
            for k, s in score_all(Xt[idx]).items():
                vals[k].append(M.average_precision(yt[idx], s))
        prev_res[str(target)] = {k: {"mean": float(np.mean(v)), "min": float(np.min(v)), "max": float(np.max(v))} for k, v in vals.items()}
    rob["prevalenceShift_pr_auc"] = prev_res
    seg = time_blocks(parts["test"].t_start, 5)
    rob["temporalSegments"] = {str(b): {"units": int((seg == b).sum()), "positives": int(yt[seg == b].sum()),
                                        **{k: v["pr_auc"] for k, v in summary(Xt[seg == b], yt[seg == b]).items()}}
                               for b in range(5)}
    Xf = Xt.copy()
    Xf[:, :V] *= 2
    Xf[:, V:V + 3] *= 2
    rob["eventFrequencyDoubled"] = summary(Xf, yt)
    Xm = Xt.copy()
    drop = rng.random((Xt.shape[0], V)) < 0.2
    Xm[:, :V][drop] = 0
    rob["missingCountFeatures20pct"] = summary(Xm, yt)
    common = int(np.argmax(np.array(fp.stats["median"][:V]))) if V else 0
    for k_add in (10, 50):
        Xa = Xt.copy()
        Xa[yt == 1, common] += k_add
        Xa[yt == 1, V + 2] += k_add
        rob[f"adversarialPaddingAnomalies_{k_add}CommonEvents"] = summary(Xa, yt)
    rob["paddingEventKey"] = fp.vocabulary[common] if V else None
    nov = novel_test
    rob["novelVectorSubset"] = {"units": int(nov.sum()), "positives": int(yt[nov].sum()),
                                **(summary(Xt[nov], yt[nov]) if nov.any() and yt[nov].min() != yt[nov].max() else {"note": "single class"})}
    rob["seenVectorSubset"] = {"units": int((~nov).sum()), "positives": int(yt[~nov].sum()),
                               **(summary(Xt[~nov], yt[~nov]) if (~nov).any() and yt[~nov].min() != yt[~nov].max() else {"note": "single class"})}
    rec.save("06_robustness", rob)

    # 7 explainability (validation data; not used for selection) -----------------------------------
    ex = {}
    lr = frozen_models["LOGISTIC_REGRESSION"].named_steps["model"]
    coef = lr.coef_[0]
    order = np.argsort(-np.abs(coef))[:15]
    ex["logisticCoefficientsStandardized"] = [{"feature": names[j], "coefficient": float(coef[j])} for j in order]
    rf = frozen_models["RANDOM_FOREST"].named_steps["model"]
    imp = rf.feature_importances_
    ex["randomForestImpurityImportance"] = [{"feature": names[j], "importance": float(imp[j])} for j in np.argsort(-imp)[:15]]
    nv = X["validation"].shape[0]
    sub = rng.choice(nv, min(nv, 20000), replace=False)
    if y["validation"][sub].min() != y["validation"][sub].max():
        for kind in FAMILIES:
            m = frozen_models[kind]
            scorer = (lambda est, Xs, ys: M.average_precision(ys, -est.score_samples(Xs))) if kind == "ISOLATION_FOREST" else "average_precision"
            pi = permutation_importance(m, X["validation"][sub], y["validation"][sub], scoring=scorer, n_repeats=5,
                                        random_state=SEED, n_jobs=1)
            o = np.argsort(-pi.importances_mean)[:10]
            ex[f"permutationImportance_{kind}"] = [{"feature": names[j], "meanDrop_pr_auc": float(pi.importances_mean[j]),
                                                    "std": float(pi.importances_std[j])} for j in o]
    ex["limitations"] = ("Importances describe model reliance on correlated count features in this cohort; they are not causal "
                         "and are unstable under collinearity. Coefficients are on log1p-standardized features.")
    rec.save("07_explain", ex)

    summary_out = {"dataset": dataset, "environment": env_info(), "seconds": time.perf_counter() - t_all,
                   "bundles": bundles, "selected": sel["selected"]}
    rec.save("00_summary", summary_out)
    return summary_out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", required=True, choices=["HDFS_v1", "BGL"])
    ap.add_argument("--data-dir", default="data")
    ap.add_argument("--out", default="runs")
    a = ap.parse_args(argv)
    print(json.dumps(run(a.dataset, Path(a.data_dir), Path(a.out)), indent=1, default=float))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
