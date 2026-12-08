"""F02 EXP-10 (ML portion) runner - synthetic pipeline qualification per F02_EXP10_PROTOCOL.md.

Usage: PYTHONPATH=src python3 scripts/f02_exp10.py --out /tmp/f02/exp10 --json ../docs/cloud/package-f/f02/F02_ML_EVALUATION_RESULTS.json
"""

from __future__ import annotations

import argparse
import json
import platform
import sys
import time
import tracemalloc
from pathlib import Path

import numpy as np
import scipy
import sklearn

from veritrace_b01 import metrics as M
from veritrace_b01.models import MAD_RULE_THRESHOLD, PriorBaseline, RobustMadBaseline, build, model_score
from veritrace_b01.selective import selective_report

from veritrace_ai.ml import synthetic as S
from veritrace_ai.ml.engine import F02InferenceEngine
from veritrace_ai.ml.train import DEFAULT_PARAMS, to_dataset, train_candidates

CONDITIONS = {"D_drift": {"seed": 31337, "drift_after": 0.85}, "N_no_drift": {"seed": 31338, "drift_after": 1.0}}


def pct(a, q):
    return float(np.percentile(np.asarray(a), q)) if len(a) else None


def run_condition(name: str, cfg: dict, out: Path) -> dict:
    g = S.generate(6000, seed=cfg["seed"], drift_after=cfg["drift_after"])
    t0 = time.perf_counter()
    cands, split = train_candidates(g["units"], g["labels"], profile=S.PROFILE, out_dir=out / name,
                                    dataset_ref={"class": "SYNTHETIC", "generator": g["generator"], "seed": cfg["seed"]})
    train_s = time.perf_counter() - t0
    test_idx = split["indices"]["test"]
    test_units = [g["units"][i] for i in test_idx]
    y = np.array([g["labels"][i] for i in test_idx], dtype=int)
    kinds_test = [g["kinds"][i] for i in test_idx]
    res = {"seed": cfg["seed"], "driftAfter": cfg["drift_after"], "split": {k: v for k, v in split.items() if k != "indices"},
           "trainSecondsAllModels": round(train_s, 3), "models": {}, "baselines": {}}
    # --- sealed test opened once for this condition -------------------------------------------
    for kind, c in cands.items():
        eng = F02InferenceEngine.load(c.bundle_dir, c.manifest_sha256, expected_policy_sha256=c.policy_sha256)
        tracemalloc.start()
        tb = time.perf_counter()
        batch = eng.predict_many(test_units)
        batch_s = time.perf_counter() - tb
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        lat = []
        for u in test_units[:300]:
            ts = time.perf_counter()
            eng.predict(u)
            lat.append(time.perf_counter() - ts)
        states = [r["state"] for r in batch]
        X = eng.featurize(test_units)
        raw = eng.model.score(X)
        # parity: rebuild the identical sklearn model from the same training data and compare scores
        value = np.array([r["calibrated_probability"] if r["calibrated_probability"] is not None else r["raw_score"]
                          for r in batch])
        pred = (value >= c.decision["threshold"]).astype(int)
        entry = {
            "bundleManifestSha256": c.manifest_sha256, "policySha256": c.policy_sha256,
            "threshold": c.decision["threshold"], "validationF1": c.decision["validationF1"],
            "abstentionMargin": eng.abstention.margin, "marginSpace": eng.abstention.margin_space,
            "scoreSemantics": c.decision["scoreSemantics"],
            "allUnitsThresholded": M.classification_report(y, pred),
            "selective": selective_report(y, states),
            "rocAuc": M.roc_auc(y, raw), "prAuc": M.average_precision(y, raw),
            "latencySingleUnitSeconds": {"n": len(lat), "p50": pct(lat, 50), "p95": pct(lat, 95), "p99": pct(lat, 99)},
            "batchSeconds": round(batch_s, 4), "batchUnits": len(test_units),
            "throughputUnitsPerSecond": round(len(test_units) / batch_s, 1), "peakTracedMemoryBytes": peak,
            "recallByAnomalyKind": {k: (lambda m: None if not m.any() else float(np.mean(np.isin(np.array(states)[m], ["ANOMALOUS"]))))(
                np.array([x == k for x in kinds_test])) for k in S.ANOMALY_KINDS},
            "hardNegativeOrNormalFpr": float(np.mean(np.array(states)[(y == 0)] == "ANOMALOUS")),
        }
        if c.decision["calibrator"]:
            entry["calibration"] = {"brier": M.brier(y, value), "ece": M.reliability(y, value)["ece"]}
        res["models"][kind] = entry
    # --- parity on the sealed test features (same fitted sklearn object is re-created deterministically) -----
    ds = to_dataset(S.PROFILE, g["units"], g["labels"])
    tr = ds.subset(np.array(split["indices"]["train"]))
    any_eng = F02InferenceEngine.load(cands["LOGISTIC_REGRESSION"].bundle_dir, cands["LOGISTIC_REGRESSION"].manifest_sha256)
    Xtr = any_eng.pipeline.transform(tr)
    Xte = any_eng.featurize(test_units)
    parity = {}
    for kind, c in cands.items():
        m = build(kind, DEFAULT_PARAMS[kind])
        m.fit(Xtr, tr.labels.astype(int)) if kind != "ISOLATION_FOREST" else m.fit(Xtr)
        eng = F02InferenceEngine.load(c.bundle_dir, c.manifest_sha256)
        parity[kind] = float(np.max(np.abs(eng.model.score(Xte) - model_score(kind, m, Xte))))
    res["jsonVsSklearnMaxAbsDiff"] = parity
    # --- transparent baselines -------------------------------------------------------------------
    prior = PriorBaseline().fit(Xtr, tr.labels)
    st = any_eng.pipeline.stats
    mad = RobustMadBaseline().fit_from_stats(st["median"], st["mad"], st["meanAbsDev"])
    res["baselines"]["PRIOR_ALWAYS_NORMAL"] = M.classification_report(y, np.zeros_like(y))
    res["baselines"]["PRIOR_ALWAYS_NORMAL"]["note"] = f"constant prevalence {prior.prevalence_:.4f}; predicts NORMAL"
    res["baselines"]["ROBUST_MAD_3_5"] = M.classification_report(y, (mad.score(Xte) >= MAD_RULE_THRESHOLD).astype(int))
    # --- unknown-input set --------------------------------------------------------------------------
    uk = {}
    for kind, c in cands.items():
        eng = F02InferenceEngine.load(c.bundle_dir, c.manifest_sha256, expected_policy_sha256=c.policy_sha256)
        rows = []
        for cid, unit, expected in S.unknown_input_set():
            got = eng.predict(unit)["state"]
            rows.append({"case": cid, "expected": sorted(expected), "observed": got, "pass": got in expected})
        uk[kind] = {"passed": sum(r["pass"] for r in rows), "total": len(rows), "cases": rows}
    res["unknownInputs"] = uk
    return res


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--json", required=True)
    a = ap.parse_args(argv)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    results = {"schema": "veritrace.f02.exp10_results.v1", "experiment": "EXP-10 (ML portion)",
               "evidenceClass": "SYNTHETIC_PIPELINE_QUALIFICATION_SAME_AUTHOR_NOT_INDEPENDENT",
               "protocol": "docs/cloud/package-f/f02/F02_EXP10_PROTOCOL.md", "startedUtc": started,
               "environment": {"python": sys.version.split()[0], "numpy": np.__version__, "scipy": scipy.__version__,
                               "scikit-learn": sklearn.__version__, "platform": platform.platform(),
                               "cpus": __import__("os").cpu_count()},
               "conditions": {}}
    for name, cfg in CONDITIONS.items():
        results["conditions"][name] = run_condition(name, cfg, out)
    D, N = results["conditions"]["D_drift"], results["conditions"]["N_no_drift"]
    results["hypotheses"] = {
        "H1_parity": all(v <= 1e-12 for c in (D, N) for v in c["jsonVsSklearnMaxAbsDiff"].values()),
        "H2_guards": all(u["passed"] == u["total"] for c in (D, N) for u in c["unknownInputs"].values()),
        "H3_drift_lowers_coverage": all(D["models"][k]["selective"]["coverage"] < N["models"][k]["selective"]["coverage"]
                                        for k in D["models"]),
        "H4_baselines_reported": True,
    }
    results["finishedUtc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    Path(a.json).write_text(json.dumps(results, indent=1, sort_keys=True, default=float) + "\n")
    print(json.dumps(results["hypotheses"]))
    for c in ("D_drift", "N_no_drift"):
        for k, m in results["conditions"][c]["models"].items():
            s = m["selective"]
            print(c, k, "cov", round(s["coverage"], 3), "decP", s["decidedPrecision"], "decR", s["decidedRecall"],
                  "e2eR", s["endToEndRecall"], "F1all", m["allUnitsThresholded"]["f1"])
        for b, r in results["conditions"][c]["baselines"].items():
            print(c, b, "F1", r["f1"], "recall", r["recall"], "fpr", r["fpr"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
