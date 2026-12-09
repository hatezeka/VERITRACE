#!/usr/bin/env python3
"""EXP-05 sensitivity analysis on the synthetic pilot design (P26; PRB-CL-22). Descriptive, not acceptance.

The preregistered pilot (docs/research/EXP05_SYNTHETIC_PILOT) compared one adaptive configuration (q = 0.97,
window about 30 s) with one fixed window (10 s) under one delay model. That single point cannot say whether the
lower false-confirmation rate comes from adaptivity or simply from waiting longer, nor how it depends on the drop
rate and the heavy-tail share. This analysis reruns the same Engine H boundary and the same paired seeds over a
preregistered grid:

* environments: drop probability x heavy-tail probability (3 x 3);
* policies: fixed windows 5/10/20/40 s and adaptive q = 0.90/0.95/0.97/0.98 (W in [1 s, 60 s], +0.5 s margin).

Prespecified outputs, no verdict:

1. per cell (environment x policy): mean false-confirmation rate, mean recall, latency median and p95 (pooled),
   median grace window;
2. per environment, adaptive q = 0.97 against each fixed window: paired mean false-confirmation reduction with a
   95 % paired bootstrap interval, mean recall difference, both latency p95 values;
3. per environment, a dominance check: adaptive q = 0.97 is DOMINATED if some fixed window has a mean
   false-confirmation rate no higher and a latency p95 no higher; otherwise NOT_DOMINATED.

Parameter values must not be selected for production from this analysis (directive; PD-08 remains open).

Usage: exp05_sensitivity.py prereg --out DIR  |  exp05_sensitivity.py run --out DIR [--workers N]
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import statistics
import sys
import time
from multiprocessing import Pool
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import exp05_missing_evidence as P  # noqa: E402

FIXED_MS = [5000, 10000, 20000, 40000]
QUANTILES = ["90/100", "95/100", "97/100", "98/100"]
REFERENCE = "adaptive-97/100"

SENS = {
    "experiment": "EXP-05",
    "label": "SYNTHETIC_SENSITIVITY",
    "base_preregistration_sha256": hashlib.sha256(P._canonical(P.PREREG)).hexdigest(),
    "engine": P.PREREG["engine"],
    "data": "synthetic; CEIB unavailable",
    "fixed_from_base": ["streams.items", "streams.period_ms", "streams.delay_model.base", "streams.heartbeat",
                        "streams.evaluation_tick_ms", "streams.horizon_after_last_emission_ms", "validation_history",
                        "arms.adaptive.w_min_ms", "arms.adaptive.w_max_ms", "arms.adaptive.clock_margin_ms", "seeds"],
    "grid": {"p_drop": [0.01, 0.02, 0.05], "tail_p": [0.02, 0.05, 0.10],
             "fixed_window_ms": FIXED_MS, "adaptive_quantile": QUANTILES},
    "reference_policy": REFERENCE,
    "outputs": ["cells", "reference_vs_fixed", "dominance"],
    "comparison": {"bootstrap_resamples": 2000, "bootstrap_seed": 11, "confidence": 0.95},
    "expected_degeneracy": ("When the censored share of the validation history (about p_drop) reaches 1 - q, the "
                            "adaptive quantile lands on a censored sample and W = W_max (60 s). Such cells are "
                            "reported, not excluded."),
    "use_restriction": "Descriptive only. Not acceptance evidence; not a basis for selecting production parameters.",
}


def _cfg(p_drop, tail_p, policy):
    cfg = copy.deepcopy(P.PREREG)
    cfg["streams"]["p_drop"] = p_drop
    cfg["streams"]["delay_model"]["tail"]["p"] = tail_p
    if policy.startswith("fixed-"):
        cfg["arms"]["fixed"] = {"window_ms": int(policy.split("-")[1])}
        return cfg, "fixed"
    cfg["arms"]["adaptive"] = {**cfg["arms"]["adaptive"], "quantile": policy.split("-")[1]}
    return cfg, "adaptive"


def policies():
    return [f"fixed-{w}" for w in FIXED_MS] + [f"adaptive-{q}" for q in QUANTILES]


def environments():
    return [(d, t) for d in SENS["grid"]["p_drop"] for t in SENS["grid"]["tail_p"]]


def _job(args):
    p_drop, tail_p, policy, seed = args
    cfg, arm = _cfg(p_drop, tail_p, policy)
    r = P.run_arm(seed, arm, cfg)
    return {"p_drop": p_drop, "tail_p": tail_p, "policy": policy, "seed": seed,
            **{k: r[k] for k in ("confirmed_items", "false_confirmations", "false_confirmation_rate", "recall",
                                 "scorable_dropped", "grace_window_ms", "latencies_ms")}}


def summarize(rows):
    seeds = P.PREREG["seeds"]
    by = {(r["p_drop"], r["tail_p"], r["policy"], r["seed"]): r for r in rows}
    c = SENS["comparison"]
    cells, comparisons, dominance = [], [], []
    for d, t in environments():
        stats = {}
        for pol in policies():
            rs = [by[(d, t, pol, s)] for s in seeds]
            lat = [x for r in rs for x in r["latencies_ms"]]
            rec = [r["recall"] for r in rs if r["recall"] is not None]
            stats[pol] = {"p_drop": d, "tail_p": t, "policy": pol,
                          "false_confirmation_rate_mean": statistics.fmean(r["false_confirmation_rate"] for r in rs),
                          "recall_mean": statistics.fmean(rec) if rec else None,
                          "latency_median_ms": statistics.median(lat) if lat else None,
                          "latency_p95_ms": P._p95(lat),
                          "grace_window_median_ms": statistics.median(r["grace_window_ms"] for r in rs),
                          "w_max_share": sum(r["grace_window_ms"] == 60000 for r in rs) / len(rs)
                          if pol.startswith("adaptive") else None}
            cells.append(stats[pol])
        ref = stats[REFERENCE]
        dominated_by = []
        for w in FIXED_MS:
            pol = f"fixed-{w}"
            diffs = [by[(d, t, pol, s)]["false_confirmation_rate"] - by[(d, t, REFERENCE, s)]["false_confirmation_rate"]
                     for s in seeds]
            pairs = [(by[(d, t, pol, s)]["recall"], by[(d, t, REFERENCE, s)]["recall"]) for s in seeds
                     if by[(d, t, pol, s)]["recall"] is not None and by[(d, t, REFERENCE, s)]["recall"] is not None]
            mean, lo, hi = P._paired_ci(diffs, c["bootstrap_resamples"], c["bootstrap_seed"], c["confidence"])
            comparisons.append({"p_drop": d, "tail_p": t, "fixed_window_ms": w,
                                "false_confirmation_reduction_mean": mean, "ci95": [lo, hi],
                                "recall_difference_reference_minus_fixed_mean":
                                    statistics.fmean(a - f for f, a in pairs) if pairs else None,
                                "latency_p95_fixed_ms": stats[pol]["latency_p95_ms"],
                                "latency_p95_reference_ms": ref["latency_p95_ms"]})
            fs, fl = stats[pol]["false_confirmation_rate_mean"], stats[pol]["latency_p95_ms"]
            if fs <= ref["false_confirmation_rate_mean"] and fl is not None and ref["latency_p95_ms"] is not None \
                    and fl <= ref["latency_p95_ms"]:
                dominated_by.append(w)
        dominance.append({"p_drop": d, "tail_p": t, "reference": REFERENCE,
                          "outcome": "DOMINATED" if dominated_by else "NOT_DOMINATED",
                          "dominating_fixed_windows_ms": dominated_by})
    return {"cells": cells, "reference_vs_fixed": comparisons, "dominance": dominance}


def cmd_prereg(out: Path) -> int:
    out.mkdir(parents=True, exist_ok=True)
    (out / "SENSITIVITY_PREREGISTRATION.json").write_text(json.dumps(SENS, indent=2, sort_keys=True) + "\n")
    (out / "SENSITIVITY_PREREGISTRATION.sha256").write_text(hashlib.sha256(P._canonical(SENS)).hexdigest() + "\n")
    print("preregistered", hashlib.sha256(P._canonical(SENS)).hexdigest())
    return 0


def cmd_run(out: Path, workers: int) -> int:
    reg = json.loads((out / "SENSITIVITY_PREREGISTRATION.json").read_text())
    if P._canonical(reg) != P._canonical(SENS) or hashlib.sha256(P._canonical(reg)).hexdigest() != \
            (out / "SENSITIVITY_PREREGISTRATION.sha256").read_text().strip():
        print("refusing: the analysis differs from its preregistration", file=sys.stderr)
        return 2
    started = time.time()
    jobs = [(d, t, pol, s) for d, t in environments() for pol in policies() for s in P.PREREG["seeds"]]
    with Pool(workers) as pool:
        rows = pool.map(_job, jobs, chunksize=8)
    result = {"experiment": "EXP-05", "label": "SYNTHETIC_SENSITIVITY",
              "preregistration_sha256": hashlib.sha256(P._canonical(SENS)).hexdigest(),
              "runs": len(rows), **summarize(rows), "use_restriction": SENS["use_restriction"],
              "runtime_s": round(time.time() - started, 1)}
    (out / "SENSITIVITY_RESULTS.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    with (out / "SENSITIVITY_TRACES.jsonl").open("w") as fh:
        for r in rows:
            fh.write(json.dumps({k: v for k, v in r.items() if k != "latencies_ms"}, sort_keys=True) + "\n")
    print(json.dumps(result["dominance"]))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("command", choices=("prereg", "run"))
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--workers", type=int, default=2)
    a = ap.parse_args(argv)
    return cmd_prereg(a.out) if a.command == "prereg" else cmd_run(a.out, a.workers)


if __name__ == "__main__":
    sys.exit(main())
