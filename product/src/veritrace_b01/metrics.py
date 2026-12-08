"""Evaluation metrics implemented directly from their definitions (MACHINE_LEARNING_RESEARCH.md).

Conventions:
* positive class = 1 (anomaly / alert);
* a ratio with a zero denominator is undefined and returned as ``None``;
* PR-AUC is average precision: sum_n (R_n - R_{n-1}) P_n over distinct score thresholds (step
  interpolation, no trapezoid), matching the documented integration convention;
* ROC-AUC is the Mann-Whitney probability with ties counted as 1/2; undefined with one class;
* ECE uses 15 equal-width probability bins (preregistered), weighted by bin size.
Tests compare these against hand-computed values and an independent reference library.
"""

from __future__ import annotations

import numpy as np

ECE_BINS = 15


def _div(a: float, b: float):
    return None if b == 0 else a / b


def confusion(y: np.ndarray, pred: np.ndarray) -> dict[str, int]:
    y = np.asarray(y).astype(int)
    p = np.asarray(pred).astype(int)
    if y.shape != p.shape:
        raise ValueError("shape mismatch")
    return {"tp": int(((y == 1) & (p == 1)).sum()), "fp": int(((y == 0) & (p == 1)).sum()),
            "fn": int(((y == 1) & (p == 0)).sum()), "tn": int(((y == 0) & (p == 0)).sum())}


def classification_report(y: np.ndarray, pred: np.ndarray) -> dict:
    c = confusion(y, pred)
    tp, fp, fn, tn = c["tp"], c["fp"], c["fn"], c["tn"]
    n = tp + fp + fn + tn
    prec1, rec1 = _div(tp, tp + fp), _div(tp, tp + fn)
    prec0, rec0 = _div(tn, tn + fn), _div(tn, tn + fp)

    def f1(p, r):
        if p is None or r is None:
            return None
        return 0.0 if p + r == 0 else 2 * p * r / (p + r)

    f1_1, f1_0 = f1(prec1, rec1), f1(prec0, rec0)
    sup1, sup0 = tp + fn, tn + fp
    macro = None if f1_1 is None or f1_0 is None else (f1_1 + f1_0) / 2
    weighted = None if macro is None or n == 0 else (f1_1 * sup1 + f1_0 * sup0) / n
    bal = None if rec1 is None or rec0 is None else (rec1 + rec0) / 2
    return {
        "confusion": c,
        "n": n,
        "prevalence": _div(sup1, n),
        "accuracy": _div(tp + tn, n),
        "precision": prec1,
        "recall": rec1,
        "f1": f1_1,
        "fpr": _div(fp, fp + tn),
        "fnr": _div(fn, fn + tp),
        "balanced_accuracy": bal,
        "macro_f1": macro,
        "weighted_f1": weighted,
        "per_class": {
            "anomaly": {"precision": prec1, "recall": rec1, "f1": f1_1, "support": sup1},
            "normal": {"precision": prec0, "recall": rec0, "f1": f1_0, "support": sup0},
        },
    }


def roc_auc(y: np.ndarray, score: np.ndarray):
    y = np.asarray(y).astype(int)
    s = np.asarray(score, dtype=float)
    n1, n0 = int(y.sum()), int((1 - y).sum())
    if n1 == 0 or n0 == 0:
        return None
    order = np.argsort(s, kind="mergesort")
    ss = s[order]
    ranks = np.empty_like(ss)
    i = 0
    while i < ss.size:  # average ranks for ties
        j = i
        while j + 1 < ss.size and ss[j + 1] == ss[i]:
            j += 1
        ranks[i:j + 1] = (i + j) / 2 + 1
        i = j + 1
    r = np.empty_like(ranks)
    r[order] = ranks
    return float((r[y == 1].sum() - n1 * (n1 + 1) / 2) / (n1 * n0))


def average_precision(y: np.ndarray, score: np.ndarray):
    y = np.asarray(y).astype(int)
    s = np.asarray(score, dtype=float)
    P = int(y.sum())
    if P == 0:
        return None
    order = np.argsort(-s, kind="mergesort")
    ys, ss = y[order], s[order]
    tp = np.cumsum(ys)
    fp = np.cumsum(1 - ys)
    last = np.r_[np.flatnonzero(np.diff(ss) != 0), ss.size - 1]  # last index of each distinct threshold
    tp, fp = tp[last], fp[last]
    precision = tp / (tp + fp)
    recall = tp / P
    prev_recall = np.r_[0.0, recall[:-1]]
    return float(np.sum((recall - prev_recall) * precision))


def brier(y: np.ndarray, prob: np.ndarray):
    y = np.asarray(y, dtype=float)
    p = np.asarray(prob, dtype=float)
    if y.size == 0:
        return None
    return float(np.mean((p - y) ** 2))


def reliability(y: np.ndarray, prob: np.ndarray, bins: int = ECE_BINS) -> dict:
    y = np.asarray(y, dtype=float)
    p = np.asarray(prob, dtype=float)
    if np.any((p < 0) | (p > 1)):
        raise ValueError("probabilities must lie in [0, 1]")
    edges = np.linspace(0, 1, bins + 1)
    b = np.clip(np.searchsorted(edges, p, side="right") - 1, 0, bins - 1)
    rows, ece = [], 0.0
    for k in range(bins):
        m = b == k
        if not m.any():
            rows.append({"bin": k, "lo": edges[k], "hi": edges[k + 1], "n": 0, "meanProb": None, "observed": None})
            continue
        conf, acc = float(p[m].mean()), float(y[m].mean())
        ece += m.sum() / y.size * abs(conf - acc)
        rows.append({"bin": k, "lo": float(edges[k]), "hi": float(edges[k + 1]), "n": int(m.sum()),
                     "meanProb": conf, "observed": acc})
    return {"ece": float(ece) if y.size else None, "bins": rows}


def best_f1_threshold(y: np.ndarray, score: np.ndarray) -> tuple[float, float]:
    """Threshold maximizing F1 (predict positive when score >= threshold). Used on validation only."""
    y = np.asarray(y).astype(int)
    s = np.asarray(score, dtype=float)
    order = np.argsort(-s, kind="mergesort")
    ys, ss = y[order], s[order]
    tp = np.cumsum(ys)
    fp = np.cumsum(1 - ys)
    last = np.r_[np.flatnonzero(np.diff(ss) != 0), ss.size - 1]
    P = ys.sum()
    if P == 0:
        return float(ss[0]) + 1.0, 0.0
    f1 = 2 * tp[last] / (tp[last] + fp[last] + P)
    k = int(np.argmax(f1))
    return float(ss[last[k]]), float(f1[k])


def block_bootstrap(y, scores: dict[str, np.ndarray], metric, blocks: np.ndarray, reps: int = 500,
                    seed: int = 20261206, pairs: list[tuple[str, str]] = ()) -> dict:
    """Percentile intervals by resampling independent contiguous time blocks with replacement.

    ``blocks`` assigns each sample to a block id. Paired differences use the same resample for both
    models. Replicates where the metric is undefined are dropped and counted.
    """
    rng = np.random.default_rng(seed)
    ub = np.unique(blocks)
    members = [np.flatnonzero(blocks == b) for b in ub]
    out = {name: [] for name in scores}
    diffs = {f"{a}-{b}": [] for a, b in pairs}
    undefined = 0
    for _ in range(reps):
        pick = rng.integers(0, ub.size, ub.size)
        idx = np.concatenate([members[i] for i in pick])
        vals = {name: metric(y[idx], s[idx]) for name, s in scores.items()}
        if any(v is None for v in vals.values()):
            undefined += 1
            continue
        for name, v in vals.items():
            out[name].append(v)
        for a, b in pairs:
            diffs[f"{a}-{b}"].append(vals[a] - vals[b])

    def ci(v):
        return None if not v else [float(np.percentile(v, 2.5)), float(np.percentile(v, 97.5))]

    return {"reps": reps, "undefinedReps": undefined, "blocks": int(ub.size), "seed": seed,
            "intervals95": {k: ci(v) for k, v in out.items()},
            "pairedDifferences95": {k: ci(v) for k, v in diffs.items()}}
