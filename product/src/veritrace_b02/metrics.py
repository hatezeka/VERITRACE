"""Evaluation metrics implemented from their definitions (independent of the extraction code).

Entity matching:
* exact: identical (start, end, type);
* partial: same type and character overlap > 0, one-to-one greedy matching by overlap length (reported
  separately and never substituted for exact scores).
Micro scores pool counts; macro scores average per-type F1 over types present in gold or prediction.
Confidence intervals: percentile bootstrap over independent units (sentences or items), fixed seed.
"""
from __future__ import annotations

import random
from collections import Counter, defaultdict


def prf(tp: int, fp: int, fn: int) -> dict:
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f = 2 * p * r / (p + r) if p + r else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": p, "recall": r, "f1": f}


def match_counts(gold: list[tuple], pred: list[tuple], mode: str = "exact") -> dict[str, Counter]:
    """Per-type tp/fp/fn counts for one unit. Items are (start, end, type)."""
    c: dict[str, Counter] = defaultdict(Counter)
    if mode == "exact":
        g, p = Counter(gold), Counter(pred)
        for k in set(g) | set(p):
            t = k[2]
            m = min(g[k], p[k])
            c[t]["tp"] += m
            c[t]["fn"] += g[k] - m
            c[t]["fp"] += p[k] - m
        return c
    if mode != "partial":
        raise ValueError(mode)
    pairs = []
    for i, (gs, ge, gt) in enumerate(gold):
        for j, (ps, pe, pt) in enumerate(pred):
            ov = min(ge, pe) - max(gs, ps)
            if gt == pt and ov > 0:
                pairs.append((ov, i, j))
    pairs.sort(key=lambda x: (-x[0], x[1], x[2]))
    ug, up = set(), set()
    for ov, i, j in pairs:
        if i in ug or j in up:
            continue
        ug.add(i)
        up.add(j)
        c[gold[i][2]]["tp"] += 1
    for i, g in enumerate(gold):
        if i not in ug:
            c[g[2]]["fn"] += 1
    for j, p in enumerate(pred):
        if j not in up:
            c[p[2]]["fp"] += 1
    return c


def aggregate(units: list[dict[str, Counter]], types: list[str] | None = None) -> dict:
    tot: dict[str, Counter] = defaultdict(Counter)
    for u in units:
        for t, cnt in u.items():
            tot[t].update(cnt)
    types = sorted(types if types is not None else tot)
    per = {t: prf(tot[t]["tp"], tot[t]["fp"], tot[t]["fn"]) for t in types}
    micro = prf(sum(tot[t]["tp"] for t in types), sum(tot[t]["fp"] for t in types),
                sum(tot[t]["fn"] for t in types))
    macro_f1 = sum(per[t]["f1"] for t in types) / len(types) if types else 0.0
    return {"micro": micro, "macroF1": macro_f1, "perType": per}


def bootstrap(units: list[dict[str, Counter]], types: list[str], reps: int = 1000, seed: int = 20261206,
              alpha: float = 0.05) -> dict:
    rng = random.Random(seed)
    n = len(units)
    stats = defaultdict(list)
    if n == 0:
        return {}
    for _ in range(reps):
        sample = [units[rng.randrange(n)] for _ in range(n)]
        a = aggregate(sample, types)
        stats["microF1"].append(a["micro"]["f1"])
        stats["microP"].append(a["micro"]["precision"])
        stats["microR"].append(a["micro"]["recall"])
        stats["macroF1"].append(a["macroF1"])
        for t in types:
            stats[f"{t}.f1"].append(a["perType"][t]["f1"])
    out = {}
    for k, v in stats.items():
        v.sort()
        out[k] = [v[int(alpha / 2 * reps)], v[min(reps - 1, int((1 - alpha / 2) * reps))]]
    return {"method": "percentile bootstrap", "reps": reps, "seed": seed, "unit": None, "intervals": out}


def expected_calibration_error(conf: list[float], correct: list[bool], bins: int = 10) -> dict:
    n = len(conf)
    if n == 0:
        return {"ece": None, "n": 0}
    edges = [i / bins for i in range(bins + 1)]
    ece, table = 0.0, []
    for i in range(bins):
        idx = [k for k, c in enumerate(conf) if (edges[i] <= c < edges[i + 1]) or (i == bins - 1 and c == 1.0)]
        if not idx:
            continue
        acc = sum(correct[k] for k in idx) / len(idx)
        mc = sum(conf[k] for k in idx) / len(idx)
        ece += len(idx) / n * abs(acc - mc)
        table.append({"bin": [edges[i], edges[i + 1]], "n": len(idx), "meanConfidence": mc, "accuracy": acc})
    return {"ece": ece, "n": n, "bins": table}
