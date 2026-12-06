"""EXP-10 Machine Learning Evaluation (harness).

Machine learning only (not NLP, not LLM). Validates the evaluation machinery a formal
EXP-10 run needs, on synthetic score/label sets. No model is trained, loaded or run here.

* ``score-metrics`` (the observed outcomes are an input, because the SUT is a metric calculator, not a
  classifier): ROC-AUC, average precision (PR-AUC, step-wise), Brier, ECE and the
  confusion matrix at a fixed threshold. The oracle computes each in exact rational
  arithmetic by brute force (pair enumeration, threshold enumeration), unlike the harness
  metric module (rank sums, single pass).
* ``abstention``: decision-region reachability and decisions for the published B01
  abstention policies: v1 ``|p - t| < delta`` in probability units, and v2
  ``|logit(p) - logit(t)| < delta`` with logits clipped at p in [1e-6, 1 - 1e-6]
  (B01_ABSTENTION_CORRECTION_REPORT.md). The oracle uses the inverse transform
  (probability bounds) instead of logits.
* ``cohort``: per-cohort prevalence, recall and FPR, with undefined values when a cohort
  lacks a class (prevalence shift must not be hidden by pooling).

Published thresholds are used only as analytic inputs; no B01 model, score or holdout is
touched, and previously opened holdouts are rejected by digest.
"""
from __future__ import annotations

import math
import random
from fractions import Fraction

from .. import sealing
from ..metrics import Confusion, Undefined, average_precision, brier, expected_calibration_error, roc_auc
from ..vocab import Status
from .base import Case, Experiment, ParamSpec

P_CLIP = 1e-6
LOGIT_MAX = math.log((1 - P_CLIP) / P_CLIP)
TOL = 1e-9

# Thresholds and deltas as published in B01_ABSTENTION_CORRECTION_REPORT.md (commit 8002504)
B01_PUBLISHED = [
    {"bundle": "HDFS_v1_LOGISTIC_REGRESSION", "t": 0.9661, "v1Delta": 0.10, "v2Delta": 3.0,
     "historicalV1": {"NORMAL": True, "ANOMALOUS": False}},
    {"bundle": "HDFS_v1_RANDOM_FOREST", "t": 0.9646, "v1Delta": 0.10, "v2Delta": 4.0,
     "historicalV1": {"NORMAL": True, "ANOMALOUS": False}},
    {"bundle": "BGL_LOGISTIC_REGRESSION", "t": 0.0725, "v1Delta": 0.10, "v2Delta": 1.0,
     "historicalV1": {"NORMAL": False, "ANOMALOUS": True}},
]


def _num(x):
    return None if isinstance(x, Undefined) else float(x)


def _clip_logit(p: float) -> float:
    p = min(max(p, P_CLIP), 1 - P_CLIP)
    return math.log(p / (1 - p))


# --------------------------------------------------------------------------- reference SUT
def score_metrics(inp: dict, *, ties_as_loss=False, interpolated_ap=False, unweighted_ece=False,
                  undefined_as_zero=False, strict_threshold=False) -> dict:
    s, y = inp["scores"], [bool(v) for v in inp["outcomes"]]
    auc = roc_auc(s, y)
    if ties_as_loss and not isinstance(auc, Undefined):
        pos = [a for a, b in zip(s, y) if b]
        neg = [a for a, b in zip(s, y) if not b]
        auc = sum(1 for p in pos for n in neg if p > n) / (len(pos) * len(neg))
    if undefined_as_zero and isinstance(auc, Undefined):
        auc = 0.0
    ap = average_precision(s, y)
    if interpolated_ap and not isinstance(ap, Undefined):
        pairs = sorted(zip(s, y), key=lambda q: -q[0])
        pts, tp = [], 0
        for i, (_, lab) in enumerate(pairs, 1):
            tp += lab
            pts.append((tp / sum(y), tp / i))
        ap = sum(max(pr for rc, pr in pts if rc >= r) * (r - pr_) for (r, _), pr_ in
                 zip(pts, [0.0] + [q[0] for q in pts[:-1]]))
    ece = expected_calibration_error(s, y, inp["bins"])
    ece_v = ece["ece"]
    if unweighted_ece and not isinstance(ece_v, dict):
        gaps = [b["gap"] for b in ece["bins"] if b["count"]]
        ece_v = sum(gaps) / len(gaps)
    t = inp["threshold"]
    pred = [(v > t) if strict_threshold else (v >= t) for v in s]
    cm = Confusion.from_labels(y, pred)
    return {"rocAuc": _num(auc), "averagePrecision": _num(ap), "brier": _num(brier(s, y)),
            "ece": None if isinstance(ece_v, dict) else float(ece_v),
            "confusion": {"tp": cm.tp, "fp": cm.fp, "fn": cm.fn, "tn": cm.tn}}


def abstention(inp: dict, *, ignore_bounds=False, v1_for_v2=False) -> dict:
    t, d, pol = inp["threshold"], inp["delta"], inp["policy"]
    if pol == "v2-logit" and not v1_for_v2:
        lt = _clip_logit(t)
        reach = {"NORMAL": lt - d >= -LOGIT_MAX and (d > 0 or t > P_CLIP),
                 "ANOMALOUS": lt + d <= LOGIT_MAX}

        def decide(p):
            m = _clip_logit(p) - lt
            return "UNCERTAIN" if abs(m) < d else ("ANOMALOUS" if p >= t else "NORMAL")
    else:
        reach = {"NORMAL": t - d >= 0 and (d > 0 or t > 0), "ANOMALOUS": t + d <= 1}

        def decide(p):
            return "UNCERTAIN" if abs(p - t) < d else ("ANOMALOUS" if p >= t else "NORMAL")
    if ignore_bounds:
        reach = {"NORMAL": True, "ANOMALOUS": True}
    return {"regionsReachable": reach, "decisions": [decide(p) for p in inp["probabilities"]]}


def cohort(inp: dict, *, pooled=False) -> dict:
    t = inp["threshold"]
    groups: dict[str, list] = {}
    for u in inp["units"]:
        groups.setdefault("*" if pooled else u["cohort"], []).append(u)
    out = {}
    for name in sorted({u["cohort"] for u in inp["units"]}):
        us = groups["*" if pooled else name]
        cm = Confusion.from_labels([bool(u["positive"]) for u in us], [u["score"] >= t for u in us])
        out[name] = {"n": cm.n, "prevalence": cm.positives / cm.n, "recall": _num(cm.recall()),
                     "fpr": _num(cm.fpr())}
    return {"cohorts": out}


def _dispatch(inp, **f):
    if inp["task"] == "score-metrics":
        return score_metrics(inp, **{k: v for k, v in f.items() if k in (
            "ties_as_loss", "interpolated_ap", "unweighted_ece", "undefined_as_zero", "strict_threshold")})
    if inp["task"] == "abstention":
        return abstention(inp, **{k: v for k, v in f.items() if k in ("ignore_bounds", "v1_for_v2")})
    if inp["task"] == "cohort":
        return cohort(inp, pooled=f.get("pooled", False))
    raise ValueError(inp["task"])


def reference_sut(inp):
    return _dispatch(inp)


def fault_auc_ties_as_loss(inp):
    return _dispatch(inp, ties_as_loss=True)


def fault_ap_interpolated(inp):
    return _dispatch(inp, interpolated_ap=True)


def fault_ece_unweighted(inp):
    return _dispatch(inp, unweighted_ece=True)


def fault_undefined_as_zero(inp):
    return _dispatch(inp, undefined_as_zero=True)


def fault_threshold_strict(inp):
    return _dispatch(inp, strict_threshold=True)


def fault_reachability_ignores_bounds(inp):
    return _dispatch(inp, ignore_bounds=True)


def fault_v1_band_for_v2(inp):
    return _dispatch(inp, v1_for_v2=True)


def fault_cohort_pooled(inp):
    return _dispatch(inp, pooled=True)


# --------------------------------------------------------------------------- exact oracle
def oracle_scores(scores, labels, bins, threshold) -> dict:
    F = Fraction
    pos = [F(s) for s, y in zip(scores, labels) if y]
    neg = [F(s) for s, y in zip(scores, labels) if not y]
    auc = None
    if pos and neg:
        auc = sum((F(1) if p > n else F(1, 2) if p == n else F(0)) for p in pos for n in neg) / (len(pos) * len(neg))
    ap = None
    if pos:
        ap, prev = F(0), F(0)
        for t in sorted({F(s) for s in scores}, reverse=True):
            sel = [y for s, y in zip(scores, labels) if F(s) >= t]
            r = F(sum(sel), len(pos))
            ap += (r - prev) * F(sum(sel), len(sel))
            prev = r
    n = len(scores)
    br = sum((F(s) - (1 if y else 0)) ** 2 for s, y in zip(scores, labels)) / n if n else None
    ece = None
    if n:
        ece = F(0)
        for k in range(bins):
            lo, hi = F(k, bins), F(k + 1, bins)
            members = [(F(s), y) for s, y in zip(scores, labels)
                       if lo <= F(s) < hi or (k == bins - 1 and F(s) == 1)]
            if members:
                ece += F(len(members), n) * abs(F(sum(y for _, y in members), len(members))
                                                - sum(s for s, _ in members) / len(members))
    conf = {"tp": sum(1 for s, y in zip(scores, labels) if y and s >= threshold),
            "fp": sum(1 for s, y in zip(scores, labels) if not y and s >= threshold),
            "fn": sum(1 for s, y in zip(scores, labels) if y and s < threshold),
            "tn": sum(1 for s, y in zip(scores, labels) if not y and s < threshold)}
    f = lambda v: None if v is None else float(v)  # noqa: E731
    return {"rocAuc": f(auc), "averagePrecision": f(ap), "brier": f(br), "ece": f(ece), "confusion": conf}


def _sigmoid(x: float) -> float:
    return 1 / (1 + math.exp(-x))


def oracle_abstention(policy, t, d, probs) -> dict:
    """Inverse transform: probability bounds of the uncertainty band."""
    if policy == "v2-logit":
        lt = _clip_logit(t)
        lo_l, hi_l = lt - d, lt + d
        reach = {"NORMAL": lo_l >= -LOGIT_MAX and (d > 0 or t > P_CLIP), "ANOMALOUS": hi_l <= LOGIT_MAX}
        lo, hi = _sigmoid(lo_l), _sigmoid(hi_l)
    else:
        lo, hi = t - d, t + d
        reach = {"NORMAL": lo >= 0 and (d > 0 or t > 0), "ANOMALOUS": hi <= 1}

    def dec(p):
        pc = min(max(p, P_CLIP), 1 - P_CLIP) if policy == "v2-logit" else p
        if lo < pc < hi:
            return "UNCERTAIN"
        return "ANOMALOUS" if p >= t else "NORMAL"
    return {"regionsReachable": reach, "decisions": [dec(p) for p in probs]}


def _close(a, b) -> bool:
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(_close(a[k], b[k]) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_close(x, z) for x, z in zip(a, b))
    if isinstance(a, float) and isinstance(b, (int, float)) and not isinstance(b, bool):
        return abs(a - b) <= TOL
    return a == b


# --------------------------------------------------------------------------- generator
def _gen_scores(rng, n_sets):
    out = []
    shapes = ["random", "ties-heavy", "perfect", "inverted", "constant", "single-class", "tiny", "calibrated-ish"]
    for i in range(n_sets):
        shape = shapes[i % len(shapes)]
        n = 3 if shape == "tiny" else rng.randrange(20, 80)
        if shape == "single-class":
            labels = [1] * n
        else:
            labels = [rng.random() < 0.3 for _ in range(n)]
            labels[0], labels[1] = True, False
        labels = [int(v) for v in labels]
        if shape == "random":
            scores = [round(rng.random(), 6) for _ in range(n)]
        elif shape == "ties-heavy":
            scores = [rng.choice([0.1, 0.25, 0.5, 0.75, 0.9]) for _ in range(n)]
        elif shape == "perfect":
            scores = [round(0.6 + 0.4 * rng.random(), 6) if y else round(0.5 * rng.random(), 6) for y in labels]
        elif shape == "inverted":
            scores = [round(0.4 * rng.random(), 6) if y else round(0.6 + 0.4 * rng.random(), 6) for y in labels]
        elif shape == "constant":
            scores = [0.5] * n
        elif shape == "calibrated-ish":
            scores = [round(rng.random(), 6) for _ in range(n)]
            labels = [int(rng.random() < s) for s in scores]
            labels[0], labels[1] = 1, 0
            scores[0], scores[1] = 1.0, 0.0
        else:
            scores = [round(rng.random(), 6) for _ in range(n)]
        bins = rng.choice([5, 10, 15])
        thr = rng.choice([0.5, 0.25, 0.75, scores[rng.randrange(n)]])  # includes a threshold equal to a score
        exp = oracle_scores(scores, labels, bins, thr)
        out.append(({"task": "score-metrics", "scores": scores, "outcomes": labels, "bins": bins, "threshold": thr},
                    exp, f"scores-{shape}"))
    return out


def _gen_abstention(rng, n_random):
    rows = []
    for b in B01_PUBLISHED:
        for pol, d in (("v1-absolute", b["v1Delta"]), ("v2-logit", b["v2Delta"])):
            probs = [0.0, 1.0, b["t"], round(rng.random(), 6), round(rng.random(), 6), 0.5]
            rows.append(({"task": "abstention", "policy": pol, "threshold": b["t"], "delta": d,
                          "probabilities": probs}, oracle_abstention(pol, b["t"], d, probs),
                         f"abstention-published-{pol}"))
    for i in range(n_random):
        pol = rng.choice(["v1-absolute", "v2-logit"])
        t = round(rng.uniform(0.01, 0.99), 4)
        d = round(rng.uniform(0.01, 0.3), 3) if pol == "v1-absolute" else rng.choice([0.1, 0.5, 1, 2, 4, 8])
        probs = [round(rng.random(), 6) for _ in range(12)] + [0.0, 1.0, t]
        rows.append(({"task": "abstention", "policy": pol, "threshold": t, "delta": d, "probabilities": probs},
                     oracle_abstention(pol, t, d, probs), f"abstention-random-{pol}"))
    return rows


def _gen_cohort(rng, n_sets):
    rows = []
    for i in range(n_sets):
        units, truth = [], {}
        spec = {"source-a": (60, 0.10), "source-b": (40, 0.40), "source-c": (15, 0.0)}  # c: no positives
        if i % 2:
            spec["source-d"] = (10, 1.0)  # no negatives
        thr = 0.5
        for name, (n, prev) in spec.items():
            tp = fp = fn = tn = 0
            for _ in range(n):
                pos = rng.random() < prev if 0 < prev < 1 else prev == 1.0
                score = round(rng.random(), 6)
                units.append({"cohort": name, "positive": int(pos), "score": score})
                if pos:
                    tp += score >= thr
                    fn += score < thr
                else:
                    fp += score >= thr
                    tn += score < thr
            truth[name] = {"n": n, "prevalence": (tp + fn) / n, "recall": tp / (tp + fn) if tp + fn else None,
                           "fpr": fp / (fp + tn) if fp + tn else None}
        rng.shuffle(units)
        rows.append(({"task": "cohort", "threshold": thr, "units": units}, {"cohorts": dict(sorted(truth.items()))},
                     "cohort"))
    return rows


class Exp10(Experiment):
    id = "EXP-10"
    harness_scope = ("ML evaluation machinery: discrimination/calibration metrics, B01 abstention-policy "
                     "reachability, cohort reporting and holdout guards; no model executed")
    params = {
        "scoreSets": ParamSpec(int, 24, 8, 500, "synthetic score/label sets"),
        "abstentionRandom": ParamSpec(int, 24, 0, 500, "random abstention policy instances"),
        "cohortSets": ParamSpec(int, 4, 1, 50, "synthetic cohort sets"),
    }
    reference_sut = "veritrace_d01.experiments.exp10:reference_sut"
    faults = {
        "auc-ties-as-loss": "veritrace_d01.experiments.exp10:fault_auc_ties_as_loss",
        "ap-interpolated": "veritrace_d01.experiments.exp10:fault_ap_interpolated",
        "ece-unweighted": "veritrace_d01.experiments.exp10:fault_ece_unweighted",
        "undefined-as-zero": "veritrace_d01.experiments.exp10:fault_undefined_as_zero",
        "threshold-strict": "veritrace_d01.experiments.exp10:fault_threshold_strict",
        "reachability-ignores-bounds": "veritrace_d01.experiments.exp10:fault_reachability_ignores_bounds",
        "v1-band-for-v2": "veritrace_d01.experiments.exp10:fault_v1_band_for_v2",
        "cohort-pooled": "veritrace_d01.experiments.exp10:fault_cohort_pooled",
    }
    oracle_modules: list = []

    def definition(self) -> dict:
        return {
            "independentVariables": ["model", "drift", "prevalence (cohort)"],
            "dependentVariables": ["PR-AUC (average precision)", "ROC-AUC", "Brier", "ECE", "latency", "resources",
                                   "abstention coverage and per-class abstention"],
            "controlled": ["chronological split", "seeds", "feature access", "frozen candidate before sealed holdout"],
            "baseline": "canonical: robust counts and logistic regression",
            "metrics": ["PR-AUC", "Brier", "ECE (preregistered bin count)", "per-cohort recall/FPR",
                        "region reachability of abstention policies"],
            "failureConditions": ["harness: metric disagrees with exact oracle", "formal: preregistered effect or "
                                  "resource bound not met (none preregistered)"],
            "acceptanceThreshold": "canonical: 'Preregister effect and resource bounds' - none approved; none invented",
            "scopeLimit": "Machine learning only; NLP and LLM evaluation belong to EXP-11. Synthetic scores validate "
                          "metric code only.",
            "formalPrerequisites": ["fresh independently sealed holdout (B01 holdouts already opened)",
                                    "approved Loghub/LANL/CEIB intake", "frozen candidate and preregistration",
                                    "independent evaluation of the B01 v2 correction (PENDING)", "P38 evaluator"],
            "openDecisions": ["PD-06 and PD-07 (B01) unresolved", "OD-ML-1 ECE bin count to preregister",
                              "OD-ML-2 AP convention (step-wise used here; interpolated differs)"],
        }

    def oracle_self_check(self) -> list[dict]:
        checks = []
        o = oracle_scores([0.9, 0.8, 0.7, 0.1], [1, 0, 1, 0], 2, 0.75)
        checks.append({"vector": "hand AUC 3/4", "pass": o["rocAuc"] == 0.75})
        checks.append({"vector": "hand AP (1 + 2/3)/2", "pass": abs(o["averagePrecision"] - (1 + 2 / 3) / 2) < 1e-15})
        checks.append({"vector": "hand Brier", "pass": abs(o["brier"] - (0.01 + 0.64 + 0.09 + 0.01) / 4) < 1e-15})
        checks.append({"vector": "hand confusion at 0.75", "pass": o["confusion"] == {"tp": 1, "fp": 1, "fn": 1,
                                                                                         "tn": 1}})
        o = oracle_scores([0.5, 0.5], [1, 0], 10, 0.5)
        checks.append({"vector": "tie AUC 1/2, AP 1/2", "pass": o["rocAuc"] == 0.5 and o["averagePrecision"] == 0.5})
        checks.append({"vector": "single class: AUC undefined",
                       "pass": oracle_scores([0.2, 0.3], [1, 1], 5, 0.5)["rocAuc"] is None})
        # ECE hand: bins=2, p=[0.25,0.75], y=[0,1]: |0-0.25|/2 + |1-0.75|/2 = 0.25
        checks.append({"vector": "hand ECE", "pass": oracle_scores([0.25, 0.75], [0, 1], 2, 0.5)["ece"] == 0.25})
        for b in B01_PUBLISHED:
            r = oracle_abstention("v1-absolute", b["t"], b["v1Delta"], [])["regionsReachable"]
            checks.append({"vector": f"v1 reachability {b['bundle']} equals published D-B01-01 record",
                           "pass": r == b["historicalV1"]})
        checks.append({"vector": "logit clip constant 13.8155", "pass": abs(LOGIT_MAX - 13.8155) < 1e-4})
        return checks

    def generate(self, seed: int, params: dict) -> list[Case]:
        rng = random.Random(seed)
        rows = (_gen_scores(rng, params["scoreSets"]) + _gen_abstention(rng, params["abstentionRandom"])
                + _gen_cohort(rng, params["cohortSets"]))
        return [Case(f"EXP10-{i:04d}", inp, exp, st) for i, (inp, exp, st) in enumerate(rows)]

    def compare(self, case, output):
        return (_close(case.expected, output), f"tolerance {TOL}")

    def metrics(self, cases, results) -> dict:
        reach = []
        for c in cases:
            r = results.get(c.case_id)
            if c.stratum.startswith("abstention-published") and r and r.ok:
                reach.append({"threshold": c.input["threshold"], "policy": c.input["policy"],
                              "delta": c.input["delta"], "regionsReachable": r.output["regionsReachable"],
                              "decisionsUncertain": sum(1 for d in r.output["decisions"] if d == "UNCERTAIN")})
        return {"publishedPolicyReachability": reach,
                "note": "Analytic reachability on published thresholds; no B01 model, score or holdout was used."}

    def extra_checks(self) -> list[dict]:
        out = []
        rows = []
        for b in B01_PUBLISHED:
            v1 = abstention({"policy": "v1-absolute", "threshold": b["t"], "delta": b["v1Delta"],
                             "probabilities": []})["regionsReachable"]
            v2 = abstention({"policy": "v2-logit", "threshold": b["t"], "delta": b["v2Delta"],
                             "probabilities": []})["regionsReachable"]
            rows.append({"bundle": b["bundle"], "v1": v1, "historicalV1": b["historicalV1"], "v2": v2,
                         "agreesWithHistorical": v1 == b["historicalV1"], "v2BothReachable": all(v2.values())})
        ok = all(r["agreesWithHistorical"] and r["v2BothReachable"] for r in rows)
        out.append({"id": "d-b01-01-analytic-reproduction", "status": Status.PASS if ok else Status.FAIL,
                    "evidenceLevel": "NEWLY_EXECUTED_REFERENCE_ENGINE_CHECK",
                    "what": "Analytic region reachability of the published v1 and v2 policies for the three affected "
                            "bundles; no data and no model involved. v2 reachability is analytic only; the v2 "
                            "correction's independent evaluation remains PENDING.",
                    "rows": rows})
        rejected = []
        for digest, info in sealing.OPENED_HOLDOUTS.items():
            try:
                sealing.check_fresh(digest)
                rejected.append({"digest": digest[:16], "package": info["package"], "rejected": False})
            except sealing.SealViolation:
                rejected.append({"digest": digest[:16], "package": info["package"], "rejected": True})
        fresh_ok = sealing.check_fresh("0" * 64)["previouslyOpened"] is False
        ok = all(r["rejected"] for r in rejected) and fresh_ok
        out.append({"id": "opened-holdout-rejection", "status": Status.PASS if ok else Status.FAIL,
                    "evidenceLevel": "SYNTHETIC_HARNESS_VALIDATION", "rows": rejected, "unopenedDigestAccepted": fresh_ok,
                    "limit": "The register only knows published openings; it cannot detect unpublished reuse."})
        return out

    def historical(self) -> list[dict]:
        return [{"package": "B01", "commit": "800250447c86967e711d4b4567a7fdda19d49846",
                 "claim": "112 tests (93 + 19 abstention-v2), 28 PASS / 2 PARTIAL (B01-16, B01-26); D-B01-01 v1 "
                          "unreachable regions; v2 correction independentEvaluation PENDING; PD-06/PD-07 unresolved",
                 "evidenceLevel": "HISTORICAL_PUBLISHED_PROTOTYPE_EVIDENCE", "rerunHere": False,
                 "note": "Held-out B01 metrics are the frozen v1 record and are not re-measured here."}]
