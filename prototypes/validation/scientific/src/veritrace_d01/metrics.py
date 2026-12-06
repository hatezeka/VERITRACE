"""Metric definitions with explicit populations.

Conventions (also documented in docs/cloud/package-d/d01/D01_METRIC_DEFINITIONS.md):

* A metric whose denominator is zero is ``Undefined`` with a reason. It is never 0 or 1.
* Inputs are counts or labelled observations; every function documents numerator,
  denominator and eligible population.
* Missing values (``None``) are never silently coerced: callers must exclude or count
  them, and the exclusion is reported by ``Population``.
* Timeouts are failures of the system under test for the case. They are counted in
  ``Population.timeouts`` and, for detection metrics, scored as a *non-detection*
  (conservative) unless the experiment definition states otherwise.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Iterable, Sequence


@dataclass(frozen=True)
class Undefined:
    reason: str

    def __bool__(self) -> bool:  # an undefined metric never reads as truthy success
        return False

    def to_json(self) -> dict:
        return {"undefined": True, "reason": self.reason}


Metric = float | Undefined


def ratio(num: float, den: float, what: str) -> Metric:
    if den < 0 or num < 0:
        raise ValueError(f"{what}: negative count")
    if den == 0:
        return Undefined(f"{what}: zero denominator")
    if num > den:
        raise ValueError(f"{what}: numerator {num} exceeds denominator {den}")
    return num / den


def as_json(value: Metric | int | None):
    if isinstance(value, Undefined):
        return value.to_json()
    return value


@dataclass
class Population:
    """Accounting of the eligible population for a metric family."""

    total: int = 0
    eligible: int = 0
    excluded: dict[str, int] = field(default_factory=dict)
    missing: int = 0
    timeouts: int = 0
    errors: int = 0

    def exclude(self, reason: str, n: int = 1) -> None:
        self.excluded[reason] = self.excluded.get(reason, 0) + n

    def to_json(self) -> dict:
        return {"total": self.total, "eligible": self.eligible, "excluded": dict(sorted(self.excluded.items())),
                "missing": self.missing, "timeouts": self.timeouts, "errors": self.errors}


# --------------------------------------------------------------------------- confusion
@dataclass(frozen=True)
class Confusion:
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0

    def __post_init__(self):
        for k in ("tp", "fp", "fn", "tn"):
            v = getattr(self, k)
            if not isinstance(v, int) or v < 0:
                raise ValueError(f"confusion {k} must be a non-negative int, got {v!r}")

    @classmethod
    def from_labels(cls, truth: Sequence[bool], predicted: Sequence[bool]) -> "Confusion":
        if len(truth) != len(predicted):
            raise ValueError("truth and prediction lengths differ")
        tp = fp = fn = tn = 0
        for t, p in zip(truth, predicted):
            if t is None or p is None:
                raise ValueError("missing label: exclude it explicitly before scoring")
            if t and p:
                tp += 1
            elif p:
                fp += 1
            elif t:
                fn += 1
            else:
                tn += 1
        return cls(tp, fp, fn, tn)

    def __add__(self, other: "Confusion") -> "Confusion":
        return Confusion(self.tp + other.tp, self.fp + other.fp, self.fn + other.fn, self.tn + other.tn)

    @property
    def positives(self) -> int:
        return self.tp + self.fn

    @property
    def negatives(self) -> int:
        return self.fp + self.tn

    @property
    def n(self) -> int:
        return self.tp + self.fp + self.fn + self.tn

    def precision(self) -> Metric:
        """TP / (TP + FP); population: predicted positives."""
        return ratio(self.tp, self.tp + self.fp, "precision")

    def recall(self) -> Metric:
        """TP / (TP + FN); population: actual positives."""
        return ratio(self.tp, self.tp + self.fn, "recall")

    def fpr(self) -> Metric:
        """FP / (FP + TN); population: actual negatives."""
        return ratio(self.fp, self.fp + self.tn, "false positive rate")

    def fnr(self) -> Metric:
        return ratio(self.fn, self.tp + self.fn, "false negative rate")

    def specificity(self) -> Metric:
        return ratio(self.tn, self.fp + self.tn, "specificity")

    def accuracy(self) -> Metric:
        return ratio(self.tp + self.tn, self.n, "accuracy")

    def f1(self) -> Metric:
        """2TP / (2TP + FP + FN). Undefined when there are no positives and no predicted positives."""
        return ratio(2 * self.tp, 2 * self.tp + self.fp + self.fn, "F1")

    def to_json(self) -> dict:
        return {
            "tp": self.tp, "fp": self.fp, "fn": self.fn, "tn": self.tn,
            "precision": as_json(self.precision()), "recall": as_json(self.recall()),
            "f1": as_json(self.f1()), "fpr": as_json(self.fpr()), "accuracy": as_json(self.accuracy()),
        }


def micro_macro(per_class: dict[str, Confusion]) -> dict:
    """Micro (pooled counts) and macro (unweighted mean over classes with a defined value)."""
    pooled = Confusion()
    for c in per_class.values():
        pooled = pooled + c
    out: dict = {"micro": pooled.to_json(), "perClass": {k: v.to_json() for k, v in sorted(per_class.items())}}
    for name in ("precision", "recall", "f1"):
        vals = [getattr(c, name)() for c in per_class.values()]
        defined = [v for v in vals if not isinstance(v, Undefined)]
        out.setdefault("macro", {})[name] = (sum(defined) / len(defined)) if defined else Undefined(
            f"macro {name}: no class with a defined value").to_json()
        out["macro"][f"{name}ClassesUndefined"] = len(vals) - len(defined)
    return out


# --------------------------------------------------------------------------- ranking / scores
def _validate_scored(scores: Sequence[float], labels: Sequence[bool]) -> None:
    if len(scores) != len(labels):
        raise ValueError("scores and labels lengths differ")
    for s in scores:
        if s is None or not math.isfinite(s):
            raise ValueError("scores must be finite; exclude missing scores explicitly")


def roc_auc(scores: Sequence[float], labels: Sequence[bool]) -> Metric:
    """Probability that a random positive outranks a random negative, ties counted 1/2.

    Computed by the Mann-Whitney rank-sum with average ranks for ties.
    """
    _validate_scored(scores, labels)
    pos = sum(1 for y in labels if y)
    neg = len(labels) - pos
    if pos == 0 or neg == 0:
        return Undefined("ROC-AUC: requires both classes")
    order = sorted(range(len(scores)), key=lambda i: scores[i])
    ranks = [0.0] * len(scores)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and scores[order[j + 1]] == scores[order[i]]:
            j += 1
        avg = (i + j) / 2 + 1
        for k in range(i, j + 1):
            ranks[order[k]] = avg
        i = j + 1
    rank_sum = sum(r for r, y in zip(ranks, labels) if y)
    return (rank_sum - pos * (pos + 1) / 2) / (pos * neg)


def average_precision(scores: Sequence[float], labels: Sequence[bool]) -> Metric:
    """PR-AUC by the step-wise average-precision convention:

    AP = sum over distinct thresholds t (descending) of (R_t - R_{t-1}) * P_t,
    where all items with score >= t are predicted positive (ties enter together).
    """
    _validate_scored(scores, labels)
    pos = sum(1 for y in labels if y)
    if pos == 0:
        return Undefined("average precision: no positives")
    pairs = sorted(zip(scores, labels), key=lambda p: -p[0])
    ap = 0.0
    tp = fp = 0
    prev_recall = 0.0
    i = 0
    while i < len(pairs):
        j = i
        while j < len(pairs) and pairs[j][0] == pairs[i][0]:
            if pairs[j][1]:
                tp += 1
            else:
                fp += 1
            j += 1
        recall = tp / pos
        precision = tp / (tp + fp)
        ap += (recall - prev_recall) * precision
        prev_recall = recall
        i = j
    return ap


def brier(probabilities: Sequence[float], labels: Sequence[bool]) -> Metric:
    _validate_scored(probabilities, labels)
    if not probabilities:
        return Undefined("Brier: empty")
    for p in probabilities:
        if p < 0 or p > 1:
            raise ValueError("Brier: probabilities must lie in [0, 1]")
    return sum((p - (1.0 if y else 0.0)) ** 2 for p, y in zip(probabilities, labels)) / len(probabilities)


def expected_calibration_error(probabilities: Sequence[float], labels: Sequence[bool], bins: int) -> dict:
    """ECE with `bins` equal-width bins on [0,1]; bin k holds p in [k/B, (k+1)/B) and the last bin includes 1.

    The bin count must be preregistered by the caller. Empty bins are reported, not dropped silently.
    """
    _validate_scored(probabilities, labels)
    if bins < 1:
        raise ValueError("bins must be >= 1")
    n = len(probabilities)
    if n == 0:
        return {"ece": Undefined("ECE: empty").to_json(), "bins": []}
    acc = [[0, 0, 0.0] for _ in range(bins)]  # count, positives, sum p
    for p, y in zip(probabilities, labels):
        if p < 0 or p > 1:
            raise ValueError("ECE: probabilities must lie in [0, 1]")
        k = min(int(p * bins), bins - 1)
        acc[k][0] += 1
        acc[k][1] += 1 if y else 0
        acc[k][2] += p
    ece = 0.0
    table = []
    for k, (c, pos, sp) in enumerate(acc):
        if c:
            gap = abs(pos / c - sp / c)
            ece += c / n * gap
            table.append({"bin": k, "count": c, "observedRate": pos / c, "meanProbability": sp / c, "gap": gap})
        else:
            table.append({"bin": k, "count": 0})
    return {"ece": ece, "bins": table, "binning": f"{bins} equal-width"}


# --------------------------------------------------------------------------- selective prediction
@dataclass(frozen=True)
class SelectiveOutcome:
    """One case: did the system decide (not abstain), and was the decision correct?

    ``answerable`` is the oracle's statement that a supported answer exists.
    """

    decided: bool
    correct: bool | None
    answerable: bool = True


def selective_metrics(outcomes: Sequence[SelectiveOutcome]) -> dict:
    """Coverage = decided / all; selective risk = wrong decisions / decided;
    correct abstention = abstentions on unanswerable / unanswerable;
    false-answer rate = decisions on unanswerable / unanswerable."""
    n = len(outcomes)
    decided = [o for o in outcomes if o.decided]
    wrong = [o for o in decided if o.correct is False or not o.answerable]
    unans = [o for o in outcomes if not o.answerable]
    ans = [o for o in outcomes if o.answerable]
    for o in decided:
        if o.answerable and o.correct is None:
            raise ValueError("decided answerable case without correctness adjudication")
    return {
        "n": n,
        "coverage": as_json(ratio(len(decided), n, "coverage")),
        "selectiveRisk": as_json(ratio(len(wrong), len(decided), "selective risk")),
        "abstentionRate": as_json(ratio(n - len(decided), n, "abstention rate")),
        "correctAbstention": as_json(ratio(sum(1 for o in unans if not o.decided), len(unans), "correct abstention")),
        "falseAnswerRate": as_json(ratio(sum(1 for o in unans if o.decided), len(unans), "false-answer rate")),
        "answerableCoverage": as_json(ratio(sum(1 for o in ans if o.decided), len(ans), "answerable coverage")),
    }


# --------------------------------------------------------------------------- retrieval
def recall_at_k(ranked: Sequence[str], relevant: set[str], k: int) -> Metric:
    """|relevant ∩ top-k| / |relevant|. Queries with no relevant item are ineligible (Undefined)."""
    _check_k(k, ranked)
    if not relevant:
        return Undefined("recall@k: query has no relevant items")
    return len(relevant.intersection(ranked[:k])) / len(relevant)


def precision_at_k(ranked: Sequence[str], relevant: set[str], k: int) -> Metric:
    """|relevant ∩ top-k| / k. The denominator is k even when fewer than k items were returned
    (missing slots count as non-relevant), so short result lists are not rewarded."""
    _check_k(k, ranked)
    return len(relevant.intersection(ranked[:k])) / k


def reciprocal_rank(ranked: Sequence[str], relevant: set[str]) -> Metric:
    if not relevant:
        return Undefined("MRR: query has no relevant items")
    for i, item in enumerate(ranked, start=1):
        if item in relevant:
            return 1.0 / i
    return 0.0


def ndcg_at_k(ranked: Sequence[str], gains: dict[str, float], k: int) -> Metric:
    """nDCG@k with DCG = sum gain_i / log2(i+1) (linear gain). Undefined if the ideal DCG is 0."""
    _check_k(k, ranked)
    for g in gains.values():
        if g < 0:
            raise ValueError("gains must be non-negative")
    dcg = sum(gains.get(item, 0.0) / math.log2(i + 2) for i, item in enumerate(ranked[:k]))
    ideal = sorted(gains.values(), reverse=True)[:k]
    idcg = sum(g / math.log2(i + 2) for i, g in enumerate(ideal))
    if idcg == 0:
        return Undefined("nDCG: no positive gain")
    return dcg / idcg


def _check_k(k: int, ranked: Sequence[str]) -> None:
    if k < 1:
        raise ValueError("k must be >= 1")
    if len(set(ranked)) != len(ranked):
        raise ValueError("ranked list contains duplicates")


def mean_defined(values: Iterable[Metric]) -> dict:
    vals = list(values)
    defined = [v for v in vals if not isinstance(v, Undefined)]
    return {"mean": (sum(defined) / len(defined)) if defined else Undefined("no defined values").to_json(),
            "eligible": len(defined), "ineligible": len(vals) - len(defined)}


# --------------------------------------------------------------------------- distributions
def percentile(values: Sequence[float], q: float, method: str = "linear") -> Metric:
    """Percentile q in [0, 100].

    ``linear``: Hyndman–Fan type 7 (rank h = (n-1) q/100, linear interpolation).
    ``nearest-rank``: smallest value with at least q% of observations <= it (q>0).
    """
    if not 0 <= q <= 100:
        raise ValueError("q must be in [0, 100]")
    xs = sorted(values)
    if not xs:
        return Undefined("percentile: empty sample")
    for x in xs:
        if not math.isfinite(x):
            raise ValueError("percentile: non-finite value")
    if method == "linear":
        h = (len(xs) - 1) * q / 100
        lo = math.floor(h)
        hi = math.ceil(h)
        return xs[lo] + (h - lo) * (xs[hi] - xs[lo])
    if method == "nearest-rank":
        if q == 0:
            return xs[0]
        return xs[max(1, math.ceil(q / 100 * len(xs))) - 1]
    raise ValueError(f"unknown percentile method {method}")


def summarize(values: Sequence[float]) -> dict:
    xs = sorted(values)
    if not xs:
        return {"n": 0, "median": Undefined("empty").to_json()}
    med = percentile(xs, 50)
    mad = percentile([abs(x - med) for x in xs], 50)
    mean = sum(xs) / len(xs)
    sd = math.sqrt(sum((x - mean) ** 2 for x in xs) / (len(xs) - 1)) if len(xs) > 1 else Undefined("n<2")
    return {
        "n": len(xs), "min": xs[0], "max": xs[-1], "mean": mean, "median": med,
        "p90": percentile(xs, 90), "p95": percentile(xs, 95), "p99": percentile(xs, 99),
        "mad": mad, "stdev": as_json(sd),
        "cv": as_json(sd / mean if not isinstance(sd, Undefined) and mean else Undefined("cv undefined")),
        "percentileMethod": "Hyndman-Fan type 7 (linear)",
    }


# --------------------------------------------------------------------------- consistency
def check_reported_consistency(reported: dict, tolerance: float = 1e-9) -> list[str]:
    """Detect internally inconsistent metric combinations in a reported record.

    Recognised keys: tp, fp, fn, tn, precision, recall, f1, fpr, accuracy,
    coverage, abstentionRate, n, decided, positives, negatives.
    Returns a list of human-readable inconsistencies (empty when consistent).
    """
    issues: list[str] = []

    def close(a: float, b: float) -> bool:
        return abs(a - b) <= tolerance

    for k in ("precision", "recall", "f1", "fpr", "accuracy", "coverage", "abstentionRate"):
        v = reported.get(k)
        if isinstance(v, (int, float)) and not (0 <= v <= 1):
            issues.append(f"{k}={v} outside [0,1]")
    counts = {k: reported.get(k) for k in ("tp", "fp", "fn", "tn")}
    if all(isinstance(v, int) for v in counts.values()):
        c = Confusion(**counts)
        for name in ("precision", "recall", "f1", "fpr", "accuracy"):
            if name in reported and isinstance(reported[name], (int, float)):
                expect = getattr(c, name)()
                if isinstance(expect, Undefined):
                    issues.append(f"{name} reported as {reported[name]} but is undefined from counts ({expect.reason})")
                elif not close(expect, reported[name]):
                    issues.append(f"{name}={reported[name]} disagrees with counts ({expect})")
        for k, total in (("positives", c.positives), ("negatives", c.negatives), ("n", c.n)):
            if isinstance(reported.get(k), int) and reported[k] != total:
                issues.append(f"{k}={reported[k]} disagrees with confusion counts ({total})")
    p, r, f = reported.get("precision"), reported.get("recall"), reported.get("f1")
    if all(isinstance(x, (int, float)) for x in (p, r, f)):
        expect = 0.0 if p + r == 0 else 2 * p * r / (p + r)
        if not close(expect, f) and abs(expect - f) > 1e-6:
            issues.append(f"f1={f} is not the harmonic mean of precision={p} and recall={r} ({expect})")
        if f > max(p, r) + tolerance:
            issues.append("f1 exceeds both precision and recall")
    cov, ab = reported.get("coverage"), reported.get("abstentionRate")
    if isinstance(cov, (int, float)) and isinstance(ab, (int, float)) and not close(cov + ab, 1.0):
        issues.append(f"coverage {cov} + abstentionRate {ab} != 1")
    if isinstance(reported.get("decided"), int) and isinstance(reported.get("n"), int) and reported["decided"] > reported["n"]:
        issues.append("decided exceeds n")
    return issues


def fraction_record(numerator: int, denominator: int, label: str) -> dict:
    """A reported 'k/n' finding preserved as counts plus the derived ratio."""
    return {"label": label, "numerator": numerator, "denominator": denominator,
            "value": as_json(ratio(numerator, denominator, label))}
