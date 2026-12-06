"""Interval estimation with explicit applicability guards.

No function here reports statistical significance. Intervals are only produced when the
caller declares the independent unit; observations sharing a unit are resampled together
(cluster bootstrap). Synthetic harness fixtures are *not* a representative sample, so
reports label harness intervals as descriptive of the fixture set only.
"""
from __future__ import annotations

import math
import random
from dataclasses import dataclass
from typing import Callable, Hashable, Sequence

from .metrics import Undefined

Z_95 = 1.959963984540054


def wilson_interval(successes: int, n: int, z: float = Z_95) -> dict:
    """Wilson score interval for a binomial proportion of independent trials."""
    if n < 0 or successes < 0 or successes > n:
        raise ValueError("invalid counts")
    if n == 0:
        return {"undefined": True, "reason": "n=0"}
    p = successes / n
    den = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return {"estimate": p, "low": max(0.0, centre - half), "high": min(1.0, centre + half), "n": n,
            "method": "Wilson score, 95%", "assumption": "independent Bernoulli trials"}


def rule_of_three_upper(n: int) -> dict:
    """Approximate 95% upper bound for a rate when 0 events were observed in n independent trials."""
    if n <= 0:
        return {"undefined": True, "reason": "n=0"}
    return {"observedEvents": 0, "n": n, "upper95": min(1.0, 3.0 / n), "method": "rule of three"}


@dataclass(frozen=True)
class BootstrapSpec:
    replicates: int
    seed: int
    confidence: float = 0.95
    min_units: int = 10


def cluster_bootstrap(units: Sequence[Hashable], values: Sequence, statistic: Callable[[list], float],
                      spec: BootstrapSpec) -> dict:
    """Percentile bootstrap that resamples whole independent units.

    ``units[i]`` is the independent-unit identifier of observation ``values[i]``.
    Refuses (returns undefined) when fewer than ``spec.min_units`` distinct units exist,
    because an interval over very few dependent clusters would be misleading.
    """
    if len(units) != len(values):
        raise ValueError("units and values lengths differ")
    groups: dict[Hashable, list] = {}
    for u, v in zip(units, values):
        groups.setdefault(u, []).append(v)
    keys = sorted(groups, key=repr)
    if len(keys) < spec.min_units:
        return {"undefined": True, "reason": f"{len(keys)} independent units < minimum {spec.min_units}"}
    rng = random.Random(spec.seed)
    point = statistic(list(values))
    reps: list[float] = []
    skipped = 0
    for _ in range(spec.replicates):
        sample: list = []
        for _k in range(len(keys)):
            sample.extend(groups[keys[rng.randrange(len(keys))]])
        val = statistic(sample)
        if isinstance(val, Undefined) or val is None or (isinstance(val, float) and math.isnan(val)):
            skipped += 1
            continue
        reps.append(val)
    if not reps:
        return {"undefined": True, "reason": "statistic undefined on every replicate"}
    reps.sort()
    alpha = (1 - spec.confidence) / 2
    lo = reps[max(0, math.floor(alpha * len(reps)))]
    hi = reps[min(len(reps) - 1, math.ceil((1 - alpha) * len(reps)) - 1)]
    return {"estimate": point, "low": lo, "high": hi, "replicates": spec.replicates, "undefinedReplicates": skipped,
            "units": len(keys), "seed": spec.seed, "method": "cluster percentile bootstrap",
            "confidence": spec.confidence}


def paired_differences(a: dict[Hashable, float], b: dict[Hashable, float]) -> dict:
    """Paired per-unit differences b - a over units present in both arms; unmatched units reported."""
    common = sorted(set(a) & set(b), key=repr)
    return {"units": len(common), "unmatchedA": len(set(a) - set(b)), "unmatchedB": len(set(b) - set(a)),
            "differences": {repr(k): b[k] - a[k] for k in common}}
