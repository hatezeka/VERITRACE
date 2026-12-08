"""Leakage-resistant chronological splitting with purging and embargo.

Units are ordered by observed start time (ties broken by unit identifier). Period boundaries b_1..b_{K-1}
are the start times at the cumulative fractions. A unit is assigned to the period containing its start.
Then:

* PURGE: a unit in period k < K whose observed end time t_end >= b_k is excluded, because its events
  overlap the next period (prevents overlapping temporal windows / future information in training).
* EMBARGO: a unit in period k > 0 whose start lies in [b_{k-1}, b_{k-1} + embargo) is excluded.

After both rules, max(t_end) of each split is strictly earlier than min(t_start) of the next split, and
every unit identifier (the grouping key: HDFS block, BGL window) belongs to at most one split.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

import numpy as np

SPLIT_NAMES = ("train", "validation", "calibration", "test")
DEFAULT_FRACTIONS = (0.60, 0.15, 0.10, 0.15)


class SplitIntegrityError(AssertionError):
    pass


@dataclass(frozen=True)
class SplitResult:
    indices: dict[str, np.ndarray]
    boundaries: tuple[float, ...]
    purged: int
    embargoed: int
    embargo_seconds: float

    def manifest(self, unit_ids: np.ndarray, labels: np.ndarray, t_start: np.ndarray, t_end: np.ndarray) -> dict:
        out = {"boundaries": list(self.boundaries), "purged": self.purged, "embargoed": self.embargoed,
               "embargoSeconds": self.embargo_seconds, "splits": {}}
        for name, idx in self.indices.items():
            ids = sorted(unit_ids[idx].tolist())
            y = labels[idx]
            out["splits"][name] = {
                "count": int(idx.size),
                "positives": int(y.sum()),
                "negatives": int(idx.size - y.sum()),
                "prevalence": round(float(y.mean()), 6) if idx.size else None,
                "tStartMin": float(t_start[idx].min()) if idx.size else None,
                "tEndMax": float(t_end[idx].max()) if idx.size else None,
                "unitIdSetSha256": hashlib.sha256("\n".join(ids).encode()).hexdigest(),
            }
        return out


def chronological_split(
    t_start: np.ndarray,
    t_end: np.ndarray,
    unit_ids: np.ndarray,
    fractions: tuple[float, ...] = DEFAULT_FRACTIONS,
    embargo_seconds: float = 0.0,
    names: tuple[str, ...] = SPLIT_NAMES,
) -> SplitResult:
    if len(fractions) != len(names) or abs(sum(fractions) - 1.0) > 1e-9 or min(fractions) <= 0:
        raise ValueError("fractions must be positive, one per split, and sum to 1")
    n = t_start.shape[0]
    if n < len(names):
        raise ValueError("too few units to split")
    order = np.lexsort((unit_ids, t_start))
    cuts = np.floor(np.cumsum(fractions)[:-1] * n).astype(int)
    boundaries = tuple(float(t_start[order[c]]) for c in cuts)
    period = np.searchsorted(np.array(boundaries), t_start, side="right")
    keep = np.ones(n, bool)
    purged = embargoed = 0
    for k in range(len(names)):
        in_k = period == k
        if k < len(names) - 1:
            straddle = in_k & (t_end >= boundaries[k])
            purged += int(straddle.sum())
            keep &= ~straddle
        if k > 0 and embargo_seconds > 0:
            emb = in_k & (t_start < boundaries[k - 1] + embargo_seconds)
            embargoed += int((emb & keep).sum())
            keep &= ~emb
    idx = {name: np.sort(np.flatnonzero(keep & (period == k))) for k, name in enumerate(names)}
    res = SplitResult(idx, boundaries, purged, embargoed, float(embargo_seconds))
    verify_split(res, t_start, t_end, unit_ids)
    return res


def verify_split(res: SplitResult, t_start: np.ndarray, t_end: np.ndarray, unit_ids: np.ndarray) -> None:
    """Independent post-condition check; raises SplitIntegrityError on any leakage."""
    seen: set = set()
    names = list(res.indices)
    for name in names:
        ids = set(unit_ids[res.indices[name]].tolist())
        if len(ids) != res.indices[name].size:
            raise SplitIntegrityError(f"duplicate unit in {name}")
        if seen & ids:
            raise SplitIntegrityError(f"unit shared between {name} and an earlier split")
        seen |= ids
    for a, b in zip(names, names[1:]):
        ia, ib = res.indices[a], res.indices[b]
        if ia.size and ib.size and not t_end[ia].max() < t_start[ib].min():
            raise SplitIntegrityError(f"temporal overlap between {a} and {b}")
