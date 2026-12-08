"""Interval indexes that replace repeated linear scans (PERF-B02-01).

Every query here returns exactly what the package's half-open overlap predicate
``a < x_end and x_start < b`` returns when evaluated against every stored span. Fast paths are used only
where they are provably equivalent. Inputs outside those preconditions, such as empty or out-of-range
spans, fall back to evaluating that predicate directly.
"""
from __future__ import annotations

from array import array
from bisect import bisect_left


class CoverageIndex:
    """Growing set of pairwise-disjoint spans over the positions ``[0, length)``.

    The caller adds a span only after ``overlaps`` returned False for it, so stored spans never overlap.
    For non-empty spans, two half-open integer spans overlap iff they share a position, so the query is a
    search for a covered position in ``[a, b)``. That search is ``bytearray.find`` in C and costs O(b - a).
    Insertion costs O(end - start).

    Empty spans (``start >= end``) and out-of-range spans cannot be represented by coverage. They are
    stored in ``irregular`` and checked with the predicate itself; an irregular query is evaluated against
    every stored span.

    Memory: ``length + 1`` bytes, plus 4 bytes per position when owners are tracked.
    """

    def __init__(self, length: int, track_owners: bool = False):
        self.length = length
        self.cov = bytearray(length + 1)
        self.owner = array("i", [-1]) * (length + 1) if track_owners else None
        self.spans: list[tuple[int, int]] = []      # span id -> (start, end)
        self.irregular: list[int] = []               # ids of spans not represented in ``cov``

    def _regular(self, a: int, b: int) -> bool:
        return 0 <= a < b <= self.length

    def add(self, start: int, end: int) -> int:
        sid = len(self.spans)
        self.spans.append((start, end))
        if self._regular(start, end):
            self.cov[start:end] = b"\x01" * (end - start)
            if self.owner is not None:
                self.owner[start:end] = array("i", [sid]) * (end - start)
        else:
            self.irregular.append(sid)
        return sid

    def overlaps(self, a: int, b: int) -> bool:
        if not self._regular(a, b):
            return any(a < e and s < b for s, e in self.spans)
        if self.cov.find(1, a, b) != -1:
            return True
        return any(a < self.spans[i][1] and self.spans[i][0] < b for i in self.irregular)

    def overlapping(self, a: int, b: int) -> list[int]:
        """Ids of all stored spans that overlap ``[a, b)``, in ascending id order."""
        if not self._regular(a, b):
            return [i for i, (s, e) in enumerate(self.spans) if a < e and s < b]
        assert self.owner is not None, "owner tracking is required"
        found: list[int] = []
        p = self.cov.find(1, a, b)
        while p != -1:
            sid = self.owner[p]
            found.append(sid)
            p = self.cov.find(1, self.spans[sid][1], b) if self.spans[sid][1] < b else -1
        found.extend(i for i in self.irregular if a < self.spans[i][1] and self.spans[i][0] < b)
        return sorted(found)


class IntervalMaxIndex:
    """Static overlap test against arbitrary spans, which may overlap each other or be empty.

    Spans are sorted by start, with a running maximum of their ends. ``[a, b)`` overlaps some span iff,
    among the spans with ``start < b``, the largest end exceeds ``a``. Build O(n log n); query O(log n).
    """

    def __init__(self, spans: list[tuple[int, int]]):
        ordered = sorted(spans)
        self.starts = [s for s, _ in ordered]
        self.prefix_max: list[int] = []
        for _, e in ordered:
            self.prefix_max.append(e if not self.prefix_max or e > self.prefix_max[-1] else self.prefix_max[-1])

    def overlaps(self, a: int, b: int) -> bool:
        k = bisect_left(self.starts, b)
        return k > 0 and self.prefix_max[k - 1] > a


def sorted_disjoint_nonempty(spans) -> bool:
    """True when every span is non-empty and each ends at or before the next one starts."""
    prev_end = None
    for s, e in spans:
        if s >= e or (prev_end is not None and s < prev_end):
            return False
        prev_end = e
    return True
