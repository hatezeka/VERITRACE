"""Retrieval and grounded-output metrics with explicit denominators.

Retrieval metrics are document-level over the de-duplicated document order
induced by the chunk ranking. Relevance grades come from generator ground
truth, never from the retriever.
"""
from __future__ import annotations

import math
from typing import Iterable, Mapping, Sequence


def doc_order(hit_doc_ids: Iterable[str]) -> list[str]:
    seen: dict[str, None] = {}
    for d in hit_doc_ids:
        seen.setdefault(d, None)
    return list(seen)


def recall_at_k(ranked: Sequence[str], relevant: Mapping[str, int], k: int) -> float:
    rel = {d for d, g in relevant.items() if g > 0}
    if not rel:
        raise ValueError("recall undefined without relevant documents")
    return len(rel & set(ranked[:k])) / len(rel)


def precision_at_k(ranked: Sequence[str], relevant: Mapping[str, int], k: int) -> float:
    """Standard P@k with fixed denominator k (missing ranks count as non-relevant)."""

    if k <= 0:
        raise ValueError("k must be positive")
    rel = {d for d, g in relevant.items() if g > 0}
    return sum(1 for d in ranked[:k] if d in rel) / k


def reciprocal_rank(ranked: Sequence[str], relevant: Mapping[str, int]) -> float:
    for i, d in enumerate(ranked, start=1):
        if relevant.get(d, 0) > 0:
            return 1.0 / i
    return 0.0


def ndcg_at_k(ranked: Sequence[str], relevant: Mapping[str, int], k: int) -> float:
    """nDCG with exponential gain (2^g - 1) and log2(i + 1) discount."""

    def dcg(grades: Sequence[int]) -> float:
        return sum((2**g - 1) / math.log2(i + 2) for i, g in enumerate(grades[:k]))

    ideal = dcg(sorted((g for g in relevant.values() if g > 0), reverse=True))
    if ideal == 0:
        raise ValueError("nDCG undefined without relevant documents")
    return dcg([relevant.get(d, 0) for d in ranked]) / ideal


def mean(values: Sequence[float]) -> float | None:
    return sum(values) / len(values) if values else None


def ratio(num: int, den: int) -> dict[str, float | int | None]:
    return {"numerator": num, "denominator": den, "value": (num / den) if den else None}
