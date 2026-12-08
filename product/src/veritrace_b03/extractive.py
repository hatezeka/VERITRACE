"""Deterministic extractive baseline (EXP-11 'lexical/extractive' comparator).

This is NOT a language model and NOT simulated LLM output. It selects whole
sentences from grounding-eligible context blocks by query-term coverage and
emits them as OBSERVED_FACT claims quoting themselves. M20's recovery
behaviour names a "safe outlined extractive fallback"; this module is a
prototype of that fallback and of the EXP-11 baseline.
"""
from __future__ import annotations

import json
from typing import Any

from .chunking import sentence_spans
from .context import ContextPackage
from .contracts import SCHEMA_MODEL_OUTPUT
from .grounding import directive_shape
from .retrieval import tokenize

EXTRACTIVE_VERSION = "b03-extractive-1"


def identifier_terms(terms: list[str]) -> set[str]:
    """Query terms that name specific entities (contain a digit or a separator)."""

    return {t for t in terms if any(c.isdigit() for c in t) or any(c in t for c in "._-/:@\\")}


def extractive_answer(
    ctx: ContextPackage,
    *,
    max_sentences: int = 3,
    min_query_term_coverage: float = 0.5,
    require_identifier_terms: bool = True,
    skip_instruction_like: bool = False,
) -> str:
    """Return model-output-schema JSON built only from verbatim evidence.

    ``min_query_term_coverage`` is the share of distinct query terms that the
    selected sentence's block must contain; with ``require_identifier_terms``
    every identifier-like query term must also occur in the block. Below
    either bound the baseline abstains. ``skip_instruction_like`` (B03.01
    correction, enabled only with the grounding gate) never selects a sentence
    overlapping a detector-flagged span or one that is directive-shaped; the
    default False reproduces the historical baseline exactly. Defaults were fixed on the development
    split only (see B03_EVALUATION_PROTOCOL.md) before held-out use.
    """

    qterms = list(dict.fromkeys(tokenize(ctx.query)))
    ids = identifier_terms(qterms) if require_identifier_terms else set()
    candidates: list[tuple[float, int, int, str, Any]] = []
    for order, b in enumerate(ctx.blocks):
        if not b.grounding_eligible:
            continue
        text = b.hit.chunk.text
        bterms = set(tokenize(text))
        coverage = (len(set(qterms) & bterms) / len(set(qterms))) if qterms else 0.0
        if coverage < min_query_term_coverage or not ids <= bterms:
            continue
        for s, e in sentence_spans(text):
            sent = text[s:e]
            if skip_instruction_like and (any(f["start"] < e and s < f["end"] for f in b.flags) or directive_shape(sent)):
                continue
            st = set(tokenize(sent))
            if not st:
                continue
            score = len(set(qterms) & st)
            if score == 0:
                continue
            candidates.append((-score, order, s, sent, (b, s, e)))
    candidates.sort(key=lambda c: (c[0], c[1], c[2]))
    claims = []
    seen: set[str] = set()
    for _neg, _order, _s, sent, (b, s, e) in candidates:
        key = " ".join(sent.casefold().split())
        if key in seen:
            continue
        seen.add(key)
        ch = b.hit.chunk
        claims.append(
            {
                "claimId": f"x{len(claims) + 1}",
                "kind": "OBSERVED_FACT",
                "text": sent,
                "citations": [
                    {
                        "evidenceLabel": b.label,
                        "chunkId": ch.chunk_id,
                        "documentId": ch.document_id,
                        "documentVersion": ch.document_version,
                        "quote": sent,
                        "start": s,
                        "end": e,
                    }
                ],
                "modelUncertainty": "UNSTATED",
            }
        )
        if len(claims) >= max_sentences:
            break
    if not claims:
        out = {
            "schema": SCHEMA_MODEL_OUTPUT,
            "answerStatus": "ABSTAIN",
            "abstentionReason": "No grounding-eligible evidence sentence met the query-term coverage threshold.",
            "claims": [],
            "conflictsNoted": [],
            "limitations": ["Extractive baseline; no generation."],
            "nextSteps": [],
        }
    else:
        out = {
            "schema": SCHEMA_MODEL_OUTPUT,
            "answerStatus": "ANSWER",
            "abstentionReason": None,
            "claims": claims,
            "conflictsNoted": [],
            "limitations": ["Extractive baseline: sentences are quoted, not interpreted; relevance is lexical."],
            "nextSteps": [],
        }
    return json.dumps(out, ensure_ascii=False)
