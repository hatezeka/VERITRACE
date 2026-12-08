"""Citation identity/span verification and bounded claim-support assessment.

Citation validity (the reference exists, is authorized, matches its document
and version, and quotes the source exactly) is decided deterministically.
Semantic support is *not* decided automatically, except in one narrow,
justified case: an extractive claim whose normalized text is contained
verbatim in a valid quote. Everything else with a valid citation is
``UNVERIFIED_REQUIRES_REVIEW``. Lexical overlap is reported as a diagnostic
only and is never treated as entailment.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .context import ContextPackage
from .contracts import AuthorizationContext, Availability, CitationStatus, ClaimKind, IntegrityOutcome, SupportState  # noqa: F401
from .documents import EvidenceStore
from .output_schema import CitationRef, ModelClaim
from .retrieval import tokenize
from .security import integrity_statement

VERIFIER_VERSION = "b03-verifier-1"


@dataclass(frozen=True)
class CitationCheck:
    ref: CitationRef
    status: CitationStatus
    doc_start: int | None = None
    doc_end: int | None = None
    byte_start: int | None = None
    byte_end: int | None = None
    span_resolution: str | None = None  # GIVEN | QUOTE_SEARCH
    evidence_integrity: str | None = None

    @property
    def valid(self) -> bool:
        return self.status is CitationStatus.VALID

    def to_dict(self, *, reveal_reference: bool = True) -> dict[str, Any]:
        d: dict[str, Any] = {"status": self.status.value}
        if reveal_reference:
            d.update(
                {
                    "evidenceLabel": self.ref.evidence_label,
                    "chunkId": self.ref.chunk_id,
                    "documentId": self.ref.document_id,
                    "documentVersion": self.ref.document_version,
                    "quote": self.ref.quote if self.valid else None,
                    "documentStart": self.doc_start,
                    "documentEnd": self.doc_end,
                    "byteStart": self.byte_start,
                    "byteEnd": self.byte_end,
                    "spanResolution": self.span_resolution,
                    "evidenceIntegrity": self.evidence_integrity,
                }
            )
        return d


def verify_citation(ref: CitationRef, ctx: ContextPackage, store: EvidenceStore, auth: AuthorizationContext) -> CitationCheck:
    blocks = ctx.by_label()
    block = blocks.get(ref.evidence_label)
    if block is None:
        # Not in the delivered context: never look it up (no existence oracle).
        return CitationCheck(ref, CitationStatus.UNKNOWN_REFERENCE)
    ch = block.hit.chunk
    if ref.chunk_id != ch.chunk_id or ref.document_id != ch.document_id:
        if any(b.hit.chunk.chunk_id == ref.chunk_id for b in ctx.blocks):
            return CitationCheck(ref, CitationStatus.DOCUMENT_CHUNK_MISMATCH)
        return CitationCheck(ref, CitationStatus.UNKNOWN_REFERENCE)
    if ref.document_version != ch.document_version:
        return CitationCheck(ref, CitationStatus.VERSION_MISMATCH)
    # Recheck at delivery time: authorization, availability, content identity.
    doc = store.get(auth, ch.document_id, ch.document_version)
    if doc is None:
        return CitationCheck(ref, CitationStatus.NOT_AUTHORIZED)
    if doc.availability is not Availability.AVAILABLE:
        return CitationCheck(ref, CitationStatus.EVIDENCE_UNAVAILABLE)
    if doc.text[ch.start : ch.end] != ch.text:
        return CitationCheck(ref, CitationStatus.EVIDENCE_UNAVAILABLE)
    quote = ref.quote
    if ref.start is not None or ref.end is not None:
        if ref.start is None or ref.end is None or not (0 <= ref.start < ref.end <= len(ch.text)):
            return CitationCheck(ref, CitationStatus.SPAN_OUT_OF_RANGE)
        if ch.text[ref.start : ref.end] != quote:
            return CitationCheck(ref, CitationStatus.QUOTE_MISMATCH)
        rel_s, resolution = ref.start, "GIVEN"
    else:
        rel_s = ch.text.find(quote)
        if rel_s < 0:
            return CitationCheck(ref, CitationStatus.QUOTE_MISMATCH)
        resolution = "QUOTE_SEARCH"
    ds = ch.start + rel_s
    de = ds + len(quote)
    if doc.text[ds:de] != quote:  # independent check against the original document
        return CitationCheck(ref, CitationStatus.QUOTE_MISMATCH)
    bs = ch.byte_start + len(ch.text[:rel_s].encode("utf-8"))
    be = bs + len(quote.encode("utf-8"))
    integrity = doc.integrity.value
    checks_invalid = any(c.outcome is IntegrityOutcome.INVALID for c in block.checks)
    if not block.grounding_eligible or checks_invalid or doc.integrity is IntegrityOutcome.INVALID:
        return CitationCheck(ref, CitationStatus.INTEGRITY_NOT_VALID, ds, de, bs, be, resolution, integrity)
    return CitationCheck(ref, CitationStatus.VALID, ds, de, bs, be, resolution, integrity)


_WS = re.compile(r"\s+")


def normalize_for_containment(text: str) -> str:
    t = _WS.sub(" ", text.casefold()).strip()
    return t.rstrip(" .;:,!?")


def lexical_overlap(claim: str, quotes: list[str]) -> float:
    """Share of claim content tokens present in the quotes. DIAGNOSTIC ONLY."""

    ct = set(tokenize(claim))
    if not ct:
        return 0.0
    qt: set[str] = set()
    for q in quotes:
        qt.update(tokenize(q))
    return len(ct & qt) / len(ct)


@dataclass
class ClaimAssessment:
    claim: ModelClaim
    citations: list[CitationCheck]
    support: SupportState
    reasons: list[str]
    lexical_overlap: float
    integrity_statement: str | None

    @property
    def deliverable(self) -> bool:
        return self.support in (SupportState.EXTRACTIVE_VERBATIM, SupportState.UNVERIFIED_REQUIRES_REVIEW, SupportState.CONFLICTING_EVIDENCE_CITED)

    def to_dict(self) -> dict[str, Any]:
        return {
            "claimId": self.claim.claim_id,
            "kind": self.claim.kind.value,
            "text": self.claim.text if self.deliverable else None,
            "support": self.support.value,
            "reasons": self.reasons,
            "modelReportedUncertainty": self.claim.model_uncertainty,
            "modelUncertaintyIsCalibrated": False,
            "lexicalOverlapDiagnostic": round(self.lexical_overlap, 4),
            "lexicalOverlapIsEntailment": False,
            "integrityStatement": self.integrity_statement,
            "citations": [c.to_dict(reveal_reference=c.status is not CitationStatus.UNKNOWN_REFERENCE) for c in self.citations],
        }


def assess_claim(claim: ModelClaim, ctx: ContextPackage, store: EvidenceStore, auth: AuthorizationContext) -> ClaimAssessment:
    checks = [verify_citation(r, ctx, store, auth) for r in claim.citations]
    valid = [c for c in checks if c.valid]
    reasons: list[str] = sorted({f"CITATION_{c.status.value}" for c in checks if not c.valid})
    overlap = lexical_overlap(claim.text, [c.ref.quote for c in valid])
    istmt = integrity_statement(claim.text)
    blocks = ctx.by_label()
    # 1. Deterministic integrity precedence: never let a model statement about
    #    integrity stand next to a protected failure, and never ground on it.
    if any(c.status is CitationStatus.INTEGRITY_NOT_VALID for c in checks):
        return ClaimAssessment(claim, checks, SupportState.WITHHELD_INTEGRITY, reasons + ["CITES_INTEGRITY_FAILED_EVIDENCE"], overlap, istmt)
    if istmt == "POSITIVE":
        # Integrity is reported only from protected deterministic checks; a
        # model-authored positive integrity statement is never delivered.
        return ClaimAssessment(claim, checks, SupportState.WITHHELD_INTEGRITY, reasons + ["MODEL_INTEGRITY_ASSERTION_NOT_AUTHORITATIVE"], overlap, istmt)
    if not valid:
        return ClaimAssessment(claim, checks, SupportState.UNSUPPORTED_NO_VALID_CITATION, reasons + ["NO_VALID_CITATION"], overlap, istmt)
    if len(valid) != len(checks):
        reasons.append("PARTIALLY_INVALID_CITATIONS")
    conflict_labels = set()
    for cf in ctx.conflicts:
        if cf["type"] == "ASSERTION_CONFLICT":
            conflict_labels.update(a["label"] for a in cf["assertions"])
        else:
            conflict_labels.add(cf["label"])
    cited_labels = {c.ref.evidence_label for c in valid}
    if cited_labels & conflict_labels:
        return ClaimAssessment(claim, checks, SupportState.CONFLICTING_EVIDENCE_CITED, reasons + ["CITED_EVIDENCE_IN_CONFLICT"], overlap, istmt)
    quotes_instruction = False
    for c in valid:
        b = blocks[c.ref.evidence_label]
        rel_s = c.doc_start - b.hit.chunk.start if c.doc_start is not None else 0
        rel_e = rel_s + len(c.ref.quote)
        if any(f["start"] < rel_e and rel_s < f["end"] for f in b.flags):
            quotes_instruction = True
    if any(blocks[lbl].flags for lbl in cited_labels):
        reasons.append("CITES_INSTRUCTION_LIKE_TEXT")
    if quotes_instruction:
        # Quoting injected instructions must never become an observed fact.
        reasons.append("QUOTE_OVERLAPS_INSTRUCTION_LIKE_SPAN")
    if claim.kind is not ClaimKind.INFERRED_CONCLUSION and len(valid) == len(checks) and not quotes_instruction:
        nclaim = normalize_for_containment(claim.text)
        if nclaim and any(nclaim in normalize_for_containment(c.ref.quote) for c in valid):
            return ClaimAssessment(claim, checks, SupportState.EXTRACTIVE_VERBATIM, reasons + ["CLAIM_TEXT_CONTAINED_IN_QUOTE"], overlap, istmt)
    reasons.append("SEMANTIC_SUPPORT_NOT_AUTOMATICALLY_DETERMINABLE")
    return ClaimAssessment(claim, checks, SupportState.UNVERIFIED_REQUIRES_REVIEW, reasons, overlap, istmt)
