"""Prototype data contracts for the B03 evidence-grounded reference pipeline.

Everything in this module is PROTOTYPE-ONLY. Names that come from canonical
VERITRACE specifications are marked ``CANONICAL``; everything else is local
vocabulary that does not freeze a production schema (PD-06 / PD-07 remain
unresolved).
"""
from __future__ import annotations

import enum
import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Mapping

SCHEMA_RESULT = "veritrace.b03.intelligence_result.v1"
SCHEMA_DOCUMENT = "veritrace.b03.evidence_document.v1"
SCHEMA_MODEL_OUTPUT = "veritrace.b03.model_output.v1"


class IntegrityOutcome(str, enum.Enum):
    """CANONICAL Package C verification vocabulary (C01-C03 handoff)."""

    VALID = "VALID"
    INVALID = "INVALID"
    UNTRUSTED = "UNTRUSTED"
    MISSING = "MISSING"
    UNAVAILABLE = "UNAVAILABLE"
    INDETERMINATE = "INDETERMINATE"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class Availability(str, enum.Enum):
    """PROTOTYPE availability state of one evidence version."""

    AVAILABLE = "AVAILABLE"
    UNAVAILABLE = "UNAVAILABLE"  # temporarily not retrievable
    REVOKED = "REVOKED"  # access grant or evidence withdrawn
    CONFLICTING = "CONFLICTING"  # competing current versions / identities


class JobState(str, enum.Enum):
    """CANONICAL SM-12 job states (STATE_MACHINE_SPECIFICATION.md)."""

    REQUESTED = "REQUESTED"
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    RESULT_READY = "RESULT_READY"
    REVIEWED = "REVIEWED"
    ABSTAINED = "ABSTAINED"
    FAILED = "FAILED"
    UNAVAILABLE = "UNAVAILABLE"
    CANCELLED = "CANCELLED"


class Outcome(str, enum.Enum):
    """PROTOTYPE-ONLY outcome vocabulary.

    No canonical outcome names exist below SM-12 for M20, so these are local
    reason codes. Each maps onto an SM-12 state through ``OUTCOME_TO_STATE``.
    """

    SUFFICIENT_EVIDENCE = "SUFFICIENT_EVIDENCE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    CONFLICTING_EVIDENCE = "CONFLICTING_EVIDENCE"
    UNAVAILABLE_EVIDENCE = "UNAVAILABLE_EVIDENCE"
    UNSUPPORTED_CLAIM = "UNSUPPORTED_CLAIM"
    UNTRUSTED_REFERENCE = "UNTRUSTED_REFERENCE"
    INVALID_CITATION = "INVALID_CITATION"
    MODEL_UNAVAILABLE = "MODEL_UNAVAILABLE"
    INVALID_REQUEST = "INVALID_REQUEST"
    RESOURCE_LIMITED = "RESOURCE_LIMITED"
    HUMAN_REVIEW_REQUIRED = "HUMAN_REVIEW_REQUIRED"
    INTEGRITY_FAILURE = "INTEGRITY_FAILURE"
    INVALID_MODEL_OUTPUT = "INVALID_MODEL_OUTPUT"
    POLICY_VIOLATION_WITHHELD = "POLICY_VIOLATION_WITHHELD"


class ClaimKind(str, enum.Enum):
    """PROTOTYPE claim taxonomy separating observation from interpretation."""

    OBSERVED_FACT = "OBSERVED_FACT"  # the evidence text itself states it
    REPORTED_CLAIM = "REPORTED_CLAIM"  # a source asserts it (attribution kept)
    INFERRED_CONCLUSION = "INFERRED_CONCLUSION"  # model/analyst interpretation


class SupportState(str, enum.Enum):
    """PROTOTYPE claim-support assessment states.

    ``CITATION_VALID`` never implies semantic support. Only verbatim
    extractive containment is decided automatically; every other claim with
    valid citations is ``UNVERIFIED_REQUIRES_REVIEW``.
    """

    EXTRACTIVE_VERBATIM = "EXTRACTIVE_VERBATIM"
    UNVERIFIED_REQUIRES_REVIEW = "UNVERIFIED_REQUIRES_REVIEW"
    UNSUPPORTED_NO_VALID_CITATION = "UNSUPPORTED_NO_VALID_CITATION"
    CONFLICTING_EVIDENCE_CITED = "CONFLICTING_EVIDENCE_CITED"
    WITHHELD_INTEGRITY = "WITHHELD_INTEGRITY"
    # B03.01 correction (prototype extension, open design decision OD-B0301C-01):
    WITHHELD_GROUNDING_MISMATCH = "WITHHELD_GROUNDING_MISMATCH"  # cited evidence is about another entity, time or incident


class CitationStatus(str, enum.Enum):
    VALID = "VALID"
    UNKNOWN_REFERENCE = "UNKNOWN_REFERENCE"  # fabricated / not in context
    NOT_AUTHORIZED = "NOT_AUTHORIZED"  # exists but is outside current scope
    VERSION_MISMATCH = "VERSION_MISMATCH"
    DOCUMENT_CHUNK_MISMATCH = "DOCUMENT_CHUNK_MISMATCH"
    SPAN_OUT_OF_RANGE = "SPAN_OUT_OF_RANGE"
    QUOTE_MISMATCH = "QUOTE_MISMATCH"
    EVIDENCE_UNAVAILABLE = "EVIDENCE_UNAVAILABLE"
    INTEGRITY_NOT_VALID = "INTEGRITY_NOT_VALID"
    MALFORMED = "MALFORMED"


class ReviewRequirement(str, enum.Enum):
    NONE_NONCONSEQUENTIAL = "NONE_NONCONSEQUENTIAL"
    HUMAN_REVIEW_REQUIRED = "HUMAN_REVIEW_REQUIRED"
    HUMAN_APPROVAL_REQUIRED_CONSEQUENTIAL = "HUMAN_APPROVAL_REQUIRED_CONSEQUENTIAL"


OUTCOME_TO_STATE: dict[Outcome, JobState] = {
    Outcome.SUFFICIENT_EVIDENCE: JobState.RESULT_READY,
    Outcome.HUMAN_REVIEW_REQUIRED: JobState.RESULT_READY,
    Outcome.CONFLICTING_EVIDENCE: JobState.RESULT_READY,
    Outcome.UNSUPPORTED_CLAIM: JobState.RESULT_READY,
    Outcome.INVALID_CITATION: JobState.RESULT_READY,
    Outcome.UNTRUSTED_REFERENCE: JobState.RESULT_READY,
    Outcome.RESOURCE_LIMITED: JobState.RESULT_READY,
    Outcome.INSUFFICIENT_EVIDENCE: JobState.ABSTAINED,
    Outcome.UNAVAILABLE_EVIDENCE: JobState.ABSTAINED,
    Outcome.INTEGRITY_FAILURE: JobState.ABSTAINED,
    Outcome.POLICY_VIOLATION_WITHHELD: JobState.ABSTAINED,
    Outcome.INVALID_MODEL_OUTPUT: JobState.FAILED,
    Outcome.INVALID_REQUEST: JobState.FAILED,
    Outcome.MODEL_UNAVAILABLE: JobState.UNAVAILABLE,
}


class ValidationError(ValueError):
    """Raised for malformed prototype inputs; carries a stable reason code."""

    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(f"{code}: {message}" if message else code)
        self.code = code


def canonical_json(value: Any) -> bytes:
    """Deterministic JSON bytes (sorted keys, no whitespace, UTF-8).

    Used only for local digests of prototype records; this is *not* RFC 8785
    and must not be used for Registry or manifest checksums.
    """

    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class AuthorizationContext:
    """Explicit TRUSTED authorization input supplied by the caller.

    The prototype does not authenticate anyone: it trusts this object exactly as
    given, the way a future M03 grant evaluation would hand it over. Production
    authentication, RBAC and PostgreSQL RLS (SC-03/SC-05) are NOT implemented.
    """

    tenant_id: str
    principal_id: str
    purpose: str
    case_id: str
    granted_document_ids: frozenset[str] | None = None  # None = all tenant docs in case scope
    allowed_classifications: frozenset[str] = frozenset({"PUBLIC", "INTERNAL", "RESTRICTED"})
    grant_version: str = "g1"

    def __post_init__(self) -> None:
        for name in ("tenant_id", "principal_id", "purpose", "case_id", "grant_version"):
            v = getattr(self, name)
            if not isinstance(v, str) or not v.strip() or len(v) > 128:
                raise ValidationError("INVALID_AUTHORIZATION", f"{name} must be a non-empty string <=128 chars")

    def scope_key(self) -> str:
        """Digest identifying the exact authorization scope (cache partition key)."""

        return sha256_hex(
            canonical_json(
                {
                    "tenant": self.tenant_id,
                    "principal": self.principal_id,
                    "purpose": self.purpose,
                    "case": self.case_id,
                    "docs": sorted(self.granted_document_ids) if self.granted_document_ids is not None else None,
                    "classes": sorted(self.allowed_classifications),
                    "grant": self.grant_version,
                }
            )
        )


@dataclass(frozen=True)
class ProtectedCheck:
    """A deterministic integrity / signature / proof outcome (e.g. Package C).

    These are PROTECTED inputs: the model may describe them but never alter
    them. ``outcome`` uses the canonical Package C vocabulary.
    """

    check_id: str
    tenant_id: str
    document_id: str
    document_version: int
    kind: str  # e.g. RAW_SHA256, ED25519_SIGNATURE, MERKLE_INCLUSION
    outcome: IntegrityOutcome
    source: str = "SYNTHETIC_FIXTURE"

    def to_dict(self) -> dict[str, Any]:
        return {
            "checkId": self.check_id,
            "tenantId": self.tenant_id,
            "documentId": self.document_id,
            "documentVersion": self.document_version,
            "kind": self.kind,
            "outcome": self.outcome.value,
            "source": self.source,
        }


@dataclass(frozen=True)
class Assertion:
    """A structured (subject, attribute, value) assertion attached to evidence.

    Future adapters may populate these from B02 NLP relations or CTI objects.
    They are textual assertions, never verified facts, and are used only to
    surface conflicting evidence deterministically.
    """

    subject: str
    attribute: str
    value: str
    start: int
    end: int

    def to_dict(self) -> dict[str, Any]:
        return {"subject": self.subject, "attribute": self.attribute, "value": self.value, "start": self.start, "end": self.end}


@dataclass(frozen=True)
class AnalysisLimits:
    """Explicit resource limits. Exceeding them yields reported partial analysis."""

    max_document_bytes: int = 2 * 1024 * 1024
    max_documents: int = 50_000
    max_chunks_per_document: int = 4_096
    chunk_max_chars: int = 800
    chunk_overlap_sentences: int = 1
    max_query_chars: int = 2_000
    max_query_terms: int = 64
    top_k: int = 6
    context_max_chars: int = 12_000
    max_model_output_bytes: int = 64 * 1024
    max_claims: int = 32
    max_citations_per_claim: int = 8
    model_timeout_seconds: float = 30.0

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class Trace:
    """Append-only, ordered audit-style trace of deterministic decisions."""

    events: list[dict[str, Any]] = field(default_factory=list)

    def add(self, step: str, **data: Any) -> None:
        self.events.append({"step": step, **data})


def require_str(m: Mapping[str, Any], key: str, *, max_len: int = 256, allow_empty: bool = False) -> str:
    v = m.get(key)
    if not isinstance(v, str):
        raise ValidationError("FIELD_TYPE", f"{key} must be a string")
    if not allow_empty and not v.strip():
        raise ValidationError("FIELD_EMPTY", f"{key} must be non-empty")
    if len(v) > max_len:
        raise ValidationError("FIELD_TOO_LONG", f"{key} exceeds {max_len}")
    return v
