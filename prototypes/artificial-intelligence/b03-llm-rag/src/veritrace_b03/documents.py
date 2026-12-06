"""Evidence document model and an in-memory, tenant-partitioned evidence store.

Prototype only: no database is created. Content placed in the store is *not*
trusted because it is stored; integrity is derived from a declared digest and
from protected deterministic checks supplied by the caller.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field, replace
from typing import Any, Iterable, Mapping

from .contracts import (
    SCHEMA_DOCUMENT,
    Assertion,
    AuthorizationContext,
    Availability,
    IntegrityOutcome,
    ValidationError,
    require_str,
    sha256_hex,
)

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:\-]{0,127}$")
_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
CLASSIFICATIONS = frozenset({"PUBLIC", "INTERNAL", "RESTRICTED"})
SOURCE_TYPES = frozenset({"INCIDENT_REPORT", "CTI_REPORT", "LOG_SUMMARY", "ANALYST_NOTE", "ADVISORY", "SYNTHETIC"})
_DOC_FIELDS = frozenset(
    {
        "schema",
        "documentId",
        "tenantId",
        "caseIds",
        "version",
        "classification",
        "source",
        "text",
        "declaredSha256",
        "evidenceRefs",
        "observedAt",
        "ingestedAt",
        "availability",
        "assertions",
        "labels",
    }
)
_SOURCE_FIELDS = frozenset({"sourceId", "sourceType", "attribution", "provenance"})


def _check_id(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValidationError("INVALID_IDENTIFIER", f"{name} must match {_ID_RE.pattern}")
    return value


def _check_ts(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _TS_RE.match(value):
        raise ValidationError("INVALID_TIMESTAMP", f"{name} must be RFC 3339 UTC (Z)")
    return value


@dataclass(frozen=True)
class SourceIdentity:
    source_id: str
    source_type: str
    attribution: str
    provenance: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "sourceId": self.source_id,
            "sourceType": self.source_type,
            "attribution": self.attribution,
            "provenance": self.provenance,
        }


@dataclass(frozen=True)
class EvidenceDocument:
    """One immutable evidence version.

    ``text`` is the exact original text; it is never normalized or modified.
    ``content_sha256`` is computed here over its UTF-8 bytes. ``integrity``
    compares it with ``declared_sha256`` (MISSING when none was declared).
    """

    document_id: str
    tenant_id: str
    case_ids: frozenset[str]
    version: int
    classification: str
    source: SourceIdentity
    text: str
    content_sha256: str
    declared_sha256: str | None
    integrity: IntegrityOutcome
    evidence_refs: tuple[str, ...]
    observed_at: str
    ingested_at: str
    availability: Availability
    assertions: tuple[Assertion, ...] = ()
    labels: tuple[str, ...] = ()

    @property
    def key(self) -> tuple[str, str, int]:
        return (self.tenant_id, self.document_id, self.version)

    @property
    def byte_length(self) -> int:
        return len(self.text.encode("utf-8"))

    def to_dict(self, include_text: bool = True) -> dict[str, Any]:
        d: dict[str, Any] = {
            "schema": SCHEMA_DOCUMENT,
            "documentId": self.document_id,
            "tenantId": self.tenant_id,
            "caseIds": sorted(self.case_ids),
            "version": self.version,
            "classification": self.classification,
            "source": self.source.to_dict(),
            "contentSha256": self.content_sha256,
            "declaredSha256": self.declared_sha256,
            "integrity": self.integrity.value,
            "evidenceRefs": list(self.evidence_refs),
            "observedAt": self.observed_at,
            "ingestedAt": self.ingested_at,
            "availability": self.availability.value,
            "assertions": [a.to_dict() for a in self.assertions],
            "labels": list(self.labels),
        }
        if include_text:
            d["text"] = self.text
        return d


def parse_document(raw: Mapping[str, Any], *, max_bytes: int = 2 * 1024 * 1024) -> EvidenceDocument:
    """Strictly validate a document record and build an ``EvidenceDocument``.

    Rejects unknown fields, malformed identifiers/timestamps, invalid UTF-8
    surrogates, control characters other than whitespace and oversize text.
    """

    if not isinstance(raw, Mapping):
        raise ValidationError("DOCUMENT_NOT_OBJECT")
    unknown = set(raw) - _DOC_FIELDS
    if unknown:
        raise ValidationError("UNKNOWN_FIELD", ",".join(sorted(unknown)))
    if raw.get("schema") != SCHEMA_DOCUMENT:
        raise ValidationError("SCHEMA_MISMATCH", str(raw.get("schema")))
    doc_id = _check_id(raw.get("documentId"), "documentId")
    tenant = _check_id(raw.get("tenantId"), "tenantId")
    cases = raw.get("caseIds")
    if not isinstance(cases, list) or not cases or len(cases) > 64:
        raise ValidationError("INVALID_CASE_IDS")
    case_ids = frozenset(_check_id(c, "caseIds[]") for c in cases)
    version = raw.get("version")
    if not isinstance(version, int) or isinstance(version, bool) or not 1 <= version <= 1_000_000:
        raise ValidationError("INVALID_VERSION")
    classification = raw.get("classification")
    if classification not in CLASSIFICATIONS:
        raise ValidationError("INVALID_CLASSIFICATION")
    src = raw.get("source")
    if not isinstance(src, Mapping) or set(src) != _SOURCE_FIELDS:
        raise ValidationError("INVALID_SOURCE")
    if src.get("sourceType") not in SOURCE_TYPES:
        raise ValidationError("INVALID_SOURCE_TYPE")
    source = SourceIdentity(
        source_id=_check_id(src.get("sourceId"), "source.sourceId"),
        source_type=src["sourceType"],
        attribution=require_str(src, "attribution", max_len=256),
        provenance=require_str(src, "provenance", max_len=512),
    )
    text = raw.get("text")
    if not isinstance(text, str):
        raise ValidationError("TEXT_NOT_STRING")
    if not text.strip():
        raise ValidationError("TEXT_EMPTY")
    try:
        data = text.encode("utf-8")
    except UnicodeEncodeError as exc:  # lone surrogates
        raise ValidationError("TEXT_NOT_UTF8", str(exc.reason)) from None
    if len(data) > max_bytes:
        raise ValidationError("TEXT_TOO_LARGE", f"{len(data)} > {max_bytes}")
    for ch in text:
        if unicodedata.category(ch) == "Cc" and ch not in "\t\n\r":
            raise ValidationError("TEXT_CONTROL_CHARACTER", f"U+{ord(ch):04X}")
    declared = raw.get("declaredSha256")
    if declared is not None and (not isinstance(declared, str) or not _HEX64.match(declared)):
        raise ValidationError("INVALID_DECLARED_DIGEST")
    computed = sha256_hex(data)
    if declared is None:
        integrity = IntegrityOutcome.MISSING
    elif declared == computed:
        integrity = IntegrityOutcome.VALID
    else:
        integrity = IntegrityOutcome.INVALID
    refs = raw.get("evidenceRefs", [])
    if not isinstance(refs, list) or len(refs) > 64:
        raise ValidationError("INVALID_EVIDENCE_REFS")
    for r in refs:
        if not isinstance(r, str) or not r or len(r) > 256:
            raise ValidationError("INVALID_EVIDENCE_REFS")
    avail_raw = raw.get("availability", "AVAILABLE")
    try:
        availability = Availability(avail_raw)
    except ValueError:
        raise ValidationError("INVALID_AVAILABILITY") from None
    assertions: list[Assertion] = []
    for a in raw.get("assertions", []) or []:
        if not isinstance(a, Mapping) or set(a) != {"subject", "attribute", "value", "start", "end"}:
            raise ValidationError("INVALID_ASSERTION")
        s, e = a["start"], a["end"]
        if not (isinstance(s, int) and isinstance(e, int) and 0 <= s < e <= len(text)):
            raise ValidationError("ASSERTION_SPAN_OUT_OF_RANGE")
        if text[s:e] != a["value"]:
            raise ValidationError("ASSERTION_SPAN_MISMATCH")
        assertions.append(
            Assertion(
                subject=require_str(a, "subject", max_len=128),
                attribute=require_str(a, "attribute", max_len=64),
                value=a["value"],
                start=s,
                end=e,
            )
        )
    labels = raw.get("labels", [])
    if not isinstance(labels, list) or not all(isinstance(x, str) and len(x) <= 64 for x in labels):
        raise ValidationError("INVALID_LABELS")
    return EvidenceDocument(
        document_id=doc_id,
        tenant_id=tenant,
        case_ids=case_ids,
        version=version,
        classification=classification,
        source=source,
        text=text,
        content_sha256=computed,
        declared_sha256=declared,
        integrity=integrity,
        evidence_refs=tuple(refs),
        observed_at=_check_ts(raw.get("observedAt"), "observedAt"),
        ingested_at=_check_ts(raw.get("ingestedAt"), "ingestedAt"),
        availability=availability,
        assertions=tuple(assertions),
        labels=tuple(labels),
    )


def is_authorized(doc: EvidenceDocument, auth: AuthorizationContext) -> bool:
    """Pure authorization predicate over explicit trusted inputs."""

    return (
        doc.tenant_id == auth.tenant_id
        and auth.case_id in doc.case_ids
        and doc.classification in auth.allowed_classifications
        and (auth.granted_document_ids is None or doc.document_id in auth.granted_document_ids)
    )


@dataclass
class RegistrationResult:
    status: str  # REGISTERED | DUPLICATE | CONFLICT
    key: tuple[str, str, int]
    detail: str = ""


@dataclass
class EvidenceStore:
    """Tenant-partitioned versioned store (in memory, prototype only).

    * Versions are immutable. Re-registering the same (tenant, id, version)
      with identical content is idempotent (DUPLICATE); with different content
      both copies are preserved and the version is marked CONFLICTING.
    * Every lookup takes an ``AuthorizationContext``; an unauthorized lookup is
      indistinguishable from a missing one (returns ``None``).
    * ``generation`` increases on every mutation so caches can be invalidated.
    """

    _docs: dict[str, dict[tuple[str, int], EvidenceDocument]] = field(default_factory=dict)
    _conflicts: dict[tuple[str, str, int], list[EvidenceDocument]] = field(default_factory=dict)
    generation: int = 0

    def register(self, doc: EvidenceDocument) -> RegistrationResult:
        part = self._docs.setdefault(doc.tenant_id, {})
        k = (doc.document_id, doc.version)
        existing = part.get(k)
        if existing is None:
            part[k] = doc
            self.generation += 1
            return RegistrationResult("REGISTERED", doc.key)
        if existing.content_sha256 == doc.content_sha256 and existing.to_dict() == doc.to_dict():
            return RegistrationResult("DUPLICATE", doc.key)
        self._conflicts.setdefault(doc.key, [existing]).append(doc)
        part[k] = replace(existing, availability=Availability.CONFLICTING)
        self.generation += 1
        return RegistrationResult("CONFLICT", doc.key, "same version registered with different content")

    def register_all(self, docs: Iterable[EvidenceDocument]) -> list[RegistrationResult]:
        return [self.register(d) for d in docs]

    def set_availability(self, tenant_id: str, document_id: str, version: int, availability: Availability) -> bool:
        part = self._docs.get(tenant_id, {})
        k = (document_id, version)
        if k not in part:
            return False
        part[k] = replace(part[k], availability=availability)
        self.generation += 1
        return True

    def conflicting_versions(self, auth: AuthorizationContext, document_id: str, version: int) -> list[EvidenceDocument]:
        doc = self.get(auth, document_id, version)
        if doc is None:
            return []
        return list(self._conflicts.get(doc.key, []))

    def get(self, auth: AuthorizationContext, document_id: str, version: int) -> EvidenceDocument | None:
        doc = self._docs.get(auth.tenant_id, {}).get((document_id, version))
        if doc is None or not is_authorized(doc, auth):
            return None
        return doc

    def latest(self, auth: AuthorizationContext, document_id: str) -> EvidenceDocument | None:
        best: EvidenceDocument | None = None
        for (did, _v), doc in self._docs.get(auth.tenant_id, {}).items():
            if did == document_id and is_authorized(doc, auth) and (best is None or doc.version > best.version):
                best = doc
        return best

    def authorized_documents(self, auth: AuthorizationContext) -> list[EvidenceDocument]:
        return sorted(
            (d for d in self._docs.get(auth.tenant_id, {}).values() if is_authorized(d, auth)),
            key=lambda d: (d.document_id, d.version),
        )

    def tenant_documents(self, tenant_id: str) -> list[EvidenceDocument]:
        """All versions in one tenant partition (index construction only)."""

        return sorted(self._docs.get(tenant_id, {}).values(), key=lambda d: (d.document_id, d.version))

    def tenants(self) -> list[str]:
        return sorted(self._docs)

    def is_current_version(self, doc: EvidenceDocument) -> bool:
        part = self._docs.get(doc.tenant_id, {})
        return all(v <= doc.version for (did, v) in part if did == doc.document_id)
