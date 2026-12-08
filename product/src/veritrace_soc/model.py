"""Validated value types shared by SOC, incident and CTI records.

Severity, uncertainty and source attribution are always separate fields; none of them is derived from
another, and none of them is a proof outcome.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any, Iterable

from .common import ValidationFailed, require_enum, require_id, require_text


class Severity(str, enum.Enum):
    INFORMATIONAL = "INFORMATIONAL"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


SEVERITY_ORDER = {s: i for i, s in enumerate(Severity)}


class UncertaintyLevel(str, enum.Enum):
    LOW = "LOW"
    MODERATE = "MODERATE"
    HIGH = "HIGH"
    UNKNOWN = "UNKNOWN"


# Reason codes that raise uncertainty. Each maps to the minimum level it implies.
UNCERTAINTY_REASONS: dict[str, UncertaintyLevel] = {
    "PARTIAL_INPUT": UncertaintyLevel.MODERATE,            # PARTIAL parse: some mapped fields absent
    "TIMING_UNQUALIFIED": UncertaintyLevel.MODERATE,       # receipt-only, skewed or unknown clock
    "COVERAGE_INCOMPLETE": UncertaintyLevel.HIGH,          # Engine H gap/silence in the evaluated window
    "COVERAGE_NOT_OBSERVABLE": UncertaintyLevel.HIGH,      # no sequence contract or no health monitor
    "CTI_SOURCE_CLAIM": UncertaintyLevel.MODERATE,         # derived from an attributed CTI claim
    "ASSET_UNRESOLVED": UncertaintyLevel.LOW,
    "SOURCE_CONFLICT": UncertaintyLevel.HIGH,              # duplicate identity with different content
    "STATISTICAL_SIGNAL": UncertaintyLevel.HIGH,           # contextual, not confirmatory
    "MISSING_FIELDS": UncertaintyLevel.UNKNOWN,
}
_LEVEL_ORDER = [UncertaintyLevel.LOW, UncertaintyLevel.MODERATE, UncertaintyLevel.HIGH, UncertaintyLevel.UNKNOWN]


@dataclass(frozen=True)
class Uncertainty:
    level: UncertaintyLevel
    reasons: tuple[str, ...] = ()

    @staticmethod
    def from_reasons(reasons: Iterable[str]) -> "Uncertainty":
        rs = tuple(sorted(set(reasons)))
        for r in rs:
            if r not in UNCERTAINTY_REASONS:
                raise ValidationFailed(["UNKNOWN_UNCERTAINTY_REASON"])
        level = UncertaintyLevel.LOW
        for r in rs:
            if _LEVEL_ORDER.index(UNCERTAINTY_REASONS[r]) > _LEVEL_ORDER.index(level):
                level = UNCERTAINTY_REASONS[r]
        return Uncertainty(level, rs)

    def merge(self, other: "Uncertainty") -> "Uncertainty":
        return Uncertainty.from_reasons(self.reasons + other.reasons)

    def to_dict(self) -> dict:
        return {"level": self.level.value, "reasons": list(self.reasons)}


class EvidenceKind(str, enum.Enum):
    EVIDENCE = "EVIDENCE"                      # MEC03 vault evidence (id + SHA-256)
    EVENT = "EVENT"                            # normalized event revision (this package)
    DETECTION = "DETECTION"
    ALERT = "ALERT"
    OBSERVATION = "OBSERVATION"                # Engine H stream observation / gap record
    GAP = "GAP"
    CTI_OBJECT = "CTI_OBJECT"                  # exact STIX id + version
    INTELLIGENCE_MATCH = "INTELLIGENCE_MATCH"
    FORENSIC_EXAMINATION = "FORENSIC_EXAMINATION"  # MEC05 /api/v1/forensics/examinations/{id}
    FORENSIC_FINDING = "FORENSIC_FINDING"
    CUSTODY_ACTION = "CUSTODY_ACTION"          # MEC05 custody action id
    PROVENANCE_NODE = "PROVENANCE_NODE"        # MEC05 Engine G node
    REVIEW = "REVIEW"                          # approved review record (reopen grounds)
    EXTERNAL_OBSERVATION = "EXTERNAL_OBSERVATION"  # recorded BCBCTI/Registry read observation


@dataclass(frozen=True)
class EvidenceRef:
    """A reference by exact identity and version. The referenced bytes stay with their owner (MEC03/MEC05)."""

    kind: EvidenceKind
    ref_id: str
    version: str | None = None
    digest: str | None = None
    owner: str = "SOC-CTI.01"
    note: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.kind, EvidenceKind):
            raise ValidationFailed(["INVALID_EVIDENCE_KIND"])
        require_id(self.ref_id, "evidence_ref_id")
        if self.version is not None:
            require_id(self.version, "evidence_version")
        if self.digest is not None and not (isinstance(self.digest, str) and self.digest.startswith("sha256:")
                                            and len(self.digest) == 71
                                            and all(c in "0123456789abcdef" for c in self.digest[7:])):
            raise ValidationFailed(["INVALID_EVIDENCE_DIGEST"])
        require_id(self.owner, "evidence_owner")
        if self.note is not None:
            require_text(self.note, "evidence_note", max_len=500)

    @staticmethod
    def parse(d: Any) -> "EvidenceRef":
        if not isinstance(d, dict) or set(d) - {"kind", "ref_id", "version", "digest", "owner", "note"}:
            raise ValidationFailed(["INVALID_EVIDENCE_REF"])
        try:
            kind = EvidenceKind(d.get("kind"))
        except ValueError:
            raise ValidationFailed(["INVALID_EVIDENCE_KIND"]) from None
        return EvidenceRef(kind, d.get("ref_id"), d.get("version"), d.get("digest"), d.get("owner", "SOC-CTI.01"),
                           d.get("note"))

    def to_dict(self) -> dict:
        out = {"kind": self.kind.value, "ref_id": self.ref_id, "version": self.version, "digest": self.digest,
               "owner": self.owner}
        if self.note:
            out["note"] = self.note
        return out


CLOCK_QUALITY = ("SYNCHRONIZED", "RECEIPT_ONLY", "SKEWED", "UNKNOWN")


@dataclass(frozen=True)
class SourceAttribution:
    """Who asserted the record and through which profile. A source claim, never command authority."""

    source_id: str
    profile_id: str
    profile_version: str
    collector_id: str | None = None
    asset_id: str | None = None
    asset_resolution: str = "UNRESOLVED"     # RESOLVED / UNRESOLVED / AMBIGUOUS / NOT_APPLICABLE

    def __post_init__(self) -> None:
        require_id(self.source_id, "source_id")
        require_id(self.profile_id, "profile_id")
        require_id(self.profile_version, "profile_version")
        if self.collector_id is not None:
            require_id(self.collector_id, "collector_id")
        if self.asset_id is not None:
            require_id(self.asset_id, "asset_id")
        require_enum(self.asset_resolution, ("RESOLVED", "UNRESOLVED", "AMBIGUOUS", "NOT_APPLICABLE"),
                     "asset_resolution")

    def to_dict(self) -> dict:
        return {"source_id": self.source_id, "profile_id": self.profile_id,
                "profile_version": self.profile_version, "collector_id": self.collector_id,
                "asset_id": self.asset_id, "asset_resolution": self.asset_resolution}


@dataclass(frozen=True)
class Actor:
    """Minimal principal shape. veritrace.identity.Principal satisfies it structurally."""

    principal_id: str
    tenant_id: str
    roles: tuple[str, ...]
    username: str = ""
    kind: str = "HUMAN"     # HUMAN / SERVICE

    def __post_init__(self) -> None:
        require_id(self.principal_id, "principal_id")
        require_id(self.tenant_id, "tenant_id")


@dataclass
class HistoryEntry:
    at: str
    actor: str
    action: str
    from_state: str | None
    to_state: str | None
    reason: str | None
    revision: int
    detail: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"at": self.at, "actor": self.actor, "action": self.action, "from": self.from_state,
                "to": self.to_state, "reason": self.reason, "revision": self.revision, "detail": self.detail}
