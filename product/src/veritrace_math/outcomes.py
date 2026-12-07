"""Verification result model for the CLAUDE.C01 reference prototype.

`Outcome` reuses the canonical machine-readable check outcomes from
docs/product/INDEPENDENT_VERIFIER_SPECIFICATION.md ("Deterministic verification
sequence" table). Those names are canonical.

`Reason` is a LOCAL PROTOTYPE reason-code vocabulary. It is not a product API
contract; P24 owns the final reason codes, CLI invocation and exit codes.

Integrity scope: a VALID result establishes only that the recomputed digest,
proof or signature matched the supplied commitment under the stated
representation. It does not establish factual accuracy, source authenticity,
evidence completeness, signer trust or operational risk.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any, Mapping


class Outcome(str, enum.Enum):
    """Canonical check outcomes (INDEPENDENT_VERIFIER_SPECIFICATION.md)."""

    VALID = "VALID"
    INVALID = "INVALID"
    UNTRUSTED = "UNTRUSTED"
    MISSING = "MISSING"
    UNAVAILABLE = "UNAVAILABLE"
    INDETERMINATE = "INDETERMINATE"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class Reason(str, enum.Enum):
    """Local prototype reason codes. NOT a final product contract."""

    MATCH = "MATCH"
    CONTENT_MISMATCH = "CONTENT_MISMATCH"
    SIZE_MISMATCH = "SIZE_MISMATCH"
    INVALID_PROOF = "INVALID_PROOF"
    INVALID_SIGNATURE = "INVALID_SIGNATURE"
    INVALID_REFERENCE = "INVALID_REFERENCE"
    MISSING_EVIDENCE = "MISSING_EVIDENCE"
    MISSING_REFERENCE = "MISSING_REFERENCE"
    MALFORMED_REFERENCE = "MALFORMED_REFERENCE"
    MALFORMED_INPUT = "MALFORMED_INPUT"
    UNSUPPORTED_REPRESENTATION = "UNSUPPORTED_REPRESENTATION"
    CONTRACT_UNRESOLVED = "CONTRACT_UNRESOLVED"
    BOUND_EXCEEDED = "BOUND_EXCEEDED"


# Mapping from the status vocabulary requested in the CLAUDE.C01 directive to
# canonical outcome + local reason. "VERIFIED" is never emitted by this library;
# the canonical name is VALID.
DIRECTIVE_STATUS_MAP: Mapping[str, tuple[Outcome, Reason | None]] = {
    "VERIFIED": (Outcome.VALID, Reason.MATCH),
    "CONTENT_MISMATCH": (Outcome.INVALID, Reason.CONTENT_MISMATCH),
    "INVALID_PROOF": (Outcome.INVALID, Reason.INVALID_PROOF),
    "INVALID_SIGNATURE": (Outcome.INVALID, Reason.INVALID_SIGNATURE),
    "INVALID_REFERENCE": (Outcome.INVALID, Reason.INVALID_REFERENCE),
    "MISSING_EVIDENCE": (Outcome.MISSING, Reason.MISSING_EVIDENCE),
    "UNSUPPORTED_REPRESENTATION": (Outcome.INDETERMINATE, Reason.UNSUPPORTED_REPRESENTATION),
    "INDETERMINATE": (Outcome.INDETERMINATE, None),
}

INTEGRITY_SCOPE_NOTE = (
    "Cryptographic integrity relative to the supplied commitment only; "
    "does not establish factual accuracy, source authenticity, evidence "
    "completeness, signer trust or operational risk."
)


@dataclass(frozen=True)
class CheckResult:
    """One check outcome. Immutable; safe to serialize with `to_dict`."""

    check: str
    outcome: Outcome
    reason: Reason
    detail: str = ""
    observed: Mapping[str, Any] = field(default_factory=dict)

    @property
    def is_valid(self) -> bool:
        return self.outcome is Outcome.VALID

    def to_dict(self) -> dict[str, Any]:
        return {
            "check": self.check,
            "outcome": self.outcome.value,
            "reason": self.reason.value,
            "detail": self.detail,
            "observed": dict(self.observed),
            "scope": INTEGRITY_SCOPE_NOTE,
        }


def valid(check: str, detail: str = "", **observed: Any) -> CheckResult:
    return CheckResult(check, Outcome.VALID, Reason.MATCH, detail, observed)


def result(check: str, outcome: Outcome, reason: Reason, detail: str = "", **observed: Any) -> CheckResult:
    if outcome is Outcome.VALID and reason is not Reason.MATCH:
        raise ValueError("VALID requires reason MATCH")
    if reason is Reason.MATCH and outcome is not Outcome.VALID:
        raise ValueError("reason MATCH requires outcome VALID")
    return CheckResult(check, outcome, reason, detail, observed)
