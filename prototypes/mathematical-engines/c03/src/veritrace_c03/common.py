"""Shared result types and validation for the CLAUDE.C03 engines.

Prototype only. `Outcome` is the canonical machine-readable check vocabulary of
INDEPENDENT_VERIFIER_SPECIFICATION.md, reused unchanged from C01. `Reason` codes
here extend C01's local prototype vocabulary; they are NOT a product contract
(P24 owns final reason codes, CLI invocation and exit codes).

Times are integers in a caller-defined unit. No engine reads a clock.
"""

from __future__ import annotations

import enum
import hashlib
import math
from dataclasses import dataclass, field
from typing import Any, Mapping

from veritrace_c02.common import ValidationError, require_digest, require_id, require_int
from veritrace_math.jcs import canonicalize_value
from veritrace_math.outcomes import CheckResult, Outcome

__all__ = [
    "Check", "Outcome", "R", "ValidationError", "from_c01", "require_digest", "require_id", "require_int",
    "require_probability", "require_positive_number", "require_text", "snapshot_digest",
]


class R(str, enum.Enum):
    """C03 local prototype reason codes (superset of the C01 codes it re-exports by value)."""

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
    # C03 additions
    UNSUPPORTED_FORMAT = "UNSUPPORTED_FORMAT"
    UNTRUSTED_KEY = "UNTRUSTED_KEY"
    KEY_REVOKED = "KEY_REVOKED"
    KEY_OUT_OF_SCOPE = "KEY_OUT_OF_SCOPE"
    TRUST_NOT_CONFIGURED = "TRUST_NOT_CONFIGURED"
    TRUST_TIME_AMBIGUOUS = "TRUST_TIME_AMBIGUOUS"
    UNTRUSTED_ROOT = "UNTRUSTED_ROOT"
    ROOT_MISMATCH = "ROOT_MISMATCH"
    TREE_SIZE_MISMATCH = "TREE_SIZE_MISMATCH"
    WRONG_CHAIN_IDENTITY = "WRONG_CHAIN_IDENTITY"
    WRONG_CHAIN = "WRONG_CHAIN"
    WRONG_VERSION = "WRONG_VERSION"
    CONFLICTING_EVIDENCE = "CONFLICTING_EVIDENCE"
    EXTERNAL_UNAVAILABLE = "EXTERNAL_UNAVAILABLE"
    UNTRUSTED_OBSERVATION = "UNTRUSTED_OBSERVATION"
    LIVE_READ_NOT_PERFORMED = "LIVE_READ_NOT_PERFORMED"
    POLICY_NOT_APPLICABLE = "POLICY_NOT_APPLICABLE"
    POLICY_CHECK_CONFLICT = "POLICY_CHECK_CONFLICT"
    PENDING = "PENDING"
    UNKNOWN_STATE = "UNKNOWN_STATE"


@dataclass(frozen=True)
class Check:
    """One check outcome under a stated scope. Immutable."""

    check: str
    outcome: Outcome
    reason: str
    detail: str = ""
    observed: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.outcome, Outcome):
            raise ValidationError("outcome must be a canonical Outcome")
        if (self.outcome is Outcome.VALID) != (self.reason == R.MATCH.value):
            raise ValidationError("VALID requires reason MATCH and MATCH requires VALID")

    @property
    def is_valid(self) -> bool:
        return self.outcome is Outcome.VALID

    def to_dict(self) -> dict[str, Any]:
        return {"check": self.check, "outcome": self.outcome.value, "reason": self.reason,
                "detail": self.detail, "observed": _jsonable(dict(self.observed))}


def check(name: str, outcome: Outcome, reason: R | str, detail: str = "", **observed: Any) -> Check:
    return Check(name, outcome, reason.value if isinstance(reason, R) else reason, detail, observed)


def ok(name: str, detail: str = "", **observed: Any) -> Check:
    return Check(name, Outcome.VALID, R.MATCH.value, detail, observed)


def from_c01(res: CheckResult, *, name: str | None = None) -> Check:
    """Wrap an unchanged C01 CheckResult; outcome and reason are copied, never reinterpreted."""
    return Check(name or res.check, res.outcome, res.reason.value, res.detail, dict(res.observed))


def require_text(value: object, what: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{what} must be a non-empty string")
    return value


def _finite_number(value: object, what: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"{what} must be a number")
    if not math.isfinite(value):
        raise ValidationError(f"{what} must be finite")
    return float(value)


def require_probability(value: object, what: str) -> float:
    v = _finite_number(value, what)
    if not 0.0 <= v <= 1.0:
        raise ValidationError(f"{what} must lie in [0, 1]")
    return v


def require_positive_number(value: object, what: str, *, allow_zero: bool = False) -> float:
    v = _finite_number(value, what)
    if v < 0 or (v == 0 and not allow_zero):
        raise ValidationError(f"{what} must be {'>= 0' if allow_zero else '> 0'}")
    return v


def _jsonable(value: Any) -> Any:
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, enum.Enum):
        return value.value
    if isinstance(value, Mapping):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        items = [_jsonable(v) for v in value]
        return sorted(items, key=repr) if isinstance(value, (set, frozenset)) else items
    if isinstance(value, float) and not math.isfinite(value):
        return repr(value)
    return value


def snapshot_digest(projection: Any) -> str:
    """SHA-256 over RFC 8785 JCS (C01 Engine B) of a JSON-compatible projection.

    Used to identify an immutable input snapshot. It is a PROTOTYPE identity, not a
    production manifest or package encoding.
    """
    return hashlib.sha256(canonicalize_value(_jsonable(projection))).hexdigest()
