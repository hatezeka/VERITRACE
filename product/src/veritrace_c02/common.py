"""Shared value types and strict input validation for the CLAUDE.C02 engines.

Prototype only. Identifiers are opaque, tenant-qualified strings; times are
integers in a caller-defined unit (for example milliseconds since an epoch).
The engines never read a clock: every time is an explicit input.
"""

from __future__ import annotations

from dataclasses import dataclass

from veritrace_math.digest import MalformedDigest, parse_digest

MAX_ID_LENGTH = 256
MAX_SEQUENCE = 2**64 - 1  # unsigned 64-bit sequence space; wraparound is NOT inferred


class ValidationError(ValueError):
    """Malformed input. The engines convert this into an explicit rejection result."""


def require_id(value: object, what: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValidationError(f"{what} must be a non-empty string")
    if len(value) > MAX_ID_LENGTH:
        raise ValidationError(f"{what} exceeds {MAX_ID_LENGTH} characters")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        raise ValidationError(f"{what} contains a control character")
    return value


def require_int(value: object, what: str, *, minimum: int | None = None, maximum: int | None = None) -> int:
    # bool is a subclass of int and is refused explicitly.
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{what} must be an integer")
    if minimum is not None and value < minimum:
        raise ValidationError(f"{what} must be >= {minimum}")
    if maximum is not None and value > maximum:
        raise ValidationError(f"{what} must be <= {maximum}")
    return value


def require_digest(value: object, what: str) -> bytes:
    """32-byte SHA-256 digest; accepts 32 bytes or 64 hex characters (C01 `parse_digest`)."""
    try:
        return parse_digest(value)  # type: ignore[arg-type]
    except (MalformedDigest, TypeError) as e:
        raise ValidationError(f"{what}: {e}") from None


def require_sequence(value: object, what: str = "sequence") -> int:
    return require_int(value, what, minimum=0, maximum=MAX_SEQUENCE)


@dataclass(frozen=True, order=True)
class Interval:
    """Closed time interval [lo, hi] with lo <= hi (clock uncertainty envelope).

    Overlapping intervals are never ordered: only `definitely_before` is a
    definite statement (O05: no precise total timeline from overlapping clocks).
    """

    lo: int
    hi: int

    def __post_init__(self) -> None:
        require_int(self.lo, "interval.lo")
        require_int(self.hi, "interval.hi")
        if self.lo > self.hi:
            raise ValidationError("interval.lo must be <= interval.hi")

    def definitely_before(self, other: "Interval") -> bool:
        return self.hi < other.lo

    def overlaps(self, other: "Interval") -> bool:
        return not (self.hi < other.lo or other.hi < self.lo)

    def to_list(self) -> list[int]:
        return [self.lo, self.hi]
