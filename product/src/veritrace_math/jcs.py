"""Engine B — RFC 8785 JSON Canonicalization Scheme (JCS) and H_M.

Canonical basis: CRYPTOGRAPHIC_VERIFICATION_SPECIFICATION.md (recursive UTF-16
property ordering, array order, ECMAScript number rendering, Unicode preserved
without normalization, JSON escaping, UTF-8; reject duplicate properties,
non-finite numbers and invalid Unicode at the boundary; generic sorted JSON is
not JCS) and EVIDENCE_LIFECYCLE_SPECIFICATION.md (H_M = SHA-256(JCS(M))).

Serialization is delegated to the established `rfc8785` package (Trail of Bits,
Apache-2.0, pinned 0.1.4). That package only serializes Python values, so the
strict *parsing boundary* below is implemented here.

Number admission at the parsing boundary (LOCAL PROTOTYPE POLICY, see report
open decision OD-JCS-1): every JSON number is converted to an IEEE 754 double,
as RFC 8785 section 3.2.2.3 requires. The prototype additionally REJECTS
  * tokens that overflow to +/-infinity (RFC 8785 section 3.1, J11),
  * NaN / Infinity / -Infinity literals (not JSON),
  * integer tokens that would be silently rounded, i.e. neither exactly
    representable as a double nor the ECMAScript shortest rendering of their
    nearest double (the form JCS itself emits above 2**53), and
  * non-zero tokens that underflow to zero,
because each would let two distinct submitted values share one commitment.
Ordinary decimal-fraction rounding (e.g. 0.1) is accepted, as in ECMAScript.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any

try:  # MEC03 adaptation (see product/PROVENANCE.md): prefer the pinned upstream serializer.
    import rfc8785
except ModuleNotFoundError:  # laboratory environments where rfc8785 0.1.4 cannot be installed
    from . import _jcs_serializer as rfc8785  # type: ignore[no-redef]

JCS_BACKEND = getattr(rfc8785, "BACKEND_ID", "rfc8785==0.1.4")

from .digest import MalformedDigest, digests_equal, parse_digest
from .outcomes import CheckResult, Outcome, Reason, result, valid

_UTF8_BOM = b"\xef\xbb\xbf"
_NONZERO_MANTISSA = re.compile(r"[1-9]")


class JCSError(ValueError):
    """Base class for inputs that cannot be canonicalized."""


class MalformedJSON(JCSError):
    """Not well-formed UTF-8 JSON text."""


class DuplicateMember(JCSError):
    """An object contains the same member name twice (after unescaping)."""


class UnsupportedValue(JCSError):
    """Well-formed JSON outside the RFC 8785 / I-JSON domain admitted here."""


def _reject_constant(token: str) -> Any:
    raise UnsupportedValue(f"non-finite literal {token!r} is not JSON")


def _parse_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise UnsupportedValue(f"number {token!r} overflows IEEE 754 double")
    mantissa = token.lower().split("e", 1)[0]
    if value == 0.0 and _NONZERO_MANTISSA.search(mantissa):
        raise UnsupportedValue(f"non-zero number {token!r} underflows to zero")
    return value


def _parse_int(token: str) -> float:
    n = int(token)
    try:
        value = float(n)
    except OverflowError as e:
        raise UnsupportedValue(f"integer {token[:40]!r} overflows IEEE 754 double") from e
    if int(value) == n:
        return value  # exactly representable
    # Above 2**53 JCS itself emits the ECMAScript shortest round-trip digits
    # (e.g. 2**60 -> "1152921504606847000"), which are not exact. Accept such a
    # token only if it IS that canonical rendering of its nearest double, so
    # canonical output re-parses (idempotence) while e.g. 9007199254740993,
    # which would silently become ...992, is still rejected.
    if rfc8785.dumps(value).decode("ascii") == token:
        return value
    raise UnsupportedValue(f"integer {token[:40]!r} is not representable as a double without silent rounding")


def _pairs_no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise DuplicateMember(f"duplicate member name {key!r}")
        out[key] = value
    return out


def _check_unicode(value: Any) -> None:
    """Reject lone surrogates anywhere (strings and member names), iteratively."""
    stack = [value]
    while stack:
        v = stack.pop()
        if isinstance(v, str):
            try:
                v.encode("utf-8")
            except UnicodeEncodeError as e:
                raise UnsupportedValue("string contains an unpaired surrogate") from e
        elif isinstance(v, dict):
            for k, item in v.items():
                stack.append(k)
                stack.append(item)
        elif isinstance(v, list):
            stack.extend(v)


def parse_strict(data: bytes | bytearray | memoryview | str) -> Any:
    """Parse JSON text at the strict JCS boundary. Raises a JCSError subclass."""
    if isinstance(data, (bytes, bytearray, memoryview)):
        raw = bytes(data)
        if raw.startswith(_UTF8_BOM):
            raise MalformedJSON("byte order mark is not permitted")
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as e:
            raise MalformedJSON(f"input is not valid UTF-8: {e.reason}") from e
    elif isinstance(data, str):
        text = data
        if text.startswith("﻿"):
            raise MalformedJSON("byte order mark is not permitted")
    else:
        raise TypeError(f"JSON text must be bytes or str, got {type(data).__name__}")
    try:
        value = json.loads(
            text,
            object_pairs_hook=_pairs_no_duplicates,
            parse_constant=_reject_constant,
            parse_float=_parse_float,
            parse_int=_parse_int,
        )
    except JCSError:
        raise
    except RecursionError as e:
        raise UnsupportedValue("nesting depth exceeds interpreter limit") from e
    except ValueError as e:  # json.JSONDecodeError is a ValueError
        raise MalformedJSON(str(e)) from e
    _check_unicode(value)
    return value


def canonicalize_value(value: Any) -> bytes:
    """RFC 8785 serialization of an already-parsed value (UTF-8 bytes)."""
    _check_unicode(value)
    try:
        return rfc8785.dumps(value)
    except rfc8785.CanonicalizationError as e:
        raise UnsupportedValue(str(e)) from e
    except RecursionError as e:
        raise UnsupportedValue("nesting depth exceeds interpreter limit") from e


def canonicalize(data: bytes | bytearray | memoryview | str) -> bytes:
    """Strictly parse JSON text and return its RFC 8785 canonical UTF-8 bytes."""
    return canonicalize_value(parse_strict(data))


def jcs_sha256(data: bytes | bytearray | memoryview | str) -> bytes:
    """H_M = SHA-256(JCS(M)) for JSON text M."""
    return hashlib.sha256(canonicalize(data)).digest()


def verify_jcs_digest(data: bytes | str, expected_sha256: object) -> CheckResult:
    """Verify SHA-256(JCS(data)) against an expected digest."""
    check = "rfc8785_sha256"
    try:
        actual = jcs_sha256(data)
    except MalformedJSON as e:
        return result(check, Outcome.INDETERMINATE, Reason.MALFORMED_INPUT, str(e))
    except JCSError as e:
        return result(check, Outcome.INDETERMINATE, Reason.UNSUPPORTED_REPRESENTATION, str(e))
    if expected_sha256 is None:
        return result(check, Outcome.MISSING, Reason.MISSING_REFERENCE,
                      "no expected digest supplied", actual_sha256=actual.hex())
    try:
        exp = parse_digest(expected_sha256)  # type: ignore[arg-type]
    except MalformedDigest as e:
        return result(check, Outcome.INDETERMINATE, Reason.MALFORMED_REFERENCE, str(e),
                      actual_sha256=actual.hex())
    if not digests_equal(actual, exp):
        return result(check, Outcome.INVALID, Reason.CONTENT_MISMATCH, "canonical manifest digest differs",
                      actual_sha256=actual.hex(), expected_sha256=exp.hex())
    return valid(check, "canonical manifest digest matches", sha256=actual.hex())
