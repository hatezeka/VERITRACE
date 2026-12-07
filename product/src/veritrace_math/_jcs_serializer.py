"""RFC 8785 serializer used only when the pinned ``rfc8785`` 0.1.4 package is absent.

MEC03 adaptation. It exposes the subset of the ``rfc8785`` API that ``jcs.py``
uses (``dumps`` and ``CanonicalizationError``), so the qualified Package C
parsing boundary and admission policy are unchanged.

Serialization rules (RFC 8785 section 3.2):
* object members sorted by UTF-16 code units, arrays in order;
* strings escaped exactly as ECMAScript ``JSON.stringify`` (``\\b \\t \\n \\f \\r``,
  other C0 controls as lower-case ``\\u00xx``, ``"`` and ``\\``; everything else literal);
* numbers rendered with ECMAScript ``Number::toString`` (ECMA-262 7.1.12.1),
  using Python's shortest round-trip digits; ``-0`` renders as ``0``;
* integers outside +/-(2**53 - 1) and non-finite floats are refused, matching rfc8785.

Differential evidence: product/tests/engines/test_jcs_serializer.py compares this
module with the independent Node.js oracle and the Cyberphone vectors.
"""

from __future__ import annotations

import math
from typing import Any

BACKEND_ID = "veritrace_math._jcs_serializer/1 (MEC03 substitute for rfc8785==0.1.4)"
_MAX_SAFE_INT = 2**53 - 1


class CanonicalizationError(ValueError):
    """Value outside the RFC 8785 / I-JSON domain."""


class IntegerDomainError(CanonicalizationError):
    pass


class FloatDomainError(CanonicalizationError):
    pass


_ESCAPES = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\t": "\\t", "\n": "\\n", "\f": "\\f", "\r": "\\r"}


def _string(s: str) -> str:
    out = ['"']
    for ch in s:
        esc = _ESCAPES.get(ch)
        if esc is not None:
            out.append(esc)
        elif ord(ch) < 0x20:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def es_number(x: float) -> str:
    """ECMAScript Number::toString for a finite double."""
    if not math.isfinite(x):
        raise FloatDomainError(f"{x!r} is not a finite number")
    if x == 0:
        return "0"
    sign = "-" if x < 0 else ""
    r = repr(abs(x))
    mant, _, exp_s = r.partition("e")
    exp = int(exp_s) if exp_s else 0
    ip, _, fp = mant.partition(".")
    digits = ip + fp
    point = len(ip) + exp
    stripped = digits.lstrip("0")
    point -= len(digits) - len(stripped)
    digits = stripped.rstrip("0")
    k, n = len(digits), point
    if k <= n <= 21:
        return sign + digits + "0" * (n - k)
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + "0" * (-n) + digits
    e = n - 1
    exp_text = ("+" if e >= 0 else "-") + str(abs(e))
    if k == 1:
        return sign + digits + "e" + exp_text
    return sign + digits[0] + "." + digits[1:] + "e" + exp_text


def _utf16_key(s: str) -> bytes:
    return s.encode("utf-16-be", errors="surrogatepass")


def _serialize(value: Any, out: list[str]) -> None:
    # Iterative-safe enough for the bounded manifests VERITRACE emits; deep input is
    # bounded by the strict parser (RecursionError is mapped by jcs.py).
    if value is None:
        out.append("null")
    elif value is True:
        out.append("true")
    elif value is False:
        out.append("false")
    elif isinstance(value, int):
        if not -_MAX_SAFE_INT <= value <= _MAX_SAFE_INT:
            raise IntegerDomainError(f"integer {value} outside the I-JSON safe range")
        out.append(str(value))
    elif isinstance(value, float):
        out.append(es_number(value))
    elif isinstance(value, str):
        out.append(_string(value))
    elif isinstance(value, (list, tuple)):
        out.append("[")
        for i, item in enumerate(value):
            if i:
                out.append(",")
            _serialize(item, out)
        out.append("]")
    elif isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise CanonicalizationError(f"object key {key!r} is not a string")
        out.append("{")
        for i, key in enumerate(sorted(value, key=_utf16_key)):
            if i:
                out.append(",")
            out.append(_string(key))
            out.append(":")
            _serialize(value[key], out)
        out.append("}")
    else:
        raise CanonicalizationError(f"unsupported type {type(value).__name__}")


def dumps(value: Any) -> bytes:
    """Return the RFC 8785 canonical UTF-8 bytes of ``value``."""
    out: list[str] = []
    _serialize(value, out)
    try:
        return "".join(out).encode("utf-8")
    except UnicodeEncodeError as e:
        raise CanonicalizationError("string contains an unpaired surrogate") from e
