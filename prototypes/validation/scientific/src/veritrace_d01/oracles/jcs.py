"""RFC 8785 JSON Canonicalization Scheme oracle, written for D01 from the RFC text.

Independent of Package C's ``veritrace_math.jcs`` (which wraps the ``rfc8785`` package).
Validated against the cyberphone reference vectors pinned in Package C's published tree
and against the repository's P04 JCS vectors.

Strict input profile: duplicate member names, NaN/Infinity, numbers that overflow to
infinity and lone surrogates are rejected (``JcsError``).
"""
from __future__ import annotations

import json
import math
from decimal import Decimal


class JcsError(ValueError):
    pass


def _reject_constant(name: str):
    raise JcsError(f"non-finite number literal {name}")


def _pairs(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise JcsError(f"duplicate member name {k!r}")
        obj[k] = v
    return obj


def _parse_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise JcsError(f"number {text} is not a finite IEEE-754 double")
    return value


def _parse_int(text: str) -> float:
    return _parse_float(text)


def parse_strict(data: bytes | str):
    if isinstance(data, bytes):
        try:
            data = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise JcsError("input is not UTF-8") from exc
    try:
        return json.loads(data, object_pairs_hook=_pairs, parse_constant=_reject_constant,
                          parse_float=_parse_float, parse_int=_parse_int)
    except JcsError:
        raise
    except (ValueError, RecursionError) as exc:
        raise JcsError(f"invalid JSON: {exc}") from exc


def serialize_number(x: float) -> str:
    """ECMAScript Number::toString for finite doubles (RFC 8785 §3.2.2.3)."""
    if isinstance(x, bool) or not isinstance(x, (int, float)):
        raise JcsError("not a number")
    x = float(x)
    if not math.isfinite(x):
        raise JcsError("non-finite number")
    if x == 0:
        return "0"
    sign = "-" if x < 0 else ""
    t = Decimal(repr(abs(x))).as_tuple()  # Python repr is the shortest round-tripping decimal
    # normalise: value = int(digits) * 10**exp with trailing zeros stripped
    raw = "".join(map(str, t.digits))
    exp = t.exponent
    stripped = raw.lstrip("0")
    while stripped.endswith("0") and len(stripped) > 1:
        stripped = stripped[:-1]
        exp += 1
    digits = stripped
    k = len(digits)
    n = exp + k  # value = 0.digits * 10**n
    if k <= n <= 21:
        s = digits + "0" * (n - k)
    elif 0 < n <= 21:
        s = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        s = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        es = ("+" if e >= 0 else "-") + str(abs(e))
        s = (digits if k == 1 else digits[0] + "." + digits[1:]) + "e" + es
    return sign + s


_ESC = {0x08: "\\b", 0x09: "\\t", 0x0A: "\\n", 0x0C: "\\f", 0x0D: "\\r", 0x22: '\\"', 0x5C: "\\\\"}


def serialize_string(s: str) -> str:
    out = ['"']
    for ch in s:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            raise JcsError("lone surrogate in string")
        if cp in _ESC:
            out.append(_ESC[cp])
        elif cp < 0x20:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _utf16_key(k: str) -> bytes:
    return k.encode("utf-16-be", "surrogatepass")


def serialize(value) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, (int, float)):
        return serialize_number(value)
    if isinstance(value, str):
        return serialize_string(value)
    if isinstance(value, list):
        return "[" + ",".join(serialize(v) for v in value) + "]"
    if isinstance(value, dict):
        for k in value:
            if not isinstance(k, str):
                raise JcsError("object keys must be strings")
        items = sorted(value.items(), key=lambda kv: _utf16_key(kv[0]))
        return "{" + ",".join(serialize_string(k) + ":" + serialize(v) for k, v in items) + "}"
    raise JcsError(f"unsupported type {type(value).__name__}")


def canonicalize(data: bytes | str) -> bytes:
    return serialize(parse_strict(data)).encode("utf-8")


def canonical_sha256(data: bytes | str) -> str:
    import hashlib  # noqa: PLC0415

    return hashlib.sha256(canonicalize(data)).hexdigest()
