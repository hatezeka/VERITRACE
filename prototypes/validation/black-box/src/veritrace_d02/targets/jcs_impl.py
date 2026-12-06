"""Target-side RFC 8785 canonicalizer written independently of the evaluator oracle (which uses the
``rfc8785`` package). Used by the BB-03 and BB-17 fixture targets."""
from __future__ import annotations

import json
from decimal import Decimal

MAX_SAFE = 2 ** 53


class CanonError(ValueError):
    pass


def _pairs_strict(pairs):
    seen = set()
    for k, _ in pairs:
        if k in seen:
            raise CanonError("duplicate member")
        seen.add(k)
    return dict(pairs)


def _bad_const(tok):
    raise CanonError("non-finite")


def parse(data: bytes, *, strict_duplicates: bool = True):
    if data[:3] == b"\xef\xbb\xbf":
        raise CanonError("bom")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CanonError("utf-8") from exc
    try:
        return json.loads(text, object_pairs_hook=_pairs_strict if strict_duplicates else None,
                          parse_constant=_bad_const)
    except CanonError:
        raise
    except ValueError as exc:
        raise CanonError("json") from exc


def es_number(x) -> str:
    if isinstance(x, bool):
        raise CanonError("bool is not a number")
    if isinstance(x, int):
        if abs(x) > MAX_SAFE:
            raise CanonError("integer outside I-JSON range")
        x = float(x)
    if x != x or x in (float("inf"), float("-inf")):
        raise CanonError("non-finite")
    if x == 0:
        return "0"
    sign = "-" if x < 0 else ""
    t = Decimal(repr(abs(x))).as_tuple()
    digits = "".join(map(str, t.digits)).rstrip("0") or "0"
    stripped = len("".join(map(str, t.digits))) - len(digits)
    exp = t.exponent + stripped
    k = len(digits)
    n = k + exp
    if k <= n <= 21:
        s = digits + "0" * (n - k)
    elif 0 < n <= 21:
        s = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        s = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        es = ("+" if e >= 0 else "-") + str(abs(e))
        s = (digits + "e" + es) if k == 1 else (digits[0] + "." + digits[1:] + "e" + es)
    return sign + s


_ESC = {0x08: "\\b", 0x09: "\\t", 0x0A: "\\n", 0x0C: "\\f", 0x0D: "\\r", 0x22: '\\"', 0x5C: "\\\\"}


def es_string(s: str) -> str:
    out = ['"']
    for ch in s:
        o = ord(ch)
        if 0xD800 <= o <= 0xDFFF:
            raise CanonError("lone surrogate")
        if o in _ESC:
            out.append(_ESC[o])
        elif o < 0x20:
            out.append("\\u%04x" % o)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def utf16_key(k: str) -> bytes:
    return k.encode("utf-16-be", "surrogatepass")


def serialize(v, key_sort=utf16_key, string=es_string) -> str:
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, (int, float)):
        return es_number(v)
    if isinstance(v, str):
        return string(v)
    if isinstance(v, list):
        return "[" + ",".join(serialize(x, key_sort, string) for x in v) + "]"
    if isinstance(v, dict):
        items = sorted(v.items(), key=lambda kv: key_sort(kv[0]))
        return "{" + ",".join(string(k) + ":" + serialize(x, key_sort, string) for k, x in items) + "}"
    raise CanonError("unsupported type")


def canonical_bytes(data: bytes) -> bytes:
    return serialize(parse(data)).encode("utf-8")
