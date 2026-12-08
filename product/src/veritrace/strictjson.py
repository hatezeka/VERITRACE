"""Strict JSON request-body parsing (F04 / SC-09, CAP input validation).

Python's ``json`` module accepts inputs that two conforming parsers can read differently, or that
no RFC 8259 parser should accept. For request bodies the API therefore rejects, with 400:

* duplicate object member names (``{"tenant":"a","tenant":"b"}``: last-wins is parser specific);
* ``NaN``, ``Infinity`` and ``-Infinity``, and numbers that overflow to a non-finite float;
* integers with more than ``MAX_INT_DIGITS`` digits;
* a UTF-8 byte order mark, invalid UTF-8, and lone UTF-16 surrogates in strings (``"\\ud800"``);
* nesting deeper than ``MAX_DEPTH``.

The mathematical engines keep their own strict JCS parser (``veritrace_math.jcs.parse_strict``); this
module does not change it and is not used for manifests or Registry bodies.
"""

from __future__ import annotations

import json
import math
from typing import Any

MAX_DEPTH = 32
MAX_INT_DIGITS = 20


class StrictJSONError(ValueError):
    """The body is not acceptable JSON. ``reason`` is a stable, non-revealing code."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _pairs(pairs: list[tuple[str, Any]]) -> dict:
    out: dict = {}
    for k, v in pairs:
        if k in out:
            raise StrictJSONError("DUPLICATE_KEY")
        out[k] = v
    return out


def _constant(name: str):
    raise StrictJSONError("NON_FINITE_NUMBER")


def _float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise StrictJSONError("NON_FINITE_NUMBER")
    return value


def _int(text: str) -> int:
    if len(text.lstrip("-")) > MAX_INT_DIGITS:
        raise StrictJSONError("INTEGER_TOO_LARGE")
    return int(text)


def _check(value: Any, max_depth: int) -> None:
    """Iterative depth and string check (no recursion, so no RecursionError on hostile input)."""
    stack = [(value, 1)]
    while stack:
        v, depth = stack.pop()
        if isinstance(v, (dict, list)):
            if depth > max_depth:
                raise StrictJSONError("TOO_DEEP")
            items = v.items() if isinstance(v, dict) else enumerate(v)
            for k, child in items:
                if isinstance(k, str):
                    _check_str(k)
                stack.append((child, depth + 1))
        elif isinstance(v, str):
            _check_str(v)


def _check_str(s: str) -> None:
    try:
        s.encode("utf-8", "strict")
    except UnicodeEncodeError as e:  # lone surrogate from a \\uD8xx escape
        raise StrictJSONError("INVALID_UNICODE") from e


def loads(body: bytes, *, max_depth: int = MAX_DEPTH) -> Any:
    if body.startswith(b"\xef\xbb\xbf"):
        raise StrictJSONError("BYTE_ORDER_MARK")
    try:
        text = body.decode("utf-8", "strict")
    except UnicodeDecodeError as e:
        raise StrictJSONError("INVALID_UTF8") from e
    try:
        value = json.loads(text, object_pairs_hook=_pairs, parse_constant=_constant, parse_float=_float,
                           parse_int=_int)
    except StrictJSONError:
        raise
    except (ValueError, RecursionError) as e:
        raise StrictJSONError("MALFORMED") from e
    _check(value, max_depth)
    return value


def loads_object(body: bytes, *, max_depth: int = MAX_DEPTH) -> dict:
    value = loads(body, max_depth=max_depth)
    if not isinstance(value, dict):
        raise StrictJSONError("NOT_AN_OBJECT")
    return value


def is_json_media_type(content_type: str | None) -> bool:
    """``application/json`` with no parameter, or with ``charset=utf-8`` only."""
    if not content_type:
        return False
    parts = [p.strip() for p in content_type.split(";")]
    if parts[0].lower() != "application/json":
        return False
    for p in parts[1:]:
        if not p:
            continue
        name, _, val = p.partition("=")
        if name.strip().lower() != "charset" or val.strip().strip('"').lower() != "utf-8":
            return False
    return True
