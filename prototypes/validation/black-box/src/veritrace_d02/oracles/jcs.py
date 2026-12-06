"""Independent RFC 8785 (JCS) oracle.

Canonicalization uses the third-party ``rfc8785`` package (hash-pinned), which shares no code with
the fixture targets. Strict parsing (duplicate members, invalid UTF-8, BOM, NaN/Infinity, lone
surrogates) is implemented here. Integers outside the I-JSON safe range +/-(2^53 - 1) are classified
OD_JCS_1 (unresolved admission policy) and never scored. (A first version used +/-2^53; property-based
testing found that 2^53 itself is outside the RFC 8785 / I-JSON safe domain.)
"""
from __future__ import annotations

import hashlib
import json

import rfc8785

LIMIT = 2 ** 53 - 1


class Malformed(ValueError):
    pass


class OdJcs1(ValueError):
    pass


def _pairs(pairs):
    keys = [k for k, _ in pairs]
    if len(set(keys)) != len(keys):
        raise Malformed("duplicate member")
    return dict(pairs)


def _const(tok):
    raise Malformed(f"non-finite number {tok}")


def _walk(v):
    if isinstance(v, dict):
        for k, x in v.items():
            _walk(k)
            _walk(x)
    elif isinstance(v, list):
        for x in v:
            _walk(x)
    elif isinstance(v, str):
        if any(0xD800 <= ord(c) <= 0xDFFF for c in v):
            raise Malformed("lone surrogate")
    elif isinstance(v, bool) or v is None:
        return
    elif isinstance(v, int):
        if abs(v) > LIMIT:
            raise OdJcs1("integer outside +/-(2^53 - 1)")


def parse_strict(data: bytes):
    if data.startswith(b"\xef\xbb\xbf"):
        raise Malformed("byte order mark")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise Malformed("invalid UTF-8") from exc
    try:
        v = json.loads(text, object_pairs_hook=_pairs, parse_constant=_const)
    except Malformed:
        raise
    except ValueError as exc:
        raise Malformed("invalid JSON") from exc
    _walk(v)
    return v


def classify(data: bytes) -> tuple[str, str | None]:
    """Return (class, sha256-of-canonical) with class in VALID_JSON | MALFORMED | OD_JCS_1."""
    try:
        v = parse_strict(data)
    except Malformed:
        return "MALFORMED", None
    except OdJcs1:
        return "OD_JCS_1", None
    try:
        return "VALID_JSON", hashlib.sha256(rfc8785.dumps(v)).hexdigest()
    except rfc8785.IntegerDomainError:  # defensive: never raise from the oracle
        return "OD_JCS_1", None


def canonical_digest(value) -> str:
    return hashlib.sha256(rfc8785.dumps(value)).hexdigest()


# RFC 8785 section 3.2.2 / 3.2.3 examples (sorting and number serialisation).
_SORT_INPUT = {chr(0x20AC): "Euro Sign", chr(13): "Carriage Return", chr(0xFB33): "Hebrew Letter Dalet With Dagesh",
               "1": "One", chr(0x1F600): "Emoji: Grinning Face", chr(0x80): "Control",
               chr(0xF6): "Latin Small Letter O With Diaeresis"}
KNOWN = [
    ({"numbers": [333333333.33333329, 1e30, 4.50, 2e-3, 0.000000000000000000000000001]},
     b'{"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27]}'),
    # RFC 8785 3.2.3: members sorted by UTF-16 code units; the expected text is written out by hand.
    (_SORT_INPUT, ('{"' + chr(92) + 'r":"Carriage Return","1":"One","' + chr(0x80) + '":"Control","' + chr(0xF6)
                   + '":"Latin Small Letter O With Diaeresis","' + chr(0x20AC) + '":"Euro Sign","' + chr(0x1F600)
                   + '":"Emoji: Grinning Face","' + chr(0xFB33) + '":"Hebrew Letter Dalet With Dagesh"}').encode()),
    ({"literals": [None, True, False]}, b'{"literals":[null,true,false]}'),
]


def selfcheck() -> list[dict]:
    out = [{"name": f"rfc8785-example-{i}", "ok": rfc8785.dumps(v) == exp} for i, (v, exp) in enumerate(KNOWN)]
    out.append({"name": "duplicate-member-rejected", "ok": classify(b'{"a":1,"a":1}')[0] == "MALFORMED"})
    out.append({"name": "lone-surrogate-rejected", "ok": classify(b'{"a":"\\ud800"}')[0] == "MALFORMED"})
    out.append({"name": "large-int-od-jcs-1", "ok": classify(b'{"a":9007199254740993}')[0] == "OD_JCS_1"})
    out.append({"name": "boundary-2^53-od-jcs-1", "ok": classify(b'{"a":9007199254740992}')[0] == "OD_JCS_1"})
    out.append({"name": "boundary-2^53-minus-1-valid", "ok": classify(b'{"a":-9007199254740991}')[0] == "VALID_JSON"})
    out.append({"name": "equivalent-forms-equal", "ok":
                classify(b'{"b":1e2,"a":"\\u00e9"}')[1] == classify('{ "a":"é", "b":100 }'.encode())[1]})
    return out
