"""Engine B — RFC 8785 JCS (C01-04, C01-11, C01-14)."""

from __future__ import annotations

import hashlib
import json
import math
import random
import struct
from pathlib import Path

import pytest
from conftest import JCS_REPO_VECTORS, VECTORS, load_json, run_node_oracle
from hypothesis import given
from hypothesis import strategies as st

from veritrace_math import jcs
from veritrace_math.outcomes import Outcome, Reason

CYBERPHONE = VECTORS / "third_party" / "jcs-cyberphone"
REPO_VECTORS = load_json(JCS_REPO_VECTORS)["vectors"]


# ---------------------------------------------------------------- repository vectors
@pytest.mark.parametrize("vec", REPO_VECTORS, ids=[v["id"] for v in REPO_VECTORS])
def test_repository_p04_jcs_vectors(vec):
    for text in vec["inputs_utf8"]:
        if vec["expected_jcs_utf8"] is None:
            with pytest.raises(jcs.JCSError):
                jcs.canonicalize(text.encode("utf-8"))
            continue
        out = jcs.canonicalize(text.encode("utf-8"))
        assert out == vec["expected_jcs_utf8"].encode("utf-8")
        assert hashlib.sha256(out).hexdigest() == vec["expected_sha256"]
        assert jcs.verify_jcs_digest(text.encode("utf-8"), vec["expected_sha256"]).is_valid


def test_repository_vector_rejection_reasons():
    with pytest.raises(jcs.DuplicateMember):
        jcs.canonicalize(b'{"x":1,"x":2}')  # J10
    with pytest.raises(jcs.UnsupportedValue):
        jcs.canonicalize(b'{"x":1e400}')  # J11
    with pytest.raises(jcs.UnsupportedValue):
        jcs.canonicalize(b'{"x":NaN}')  # J11


# ---------------------------------------------------------------- third-party vectors
CYBER_CASES = sorted(p.name for p in (CYBERPHONE / "input").glob("*.json"))


@pytest.mark.oracle
@pytest.mark.parametrize("name", CYBER_CASES)
def test_cyberphone_conformance_vectors(name):
    data = (CYBERPHONE / "input" / name).read_bytes()
    expected = (CYBERPHONE / "output" / name).read_bytes().rstrip(b"\n")
    assert jcs.canonicalize(data) == expected


def test_appendix_b_numbers_from_p04_fixture(p0401_fixtures):
    pairs = p0401_fixtures["jcsChecks"]["appendixB"]
    assert len(pairs) == 9
    for bits, expected in pairs:
        (value,) = struct.unpack(">d", bytes.fromhex(bits))
        assert jcs.canonicalize_value(value) == expected.encode()


# ---------------------------------------------------------------- independent Node oracle
EDGE_BITS = [
    "0000000000000000", "8000000000000000", "0000000000000001", "8000000000000001",
    "000fffffffffffff", "0010000000000000", "7fefffffffffffff", "ffefffffffffffff",
    "4340000000000000", "4340000000000001", "433fffffffffffff", "444b1ae4d6e2ef50",
    "444b1ae4d6e2ef4f", "3eb0c6f7a0b5ed8d", "3eb0c6f7a0b5ed8c", "3ff0000000000000",
    "3fb999999999999a", "4415af1d78b58c40", "4415af1d78b58c3f", "3e7ad7f29abcaf48",
]


@pytest.mark.oracle
def test_number_serialization_matches_ecmascript_engine():
    rng = random.Random(8785)
    bits = list(EDGE_BITS)
    while len(bits) < 100_000:
        b = rng.getrandbits(64)
        if (b >> 52) & 0x7FF == 0x7FF:  # NaN / infinity are not JSON
            continue
        bits.append(f"{b:016x}")
    # decimal-exponent sweep around the 1e-7 / 1e21 notation boundaries
    for e in range(-30, 30):
        for m in (1.0, 1.5, 9.999999999999998, 123456789.0):
            bits.append(struct.pack(">d", m * 10.0**e).hex())
    expected = run_node_oracle("num", bits)
    mismatches = []
    for h, exp in zip(bits, expected):
        (value,) = struct.unpack(">d", bytes.fromhex(h))
        got = jcs.canonicalize_value(value).decode()
        if got != exp:
            mismatches.append((h, got, exp))
    assert mismatches == []


def _random_json_value(rng: random.Random, depth: int = 0):
    kind = rng.randrange(8 if depth < 4 else 5)
    if kind == 0:
        return None
    if kind == 1:
        return rng.random() < 0.5
    if kind == 2:
        while True:
            (f,) = struct.unpack(">d", rng.getrandbits(64).to_bytes(8, "big"))
            if math.isfinite(f):
                return f
    if kind == 3:
        return rng.randint(-(2**53), 2**53)
    if kind == 4:
        return _random_text(rng)
    if kind in (5, 6):
        return {_random_text(rng): _random_json_value(rng, depth + 1) for _ in range(rng.randrange(6))}
    return [_random_json_value(rng, depth + 1) for _ in range(rng.randrange(6))]


_ALPHABET = (
    [chr(c) for c in range(0x20)] + list("ab\"\\/ZÅé€ \u007f﻿�")
    + ["\U0001f600", "\U00010000", "\U0010ffff", "", "￿", "é"]
)


def _random_text(rng: random.Random) -> str:
    return "".join(rng.choice(_ALPHABET) for _ in range(rng.randrange(6)))


@pytest.mark.oracle
def test_documents_match_ecmascript_engine():
    rng = random.Random(0x8785)
    texts = []
    for _ in range(3000):
        value = _random_json_value(rng)
        texts.append(json.dumps(value, ensure_ascii=rng.random() < 0.5,
                                indent=rng.choice([None, 1, 2]), allow_nan=False))
    expected = run_node_oracle("canon", texts)
    for text, exp in zip(texts, expected):
        assert exp is not None
        assert jcs.canonicalize(text.encode("utf-8")) == exp.encode("utf-8"), text


# ---------------------------------------------------------------- properties
json_values = st.recursive(
    st.none() | st.booleans() | st.floats(allow_nan=False, allow_infinity=False)
    | st.integers(min_value=-(2**53), max_value=2**53) | st.text(st.characters(exclude_categories=["Cs"]), max_size=8),
    lambda children: st.lists(children, max_size=5)
    | st.dictionaries(st.text(st.characters(exclude_categories=["Cs"]), max_size=6), children, max_size=5),
    max_leaves=25,
)


@given(json_values)
def test_property_idempotent_and_digest_definition(value):
    text = json.dumps(value).encode("utf-8")
    once = jcs.canonicalize(text)
    assert jcs.canonicalize(once) == once
    assert jcs.jcs_sha256(text) == hashlib.sha256(once).digest()
    once.decode("utf-8")  # always valid UTF-8


@given(st.dictionaries(st.text(max_size=5), st.integers(-1000, 1000), min_size=2, max_size=8), st.randoms())
def test_property_member_order_and_whitespace_invariant(obj, rnd):
    items = list(obj.items())
    rnd.shuffle(items)
    reordered = "{" + " , ".join(f"{json.dumps(k)} :\n\t{v}" for k, v in items) + "}\r\n"
    assert jcs.canonicalize(reordered.encode()) == jcs.canonicalize(json.dumps(obj).encode())


@given(st.lists(st.integers(-5, 5), min_size=2, max_size=6))
def test_property_array_order_is_significant(arr):
    rev = list(reversed(arr))
    same = arr == rev
    assert (jcs.canonicalize(json.dumps(arr).encode()) == jcs.canonicalize(json.dumps(rev).encode())) == same


# ---------------------------------------------------------------- explicit edge cases
def test_sorted_key_json_is_not_jcs():
    text = '{"\\ue000":1,"\\ud83d\\ude00":2}'
    python_sorted = json.dumps(json.loads(text), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    assert jcs.canonicalize(text) != python_sorted.encode("utf-8")
    assert jcs.canonicalize(text) == '{"\U0001f600":2,"":1}'.encode("utf-8")


def test_unicode_preserved_without_normalization():
    nfc, nfd = jcs.canonicalize('{"x":"\\u00e9"}'), jcs.canonicalize('{"x":"e\\u0301"}')
    assert nfc != nfd
    assert jcs.canonicalize('"\\u2028\\u007f"') == '" \u007f"'.encode("utf-8")
    assert jcs.canonicalize('"\\u001f\\b\\f\\n\\r\\t"') == b'"\\u001f\\b\\f\\n\\r\\t"'
    assert jcs.canonicalize('"\\/"') == b'"/"'


def test_nested_objects_and_arrays():
    assert jcs.canonicalize('{"b":[{"d":1,"c":[3,{"z":0,"y":0}]}],"a":{}}') == \
        b'{"a":{},"b":[{"c":[3,{"y":0,"z":0}],"d":1}]}'


@pytest.mark.parametrize("text,expected", [
    ("1.0", b"1"), ("-0", b"0"), ("-0.0", b"0"), ("1E2", b"100"), ("1e21", b"1e+21"),
    ("1e20", b"100000000000000000000"), ("0.000001", b"0.000001"), ("1e-7", b"1e-7"),
    ("9007199254740992", b"9007199254740992"),
    # 2**60 exact token; ECMAScript renders shortest round-trip digits padded with zeros
    ("1152921504606846976", b"1152921504606847000"), ("1152921504606847000", b"1152921504606847000"),
    ("48766610556726940", b"48766610556726940"),
    ("5e-324", b"5e-324"), ("1.7976931348623157e308", b"1.7976931348623157e+308"),
    ("0.1", b"0.1"), ("123456789012345678901234567890e-30", b"0.12345678901234568"),
])
def test_numeric_boundaries(text, expected):
    assert jcs.canonicalize(text) == expected


@pytest.mark.parametrize("text,error", [
    ('{"x":1,"x":2}', jcs.DuplicateMember),
    ('{"a":1,"\\u0061":2}', jcs.DuplicateMember),
    ('{"o":{"k":1,"k":1}}', jcs.DuplicateMember),
    ('[{"a":0},{"a":0,"a":0}]', jcs.DuplicateMember),
    ('{"x":NaN}', jcs.UnsupportedValue),
    ('{"x":Infinity}', jcs.UnsupportedValue),
    ('{"x":-Infinity}', jcs.UnsupportedValue),
    ('{"x":1e400}', jcs.UnsupportedValue),
    ('{"x":-1e400}', jcs.UnsupportedValue),
    ('{"x":1e-400}', jcs.UnsupportedValue),
    ('9007199254740993', jcs.UnsupportedValue),
    ("1" * 400, jcs.UnsupportedValue),
    ('"\\ud800"', jcs.UnsupportedValue),
    ('"\\udc00x"', jcs.UnsupportedValue),
    ('{"\\ud83d":1}', jcs.UnsupportedValue),
    ('"\\ude00\\ud83d"', jcs.UnsupportedValue),
    ("", jcs.MalformedJSON),
    ("{", jcs.MalformedJSON),
    ('{"a":1,}', jcs.MalformedJSON),
    ("[1,]", jcs.MalformedJSON),
    ("{'a':1}", jcs.MalformedJSON),
    ("01", jcs.MalformedJSON),
    ('{"a":1} x', jcs.MalformedJSON),
    ('{"a":1}/*c*/', jcs.MalformedJSON),
    ('"\x01"', jcs.MalformedJSON),
    ("﻿{}", jcs.MalformedJSON),
])
def test_rejected_inputs(text, error):
    with pytest.raises(error):
        jcs.canonicalize(text)


@pytest.mark.parametrize("data", [b"\xef\xbb\xbf{}", b'"\xff"', b'"\xc3"', b'"\xed\xa0\x80"', b'"\xc0\xaf"',
                                  "{}".encode("utf-16")])
def test_invalid_utf8_or_bom_bytes_rejected(data):
    with pytest.raises(jcs.MalformedJSON):
        jcs.canonicalize(data)


def test_nesting_beyond_interpreter_limit_is_rejected_not_crashing():
    with pytest.raises(jcs.UnsupportedValue):
        jcs.canonicalize("[" * 100_000 + "]" * 100_000)


def test_canonicalize_value_rejects_non_json_python_values():
    for bad in ({1: "int key"}, {"s": {1, 2}}, float("nan"), b"bytes", 2**60 + 1):
        with pytest.raises(jcs.UnsupportedValue):
            jcs.canonicalize_value(bad)
    with pytest.raises(TypeError):
        jcs.parse_strict(12)  # type: ignore[arg-type]


def test_verify_jcs_digest_outcomes():
    good = jcs.jcs_sha256(b'{"a":1}')
    assert jcs.verify_jcs_digest(b'{ "a" : 1 }', good).is_valid
    r = jcs.verify_jcs_digest(b'{"a":2}', good)
    assert (r.outcome, r.reason) == (Outcome.INVALID, Reason.CONTENT_MISMATCH)
    assert jcs.verify_jcs_digest(b'{"a":', good).reason is Reason.MALFORMED_INPUT
    assert jcs.verify_jcs_digest(b'{"a":1,"a":1}', good).reason is Reason.UNSUPPORTED_REPRESENTATION
    assert jcs.verify_jcs_digest(b'{"a":1}', None).outcome is Outcome.MISSING
    assert jcs.verify_jcs_digest(b'{"a":1}', "zz").reason is Reason.MALFORMED_REFERENCE


def test_cyberphone_vectors_are_all_exercised():
    assert len(CYBER_CASES) == 6 and all((CYBERPHONE / "output" / n).exists() for n in CYBER_CASES)
    assert Path(CYBERPHONE / "LICENSE").exists()
