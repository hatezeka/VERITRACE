"""Differential and known-answer evidence for the MEC03 RFC 8785 serializer substitute.

Oracles (independent of the Python implementation):
* Node.js ECMAScript JSON.stringify / Number#toString (tests/engines/oracles/jcs_oracle.mjs)
* Cyberphone JCS reference vectors (vendored with per-file SHA-256 provenance)
"""

from __future__ import annotations

import json
import random
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

from veritrace_math import _jcs_serializer as ser
from veritrace_math import jcs

HERE = Path(__file__).resolve().parent
VECTORS = HERE / "vectors" / "third_party" / "jcs-cyberphone"
NODE = shutil.which("node")


def node_oracle(mode: str, items: list) -> list:
    if NODE is None:
        pytest.skip("node not available for the independent JCS oracle")
    proc = subprocess.run(
        [NODE, str(HERE / "oracles" / "jcs_oracle.mjs")],
        input=json.dumps({"mode": mode, "items": items}).encode(),
        capture_output=True, check=True, timeout=300,
    )
    return json.loads(proc.stdout)["out"]


@pytest.mark.parametrize("name", sorted(p.name for p in (VECTORS / "input").glob("*.json")))
def test_cyberphone_vectors(name):
    raw = (VECTORS / "input" / name).read_bytes()
    expected = (VECTORS / "output" / name).read_bytes()
    assert jcs.canonicalize(raw) == expected


def _random_doubles(n: int, seed: int) -> list[float]:
    rng = random.Random(seed)
    out: list[float] = []
    while len(out) < n:
        bits = rng.getrandbits(64)
        (x,) = struct.unpack(">d", bits.to_bytes(8, "big"))
        if x == x and x not in (float("inf"), float("-inf")):
            out.append(x)
    # Boundaries of the ECMAScript rendering branches.
    out += [1e21, 1e20, 123456789012345680000.0, 1e-6, 1e-7, 0.000001234, 5e-324,
            1.7976931348623157e308, 2.0**53, 2.0**53 + 2, -0.0, 0.1, 0.5, 100.0, 1.5e300, 4.35, 333333333.3333333]
    return out


def test_number_rendering_matches_ecmascript_oracle():
    xs = _random_doubles(20000, seed=20261207)
    hexes = [struct.pack(">d", x).hex() for x in xs]
    expected = node_oracle("num", hexes)
    mismatches = [(x, ser.es_number(x), e) for x, e in zip(xs, expected) if ser.es_number(x) != e]
    assert mismatches == []


def test_structures_match_ecmascript_oracle():
    rng = random.Random(7)
    alphabet = ["a", "b", "€", "\U0001F600", "é", "\n", "\u0001", '"', "\\", " ", "z", "￿", "\u0080"]
    docs = []
    for _ in range(400):
        obj = {}
        for _ in range(rng.randint(0, 6)):
            key = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 4)))
            obj[key] = rng.choice([None, True, False, rng.random() * 10 ** rng.randint(-8, 25),
                                    "".join(rng.choice(alphabet) for _ in range(5)), [1, 2.5, "x"], {"n": -0.0}])
        docs.append(json.dumps(obj, ensure_ascii=rng.random() < 0.5))
    expected = node_oracle("canon", docs)
    got = [jcs.canonicalize(d).decode() for d in docs]
    assert got == expected


def test_refuses_out_of_domain_values():
    with pytest.raises(ser.CanonicalizationError):
        ser.dumps(2**53)
    with pytest.raises(ser.CanonicalizationError):
        ser.dumps(float("nan"))
    with pytest.raises(ser.CanonicalizationError):
        ser.dumps({1: "x"})
    with pytest.raises(jcs.UnsupportedValue):
        jcs.canonicalize_value({"a": "\ud800"})


def test_duplicate_members_rejected_at_parse_boundary():
    with pytest.raises(jcs.DuplicateMember):
        jcs.canonicalize(b'{"a":1,"a":2}')


def test_f01_integer_value_admission_checks_fraction_and_exponent_spellings():
    for token in (b"9007199254740993.0", b"9007199254740993e0"):
        with pytest.raises(jcs.UnsupportedValue, match="without silent rounding"):
            jcs.canonicalize(token)
        assert jcs.canonicalize(token, admission=jcs.ADMISSION_C01_LEGACY) == b"9007199254740992"
    assert jcs.canonicalize(b"100000000000000000000000") == jcs.canonicalize(b"1e23")
    assert jcs.canonicalize(b"333333333.33333329") == b"333333333.3333333"
    with pytest.raises(jcs.UnsupportedValue, match="overflows IEEE 754 double"):
        jcs.canonicalize(b"9" * 5000)
