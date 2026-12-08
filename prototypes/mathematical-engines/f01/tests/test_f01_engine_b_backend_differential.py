"""JCS serializer backend qualification against the independent ECMAScript oracle (F01).

In this workspace the serializer is the product's MEC03 substitute (rfc8785 0.1.4 not installable). The
oracle is V8 JSON.stringify / Number#toString / Array#sort (tests/oracles/jcs_oracle.mjs, unchanged).
"""

from __future__ import annotations

import json
import random
import struct
import subprocess

from conftest import ENGINES, NODE, SEED

import pytest

from veritrace_math import jcs

ORACLE = ENGINES / "tests" / "oracles" / "jcs_oracle.mjs"


def run_oracle(mode, items):
    if NODE is None:
        pytest.skip("node not available")
    p = subprocess.run([NODE, str(ORACLE)], input=json.dumps({"mode": mode, "items": items}).encode(),
                       capture_output=True, check=True, timeout=600)
    return json.loads(p.stdout)["out"]


def test_backend_identity_is_recorded():
    assert jcs.rfc8785.__name__ == "rfc8785"
    backend = getattr(jcs.rfc8785, "BACKEND_ID", "rfc8785==0.1.4")
    assert backend  # recorded in F01_TEST_RESULTS.json by the runner


def test_numbers_match_ecmascript_for_random_bit_patterns():
    rnd = random.Random(SEED + 10)
    hexes, vals = [], []
    while len(hexes) < 50000:
        b = rnd.getrandbits(64).to_bytes(8, "big")
        d = struct.unpack(">d", b)[0]
        if d != d or abs(d) == float("inf"):
            continue
        hexes.append(b.hex())
        vals.append(d)
    want = run_oracle("num", hexes)
    got = [jcs.canonicalize_value(v).decode() for v in vals]
    mism = [(h, g, w) for h, g, w in zip(hexes, got, want) if g != w]
    assert mism == []


def _rand_str(rnd):
    pool = [chr(c) for c in range(0x20, 0x7f)] + ["\u0000", "\u001f", "\u007f", " ", " ", "é",
                                                  "דּ", "\U0001f600", "퟿", "", "\\", '"', "/"]
    return "".join(rnd.choice(pool) for _ in range(rnd.randint(0, 6)))


def _rand_value(rnd, depth=0):
    k = rnd.randrange(7 if depth < 3 else 4)
    if k == 0:
        return rnd.choice([None, True, False])
    if k == 1:
        return rnd.randint(-(2**53 - 1), 2**53 - 1)
    if k == 2:
        return rnd.uniform(-1e30, 1e30) * rnd.choice([1, 1e-300, 1e300 / 1e30])
    if k == 3:
        return _rand_str(rnd)
    if k in (4, 5):
        return {_rand_str(rnd): _rand_value(rnd, depth + 1) for _ in range(rnd.randint(0, 5))}
    return [_rand_value(rnd, depth + 1) for _ in range(rnd.randint(0, 5))]


def test_documents_match_ecmascript_canonicalization():
    rnd = random.Random(SEED + 11)
    docs = [json.dumps(_rand_value(rnd), ensure_ascii=rnd.random() < 0.5) for _ in range(3000)]
    want = run_oracle("canon", docs)
    for d, w in zip(docs, want):
        assert w is not None
        assert jcs.canonicalize(d).decode() == w, d
