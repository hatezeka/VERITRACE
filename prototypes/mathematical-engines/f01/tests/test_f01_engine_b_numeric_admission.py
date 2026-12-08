"""F01-NUM-01 / F01-NUM-03 correction of Engine B number admission, and the rejected experiment F01-EXP-01."""

from __future__ import annotations

import random
import struct

import pytest
from conftest import SEED, VECTORS, node_eval

from veritrace_f01.experiments import shortest_roundtrip_admission as EXP
from veritrace_math import jcs

LEGACY = jcs.ADMISSION_C01_LEGACY


def canon(tok: str, admission=jcs.DEFAULT_ADMISSION) -> bytes:
    return jcs.canonicalize(f"[{tok}]".encode(), admission=admission)


# ------------------------------------------------------------------ the confirmed discrepancy (negative)
SYNTAX_VARIANTS = ["9007199254740993", "9007199254740993.0", "9007199254740993e0", "9007199254740993E+0",
                   "90071992547409930e-1", "900719925474099.3e1", "-9007199254740993.000",
                   "123456789012345678901234567890", "123456789012345678901234567890.0", "1.2345678901234567890123e29"]


@pytest.mark.parametrize("tok", SYNTAX_VARIANTS)
def test_silently_rounded_integer_value_rejected_in_every_syntax(tok):
    with pytest.raises(jcs.UnsupportedValue):
        canon(tok)


@pytest.mark.parametrize("tok", [t for t in SYNTAX_VARIANTS if not t.lstrip("-").isdigit()])
def test_legacy_profile_reproduces_the_historical_discrepancy(tok):
    """Preserved historical behaviour: the C01 profile admitted the non-integer-syntax spellings."""
    canon(tok, LEGACY)


@pytest.mark.parametrize("tok,expected", [
    ("9007199254740992", b"[9007199254740992]"), ("9007199254740992.0", b"[9007199254740992]"),
    ("1152921504606846976", b"[1152921504606847000]"), ("1152921504606847000", b"[1152921504606847000]"),
    ("1.152921504606847e18", b"[1152921504606847000]"), ("1E30", b"[1e+30]"), ("48766610556726940", b"[48766610556726940]"),
    ("0.1", b"[0.1]"), ("333333333.33333329", b"[333333333.3333333]"), ("3.141592653589793238462643383279",
                                                                        b"[3.141592653589793]"),
    ("5e-324", b"[5e-324]"), ("-0", b"[0]"), ("-0.0", b"[0]"), ("0e-400", b"[0]"),
    ("1.7976931348623157e308", b"[1.7976931348623157e+308]"),
    ("100000000000000000000000", b"[1e+23]"), ("1000000000000000000000000000000", b"[1e+30]"),
])
def test_admitted_boundaries(tok, expected):
    assert canon(tok) == expected


@pytest.mark.parametrize("tok", ["1e400", "-1e400", "1e-400", "2e-324", "1" * 400, "1" * 5000])
def test_overflow_and_underflow_rejected(tok):
    with pytest.raises(jcs.UnsupportedValue):
        canon(tok)


def test_num03_digit_limit_is_unsupported_not_malformed_in_both_profiles():
    for adm in (jcs.DEFAULT_ADMISSION, LEGACY):
        with pytest.raises(jcs.UnsupportedValue):
            canon("1" * 5000, adm)
        assert jcs.verify_jcs_digest(b"[" + b"1" * 5000 + b"]", "00" * 32, admission=adm).reason.value == \
            "UNSUPPORTED_REPRESENTATION"


def test_unknown_profile_refused():
    with pytest.raises(ValueError):
        canon("1", "no-such-profile")


# ------------------------------------------------------------------ properties
def _random_tokens(rnd: random.Random, n: int) -> list[str]:
    out = []
    for _ in range(n):
        k = rnd.randrange(6)
        if k == 0:
            out.append(str(rnd.randint(-(2**70), 2**70)))
        elif k == 1:
            v = rnd.randint(2**52, 2**64)
            e = rnd.randint(0, 4)
            out.append(f"{v * 10**e}e-{e}" if e else f"{v}.0")
        elif k == 2:
            d = struct.unpack(">d", rnd.getrandbits(64).to_bytes(8, "big"))[0]
            if d == d and abs(d) != float("inf"):
                out.append(repr(d))
        elif k == 3:
            out.append(f"{rnd.randint(1, 10**20)}.{rnd.randint(0, 10**12):012d}")
        elif k == 4:
            out.append(f"{rnd.randint(1, 999)}e{rnd.randint(-330, 330)}")
        else:
            out.append(str(rnd.choice([2**53 + rnd.randint(-4, 4), 2**63, 2**64 - 1, 10**22, 10**23])))
    return out


def _spellings(tok: str) -> list[str]:
    """Value-preserving respellings of a decimal token."""
    from decimal import Decimal
    d = Decimal(tok)
    sign, digits, exp = d.as_tuple()
    m = "".join(map(str, digits))
    sg = "-" if sign else ""
    out = {tok, f"{sg}{m}e{exp}", f"{sg}{m}0e{exp - 1}", f"{sg}{m[0]}.{m[1:] or '0'}e{exp + len(m) - 1}"}
    if exp >= 0:
        out.add(f"{sg}{m}{'0' * exp}")
        out.add(f"{sg}{m}{'0' * exp}.0")
    return sorted(out)


def test_property_admission_and_output_depend_only_on_the_decimal_value():
    """F01-NUM-01 invariant: every spelling of one decimal value gets the same decision and bytes."""
    rnd = random.Random(SEED)
    for tok in _random_tokens(rnd, 6000):
        results = set()
        for sp in _spellings(tok):
            try:
                results.add(canon(sp))
            except jcs.UnsupportedValue:
                results.add(None)
        assert len(results) == 1, (tok, _spellings(tok), results)


def test_property_profiles_differ_only_on_integer_values_and_never_on_output_bytes():
    from decimal import Decimal
    rnd = random.Random(SEED + 3)
    differ = {"newly_rejected": 0, "newly_admitted": 0}
    for tok in _random_tokens(rnd, 20000):
        def run(adm):
            try:
                return canon(tok, adm)
            except jcs.JCSError:
                return None
        new, old = run(jcs.DEFAULT_ADMISSION), run(LEGACY)
        if new is not None and old is not None:
            assert new == old, tok  # same canonical bytes whenever both admit
        elif new != old:
            ex = Decimal(tok)
            assert ex == ex.to_integral_value(), tok  # profiles differ only on integer values
            differ["newly_rejected" if new is None else "newly_admitted"] += 1
            if new is not None:  # F01-NUM-01b: an integer spelling of a value whose shortest form is exponential
                assert b"e+" in new, (tok, new)
    assert differ["newly_rejected"] > 0 and differ["newly_admitted"] > 0


def test_property_canonical_output_reparses_idempotently():
    rnd = random.Random(SEED + 1)
    for _ in range(20000):
        d = struct.unpack(">d", rnd.getrandbits(64).to_bytes(8, "big"))[0]
        if d != d or abs(d) == float("inf"):
            continue
        out = jcs.canonicalize_value([d])
        assert jcs.canonicalize(out) == out


def test_differential_integer_rule_against_ecmascript_oracle():
    """For integer-valued tokens: admitted iff the value equals the double exactly, or equals V8's
    Number#toString of that double (an independent shortest-digits implementation)."""
    from fractions import Fraction
    rnd = random.Random(SEED + 2)
    ints = [rnd.randint(2**53 - 50, 2**53 + 50) for _ in range(200)] + \
           [rnd.randint(2**53, 2**80) for _ in range(800)] + [10**k for k in range(15, 40)]
    script = ("const r=JSON.parse(require('fs').readFileSync(0,'utf8'));"
              "process.stdout.write(JSON.stringify(r.map(s=>{const n=Number(s);"
              "return [String(n), BigInt.asIntN(128, BigInt(Math.trunc(n))).toString()];})))")
    oracle = node_eval(script, [str(i) for i in ints])
    for i, (shortest, exact_double) in zip(ints, oracle):
        expected = int(exact_double) == i or Fraction(shortest) == i
        for spelling in (str(i), f"{i}.0", f"{i * 10}e-1"):
            try:
                canon(spelling)
                admitted = True
            except jcs.UnsupportedValue:
                admitted = False
            assert admitted is expected, (spelling, shortest)


# ------------------------------------------------------------------ the unsuccessful experiment, preserved
def test_f01_exp_01_shortest_roundtrip_rule_fails_rfc8785_conformance_vector():
    """F01-EXP-01 (REJECTED): the stricter rule rejects a token the RFC 8785 cyberphone vector requires."""
    text = (VECTORS / "third_party" / "jcs-cyberphone" / "input" / "values.json").read_text()
    assert "333333333.33333329" in text
    with pytest.raises(EXP.Rejected):
        EXP.admit("333333333.33333329")
    assert canon("333333333.33333329") == b"[333333333.3333333]"  # the adopted rule passes it
