"""UNSUCCESSFUL EXPERIMENT F01-EXP-01 (preserved, not used by any engine).

Hypothesis tested: admit a JSON number token t iff value(t) == value(shortest(double(t))),
which makes admission injective on decimal values and rejects the RFC 7493 section 2.2
excess-precision example.

Result: REJECTED. The RFC 8785 conformance vector (cyberphone `values.json`) requires
`333333333.33333329` to canonicalize to `333333333.3333333`, and the C01 historical tests
require `123456789012345678901234567890e-30` and the exact 2**60 integer to be admitted.
Under this rule three historical assertions failed (recorded in
F01_TEST_RESULTS.json -> experiments.F01-EXP-01). RFC 8785 deliberately maps several
decimal values to one double; excess precision is producer guidance in I-JSON, not a
canonicalization error. The adopted correction is F01-INTEGER-VALUE/1 in
`veritrace_math.jcs`.
"""

from __future__ import annotations

import math
from decimal import Decimal

PROFILE_ID = "F01-EXP-SHORTEST-ROUNDTRIP/0 (REJECTED)"


class Rejected(ValueError):
    pass


def admit(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise Rejected("overflow")
    if Decimal(token) != Decimal(repr(value)):
        raise Rejected("not the shortest round-trip rendering")
    return value
