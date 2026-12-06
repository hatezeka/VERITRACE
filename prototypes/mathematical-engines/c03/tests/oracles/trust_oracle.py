"""Independent decision-table oracle for Engine I. Shares no code with veritrace_c03.trust.

Written from the canonical text as explicit tables over plain strings:
  * integrity: a deterministic failure dominates; untrusted next; then disagreement; then
    indeterminate, unavailable, missing (prototype order OD-I-2); all valid -> VERIFIED.
  * authenticity: signature first, then signer trust.
  * Wilson score bounds are computed as the two roots of the defining quadratic
    (p_hat - p)^2 = z^2 p (1 - p) / n, i.e. a different formulation from the engine.
"""

from __future__ import annotations

import math

SEVERITY = {"INVALID": 6, "UNTRUSTED": 5, "CONFLICTING": 4, "INDETERMINATE": 3, "UNAVAILABLE": 2, "MISSING": 1,
            "VALID": 0}
STATE_OF = {6: "FAILED", 5: "UNTRUSTED", 4: "CONFLICTING", 3: "INDETERMINATE", 2: "UNAVAILABLE", 1: "MISSING",
            0: "VERIFIED"}


def per_check(outcomes: list[str]) -> str:
    """Merge repeated observations of one check name."""
    real = [o for o in outcomes if o != "NOT_APPLICABLE"]
    if not real:
        return "INDETERMINATE"  # required but declared inapplicable by the producer of the result
    if "INVALID" in real:
        return "INVALID"
    if "UNTRUSTED" in real:
        return "UNTRUSTED"
    if len(set(real)) > 1:
        return "CONFLICTING"
    return real[0]


def integrity_state(required: set[str], supplied: dict[str, list[str]]) -> str:
    if not required:
        return "INDETERMINATE"
    worst = 0
    for name in required:
        worst = max(worst, SEVERITY[per_check(supplied[name])] if name in supplied else SEVERITY["MISSING"])
    for name, outs in supplied.items():
        if name not in required and "INVALID" in outs:
            worst = max(worst, SEVERITY["INVALID"])
    return STATE_OF[worst]


def authenticity_state(sig: str | None, trust: tuple[str, str] | None, applicable: bool = True) -> str:
    if not applicable:
        return "NOT_APPLICABLE"
    table_sig = {None: "MISSING", "INVALID": "FAILED", "MISSING": "MISSING", "UNAVAILABLE": "UNAVAILABLE",
                 "INDETERMINATE": "INDETERMINATE", "UNTRUSTED": "INDETERMINATE", "NOT_APPLICABLE": "INDETERMINATE"}
    if sig != "VALID":
        return table_sig[sig]
    if trust is None:
        return "INDETERMINATE"
    outcome, reason = trust
    if outcome == "VALID":
        return "VERIFIED"
    if outcome == "UNTRUSTED":
        return "UNTRUSTED"
    if outcome == "INVALID":
        return "FAILED"
    if reason == "CONFLICTING_EVIDENCE":
        return "CONFLICTING"
    return "INDETERMINATE"


def proof_gate(i: str, a: str) -> str:
    if "FAILED" in (i, a):
        return "PROOF_FAILED"
    if "UNTRUSTED" in (i, a):
        return "PROOF_UNTRUSTED"
    if i == "VERIFIED" and a in ("VERIFIED", "NOT_APPLICABLE"):
        return "PROOF_VERIFIED_IN_SCOPE"
    return "PROOF_UNRESOLVED"


def wilson_roots(k: int, n: int, z: float) -> tuple[float, float]:
    """Solve (1 + z^2/n) p^2 - (2 p_hat + z^2/n) p + p_hat^2 = 0."""
    ph = k / n
    a = 1 + z * z / n
    b = -(2 * ph + z * z / n)
    c = ph * ph
    disc = math.sqrt(max(0.0, b * b - 4 * a * c))
    return max(0.0, (-b - disc) / (2 * a)), min(1.0, (-b + disc) / (2 * a))


def completeness_state(observable: bool, authenticated: bool, lo: int | None, hi: int | None, trusted: bool,
                       gaps: list[tuple[int, int, str]]) -> str:
    if not observable:
        return "UNKNOWN"
    if not authenticated or lo is None:
        return "INDETERMINATE"
    top = hi if hi is not None else max([g[1] for g in gaps] + [lo - 1])
    states = {s for a, b, s in gaps if b >= lo and a <= top}
    if "CONFIRMED_OBSERVABLE" in states:
        return "MISSING"
    if states & {"UNKNOWN", "CLOSED_SCOPE"}:
        return "UNKNOWN"
    if states & {"PENDING", "REOPENED"}:
        return "INDETERMINATE"
    if hi is None or not trusted:
        return "INDETERMINATE"
    return "VERIFIED"
