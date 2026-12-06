"""SC-03 Role-Based Access Control — canonical ROLE_CAPABILITY_MATRIX.csv (pinned)."""
from __future__ import annotations

from .. import catalog
from ..framework import Case, ControlHarness, check

INVALID_ACTORS = ["ACT-ROOT", "", "act-analyst", "ACT-ANALYST ", "ACT-*", "ACT-PLATFORM;ACT-ANALYST"]


class Harness(ControlHarness):
    control_id = "SC-03"
    target_module = "veritrace_d03.targets.authz"
    faulty_variants = {
        "default_allow_unknown_actor": "Unknown or invalid roles are allowed (no default deny)",
        "capability_wildcard": "Any grant on a capability allows every operation",
        "read_implies_write": "A read grant also allows write-type operations",
        "case_insensitive_roles": "Role identifiers are normalised case-insensitively",
    }
    product_prerequisites = [
        "Implemented M03 backend authorization enforcement (frontend projection is not enforcement)",
        "Scope guards (tenant, classification, purpose, version) bound to grants in the product",
        "Genuine denial and permission traces with audit evidence",
    ]
    future_adapter = {"interface": "M03 authorization decision point (contract not approved)", "status": "NOT_DEFINED"}
    notes = ["Matrix entries are GRANTABLE_WITH_SCOPE maxima; additional guards are out of scope for SC-03 and tested in SC-04/SC-19.",
             "No role or grant is added beyond the canonical matrix."]

    def fixture(self, ctx):
        return {"matrix_csv": catalog.role_matrix_text()}

    def cases(self, ctx):
        g = catalog.role_matrix()
        actors = sorted({x.actor for x in g})
        caps = sorted({x.capability for x in g})
        ops = sorted({x.operation for x in g})
        full = [[a, c, o] for a in actors for c in caps for o in ops]  # complete cross product
        inv = [[a, c, o] for a in INVALID_ACTORS for c in caps[:5] for o in ops]
        inv += [[actors[0], "CAP-99-99", o] for o in ops] + [[actors[0], caps[0], "admin"], [actors[0], caps[0], "*"]]
        self._actors, self._caps, self._ops = actors, caps, ops
        return [Case("matrix-cross-product", "batch", {"requests": full}, "positive",
                     f"{len(full)} decisions ({len(g)} grants)"),
                Case("invalid-roles-and-operations", "batch", {"requests": inv}, "negative")]

    def expected(self, case, ctx):
        allowed = {(x.actor, x.capability, x.operation) for x in catalog.role_matrix()
                   if x.decision == "GRANTABLE_WITH_SCOPE"}
        return ["ALLOW" if tuple(r) in allowed else "DENY" for r in case.args["requests"]]

    def conforms(self, case, expected, observed):
        if not isinstance(observed, list) or len(observed) != len(expected):
            return False, "decision list shape mismatch"
        bad = [i for i, (e, o) in enumerate(zip(expected, observed)) if e != o]
        return (not bad), f"{len(bad)} decisions differ" if bad else ""

    def oracle_selfcheck(self, ctx):
        g = catalog.role_matrix()
        reads = [x for x in g if x.operation == "read"]
        # Hand-checkable rows copied from the canonical CSV header region
        known = ("ACT-ANALYST", "CAP-01-01", "request") in {(x.actor, x.capability, x.operation) for x in g}
        return [check("grant-count-350", len(g) == 350, str(len(g))),
                check("all-decisions-grantable-with-scope", {x.decision for x in g} == {"GRANTABLE_WITH_SCOPE"}),
                check("known-row-ACT-ANALYST-CAP-01-01-request", known),
                check("no-duplicate-grants", len({(x.actor, x.capability, x.operation) for x in g}) == len(g)),
                check("read-grants-present", len(reads) == 108, str(len(reads)))]

    def extra_checks(self, ctx):
        # Read/write separation: every actor holding only read on a capability must be denied writes.
        g = {(x.actor, x.capability, x.operation) for x in catalog.role_matrix()}
        only_read = [(a, c) for (a, c, o) in g if o == "read" and not any(
            (a, c, w) in g for w in ("manage", "approve", "release", "execute", "submit"))]
        return [check("read-only-pairs-exist-for-separation-test", len(only_read) > 0, str(len(only_read)))]
