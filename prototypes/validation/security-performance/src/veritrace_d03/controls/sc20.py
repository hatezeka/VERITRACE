"""SC-20 Security Regression Testing — seeded benign regression must fail the regression gate.

Setup genuinely executes pinned D03 regression checks (SC-02, SC-03, SC-09, SC-11
reference targets) and the same checks against a "release candidate" in which one
fixture carries a seeded, harmless known regression (SC-03 case-insensitive roles).
"""
from __future__ import annotations

from ..framework import Case, ControlHarness, RunContext, check
from ..regression import FUTURE_INTEGRATED, gate, inventory

PINNED = {"SC-02": "no_signature_check", "SC-03": "case_insensitive_roles", "SC-09": "last_wins_duplicates",
          "SC-11": "seq_only"}
SEEDED = "SC-03"


class Harness(ControlHarness):
    control_id = "SC-20"
    target_module = "veritrace_d03.targets.regressiongate"
    faulty_variants = {
        "ignores_failures": "Regression failures do not fail the gate",
        "ignores_missing": "Missing regression evidence ignored",
        "counts_reruns_as_unique": "Repeated executions counted as distinct coverage",
        "counts_historical": "Historical published evidence counted as current execution",
    }
    product_prerequisites = [
        "Pinned security regression suite executed against the integrated product (P10/P24/P35)",
        "Approved baseline and release validation in which a seeded regression fails the gate",
    ]
    future_adapter = {"interface": "IF-32 release preflight (unapproved)", "status": "NOT_DEFINED",
                      "mandatoryIntegratedChecks": FUTURE_INTEGRATED}
    notes = ["Historical entries are not re-executed and are not summed with D03 executions."]

    def setup(self, ctx):
        from . import harness
        self.baseline, self.candidate = [], []
        for cid, bad in PINNED.items():
            h = harness(cid)
            sub = RunContext(ctx.seed, ctx.workdir, ctx.limits, {})
            h.setup(sub)
            try:
                cases = h.cases(sub)
                exp = {c.id: h.expected(c, sub) for c in cases}
                for variant, sink in (("reference", self.baseline), (bad if cid == SEEDED else "reference", self.candidate)):
                    v = h._judge(cases, exp, h._execute_variant(variant, cases, sub))
                    sink.append({"check": cid, "status": "PASS" if all(x.conforms for x in v) else "FAIL",
                                 "evidenceClass": "CONTROLLED_SYNTHETIC_TARGET"})
            finally:
                h.teardown(sub)

    def cases(self, ctx):
        M = sorted(PINNED)
        hist = [{"check": c, "status": "PASS", "evidenceClass": "HISTORICAL_PUBLISHED_EVIDENCE"} for c in M]
        rerun = [self.baseline[0]] * 4
        return [
            Case("baseline-suite", "decide", {"results": self.baseline, "mandatory": M}, "positive"),
            Case("seeded-regression", "decide", {"results": self.candidate, "mandatory": M}, "negative"),
            Case("missing-regression-evidence", "decide", {"results": self.baseline[:2], "mandatory": M}, "negative"),
            Case("reruns-not-unique-coverage", "decide", {"results": rerun, "mandatory": M}, "negative"),
            Case("historical-only-evidence", "decide", {"results": hist, "mandatory": M}, "negative"),
        ]

    def expected(self, case, ctx):
        return gate(case.args["results"], case.args["mandatory"])

    def oracle_selfcheck(self, ctx):
        return [check("baseline-all-pass", all(r["status"] == "PASS" for r in self.baseline)),
                check("seeded-regression-detected-by-suite",
                      [r["status"] for r in self.candidate if r["check"] == SEEDED] == ["FAIL"]),
                check("non-seeded-candidate-checks-pass",
                      all(r["status"] == "PASS" for r in self.candidate if r["check"] != SEEDED)),
                check("inventory-classified-historical", all(e["evidenceClass"] == "HISTORICAL_PUBLISHED_EVIDENCE"
                                                             and not e["reExecutedByD03"] for e in inventory())),
                check("future-integrated-checks-for-all-20", sorted(FUTURE_INTEGRATED) == [f"SC-{i:02d}" for i in range(1, 21)])]
