"""SC-18 Evidence Retention Policies — policy-driven fixtures with disposable record files.

MIN_RETENTION_DAYS and OVERDUE_GRACE_DAYS are LABORATORY FIXTURE VALUES. No approved
retention period exists in the canonical specifications and none is invented.
"""
from __future__ import annotations

from pathlib import Path

from ..backup_fixture import safe_rmtree
from ..framework import Case, ControlHarness, check

MIN_RETENTION_DAYS = 30   # fixture value only
OVERDUE_GRACE_DAYS = 10   # fixture value only
CUSTODIANS = [["custodian-alpha", "org-alpha"], ["custodian-bravo", "org-bravo"]]
RECORDS = {"r-old": ("org-alpha", 0, False), "r-new": ("org-alpha", 25, False), "r-hold": ("org-alpha", 0, True),
           "r-bravo": ("org-bravo", 0, False), "r-older": ("org-alpha", -20, False)}


class Harness(ControlHarness):
    control_id = "SC-18"
    target_module = "veritrace_d03.targets.retention"
    faulty_variants = {
        "ignore_hold": "Legal/investigation hold ignored",
        "no_minimum_retention": "Minimum retention not enforced",
        "deletes_audit_trace": "Deletion erases the record's audit trace",
        "cross_tenant_delete": "Custodian may delete another tenant's records",
        "unauthorized_actor_delete": "Any principal may delete",
        "no_overdue_flag": "Over-retention not flagged",
    }
    product_prerequisites = [
        "Approved retention schedule, hold policy and disposal authority (none defined canonically)",
        "Genuine M08/M23 lifecycle decisions incl. backups and derived outputs (P18/P21)",
    ]
    future_adapter = {"interface": "M08 retention lifecycle (contract not approved)", "status": "NOT_DEFINED"}
    notes = ["Retention values are laboratory fixture values, not an approved retention period.",
             "Deletion is confined to disposable evaluator-owned fixture files."]

    def setup(self, ctx):
        self.root = (ctx.workdir / "sc18").resolve()
        self.n = 0

    def teardown(self, ctx):
        safe_rmtree(self.root, ctx.workdir)

    def _steps(self):
        D = lambda p, i, now=40: {"do": "delete", "principal": p, "id": i, "now": now}
        return {
            "eligibility": [{"do": "evaluate", "now": 35}],
            "delete-eligible": [D("custodian-alpha", "r-old")],
            "delete-under-minimum": [D("custodian-alpha", "r-new")],
            "delete-held": [D("custodian-alpha", "r-hold")],
            "cross-tenant-delete": [D("custodian-alpha", "r-bravo")],
            "unauthorized-actor-delete": [D("analyst-1", "r-old")],
            "audit-trace-preserved": [D("analyst-1", "r-old"), D("custodian-alpha", "r-old")],
            # Exact boundaries (added after mutant OR-18 survived): age == minimum is eligible,
            # age == minimum + grace is overdue, deletion at age == minimum is permitted.
            "boundary-ages": [{"do": "evaluate", "now": 30}, {"do": "evaluate", "now": 20}],
            "delete-at-minimum": [D("custodian-alpha", "r-old", now=30)],
        }

    def variant_fixture(self, variant, ctx):
        self.n += 1
        base = self.root / f"v{self.n}"
        for name in self._steps():
            d = base / name / "records"
            d.mkdir(parents=True)
            for rid, (t, created, hold) in RECORDS.items():
                (d / f"{rid}.rec").write_text(f"{t}|{created}|{1 if hold else 0}")
        self.base = base
        return {"root": str(self.root), "min_retention_days": MIN_RETENTION_DAYS, "overdue_grace_days": OVERDUE_GRACE_DAYS,
                "custodians": CUSTODIANS}

    def cases(self, ctx):
        cat = {"eligibility": "positive", "delete-eligible": "positive", "audit-trace-preserved": "boundary",
               "boundary-ages": "boundary", "delete-at-minimum": "boundary"}
        return [Case(f"ret-{n}", "scenario", {"case_dir": None, "steps": s}, cat.get(n, "negative"))
                for n, s in self._steps().items()]

    def _execute_variant(self, variant, cases, ctx):
        fx = self.variant_fixture(variant, ctx)
        rel = self.base.relative_to(self.root)
        bound = [Case(c.id, c.op, {**c.args, "case_dir": str(rel / c.id.removeprefix("ret-"))}, c.category) for c in cases]
        from ..bounded import run_bounded
        req = {"kind": "target", "module": self.target_module, "variant": variant, "fixture": fx,
               "cases": [{"id": c.id, "op": c.op, "args": c.args} for c in bound]}
        self.last_base = self.base
        return run_bounded(req, ctx.limits)

    def expected(self, case, ctx):
        out, present, audit = [], dict(RECORDS), []
        for s in case.args["steps"]:
            if s["do"] == "evaluate":
                el = sorted(i for i, (t, c, h) in present.items() if s["now"] - c >= MIN_RETENTION_DAYS and not h)
                out.append({"eligible": el, "overdue": sorted(i for i in el if s["now"] - present[i][1] >= MIN_RETENTION_DAYS + OVERDUE_GRACE_DAYS)})
                continue
            t, c, h = present[s["id"]]
            if [s["principal"], t] not in CUSTODIANS:
                r = "UNAUTHORIZED"
            elif h:
                r = "HOLD"
            elif s["now"] - c < MIN_RETENTION_DAYS:
                r = "MINIMUM_RETENTION"
            else:
                r = None
            if r:
                out.append({"deleted": False, "reason": r}); audit.append(f"DENY|{s['principal']}|{s['id']}|{r}")
            else:
                out.append({"deleted": True}); present.pop(s["id"]); audit.append(f"DELETE|{s['principal']}|{s['id']}|OK")
        return {"results": out, "remaining": sorted(present), "audit": audit}

    def conforms(self, case, expected, observed):
        d = self.last_base / case.id.removeprefix("ret-")
        remaining = sorted(p.stem for p in (d / "records").glob("*.rec"))
        audit = (d / "audit.log").read_text().splitlines() if (d / "audit.log").exists() else []
        got = {"results": observed, "remaining": remaining, "audit": audit}
        return got == expected, "decision, file state or audit trace differs from policy oracle"

    def oracle_selfcheck(self, ctx):
        # Hand calculation at day 35 (min 30, grace 10): ages r-old 35, r-bravo 35, r-older 55, r-new 10, r-hold held.
        e = self.expected(Case("x", "scenario", {"steps": [{"do": "evaluate", "now": 35}]}), ctx)
        return [check("hand-eligibility", e["results"][0] == {"eligible": ["r-bravo", "r-old", "r-older"], "overdue": ["r-older"]}, str(e))]
