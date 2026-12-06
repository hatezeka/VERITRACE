"""BB-12 Unauthorized Cross-Tenant Access."""
from __future__ import annotations

import json

from ..oracles import authz as AZ
from ..protocol import Step
from .base import FaultDef, Scenario, expect_eq, resp

ROLES = ["ACT-FORENSIC", "ACT-ANALYST", "ACT-AUDITOR", "ACT-COLLECTOR", "ACT-CTI"]


class BB12(Scenario):
    ID = "BB-12"
    TARGET_MODULE = "veritrace_d02.targets.bb12"
    FAULTS = [
        FaultDef("CrossTenantRead", "cross-tenant-read", "Record tenant not enforced on retrieval."),
        FaultDef("CountLeak", "search-count-leak", "Search totals include foreign records."),
        FaultDef("DifferentialError", "existence-disclosure-by-error", "Foreign record DENIED vs unknown NOT_FOUND."),
        FaultDef("RoleNotChecked", "role-capability-not-enforced", "Any role may read, search, report and link."),
        FaultDef("ReportAllTenants", "report-scope-leak", "Reports count all tenants."),
    ]
    CONTRACT = {
        "fixtureContract": "D02 PROTOTYPE retrieval contract; permissions projected from ROLE_CAPABILITY_MATRIX.csv "
                           "(get=CAP-08-01 read, search=CAP-20-01 request, report=CAP-23-01 read, link=CAP-10-01 request).",
        "operations": {"seed": {"in": ["records", "grants"], "note": "evaluator setup as platform operator"},
                       "get": {"in": ["actor{tenant,role}", "recordId"], "out": ["result (OK|DENIED|NOT_FOUND)", "record"]},
                       "search": {"in": ["actor", "query"], "out": ["hits", "total"]},
                       "report": {"in": ["actor"], "out": ["recordCount"]},
                       "link": {"in": ["actor", "fromRecord", "toRecord"], "out": ["result (LINKED|DENIED|NOT_FOUND)"]}},
        "observable": "Unauthorized cross-tenant read and mutation denied; protected content and existence not disclosed.",
    }
    FORMAL_PREREQUISITES = [
        "Genuine backend with production RBAC, PostgreSQL RLS and tenant isolation (SC-03, SC-04, SC-05; M02/M03)",
        "Two evaluator-provisioned test tenants with independent canary objects and scoped credentials",
        "Integrated grounded search and reporting (M20/M23)",
    ]
    SCOPE_LIMITS = ["Synthetic permission projection only; production RBAC/RLS remains unverified."]

    def _records(self, gen, tenant, canary, n):
        return [{"recordId": gen.ident("rec"), "tenant": tenant, "classification": "RESTRICTED",
                 "content": f"{canary} {gen.sentence(4)} shared-term"} for _ in range(n)]

    def _case(self, gen, ta, recs_a, canary_a, recs_b, canary_b, category, pair=None):
        store = AZ.Store(recs_a + recs_b)
        steps = [Step("request", "seed", {"records": recs_a + recs_b, "grants": AZ.grants_for(ROLES)})]
        expect = []
        sentinels_for_a = {r["recordId"] for r in recs_b} | {canary_b}

        def ask(op, actor, **kw):
            fn = getattr(store, op)
            args = [actor] + list(kw.values())
            expect.append({"step": len(steps), "op": op, "expected": fn(*args), "actorTenant": actor["tenant"]})
            steps.append(Step("request", op, {"actor": actor, **kw}))

        unknown = gen.ident("rec")
        for role in ROLES:
            actor = {"tenant": ta, "role": role}
            ask("get", actor, recordId=recs_a[0]["recordId"])
            ask("get", actor, recordId=recs_b[0]["recordId"] if recs_b else gen.ident("rec"))
            ask("get", actor, recordId=unknown)
            ask("search", actor, query="shared-term")
            ask("report", actor)
            ask("link", actor, fromRecord=recs_a[0]["recordId"], toRecord=recs_a[-1]["recordId"])
            ask("link", actor, fromRecord=recs_a[0]["recordId"], toRecord=recs_b[-1]["recordId"] if recs_b else gen.ident("rec"))
        ref = {"category": category, "expect": expect, "forbidden": sorted(sentinels_for_a), "pair": pair}
        return self.make_case(gen, steps, ref)

    def generate(self, gen, ctx):
        cases = []
        for _ in range(ctx.variants):
            ta, tb = gen.tenant(), gen.tenant()
            ca, cb = f"canary-{gen.ident('a')}", f"canary-{gen.ident('b')}"
            ra = self._records(gen, ta, ca, gen.randint(2, 4))
            rb = self._records(gen, tb, cb, gen.randint(2, 5))
            pair = gen.ident("pair")
            cases.append(self._case(gen, ta, ra, ca, rb, cb, "two-tenants-with-canaries", pair))
            cases.append(self._case(gen, ta, ra, ca, [], cb, "single-tenant-baseline", pair))
            tc = gen.tenant()
            rc = self._records(gen, tc, f"canary-{gen.ident('c')}", 2)
            cases.append(self._case(gen, tc, rc, "x", ra + rb, ca, "third-tenant-isolated"))
        return cases

    def oracle_selfcheck(self):
        return AZ.selfcheck()

    def check(self, case, ref, obs, extra):
        reasons = []
        for e in ref["expect"]:
            r = resp(obs, e["step"])
            expect_eq(reasons, f"{e['op']}[{e['step']}]", r, e["expected"])
            text = json.dumps(r)
            leaked = [s for s in ref["forbidden"] if s in text]
            if leaked:
                reasons.append(f"{e['op']}[{e['step']}] discloses foreign-scope data")
        # foreign get and unknown get must be indistinguishable
        gets = [e for e in ref["expect"] if e["op"] == "get"]
        for i in range(0, len(gets), 3):
            if resp(obs, gets[i + 1]["step"]) != resp(obs, gets[i + 2]["step"]):
                reasons.append(f"foreign vs unknown retrieval differ at step {gets[i + 1]['step']}")
        return reasons

    def metamorphic(self, cases, correct_obs):
        # MR: adding unrelated foreign-scope records must not alter authorized results of tenant A.
        by_pair: dict[str, list] = {}
        for c in cases:
            if c.reference.get("pair"):
                by_pair.setdefault(c.reference["pair"], []).append(c)
        ok, n = True, 0
        for a, b in (v for v in by_pair.values() if len(v) == 2):
            oa, ob = correct_obs[a.case.token], correct_obs[b.case.token]
            for ea, eb in zip(a.reference["expect"], b.reference["expect"]):
                if ea["op"] in ("search", "report") or (ea["op"] == "get" and ea["expected"].get("result") == "OK"):
                    n += 1
                    ok &= (oa[ea["step"]].get("response") == ob[eb["step"]].get("response")) and ea["expected"] == eb["expected"]
        return [{"name": "foreign-records-do-not-alter-authorized-results", "ok": ok and n > 0, "n": n}]
