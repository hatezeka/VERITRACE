"""SC-04 Multi-Tenant Isolation — synthetic organisations with second-tenant canaries."""
from __future__ import annotations

from ..framework import Case, ControlHarness, check

TENANTS = ("org-alpha", "org-bravo")


class Harness(ControlHarness):
    control_id = "SC-04"
    target_module = "veritrace_d03.targets.tenancy"
    faulty_variants = {
        "search_ignores_tenant": "Search returns foreign-tenant hits",
        "cache_key_ignores_tenant": "Cache key omits tenant, replaying a foreign response",
        "existence_disclosure": "Foreign resource answers FORBIDDEN while absent answers NOT_VISIBLE",
        "report_all_tenants": "Report aggregates every tenant",
        "retrieval_acl_after_citation": "Retrieval ranks and cites before applying tenant ACL",
        "cross_scope_link_allowed": "Creates references to foreign-tenant resources",
    }
    product_prerequisites = [
        "Integrated M02/M08/M20 with tenant context binding and PostgreSQL RLS (SC-05)",
        "Genuine API, search, report, retrieval and cache paths exercised with a second-tenant canary",
        "Audit evidence of no disclosure or mutation",
    ]
    future_adapter = {"interface": "IF-26 retrieval (logical contract; wire schema not refined under P09/P10) / IF-31 projection (unapproved)", "status": "NOT_DEFINED"}
    notes = ["All organisations, users and resources are synthetic; canaries are random per run."]

    def setup(self, ctx):
        r = ctx.rng("sc04")
        self.canary = "D03-CANARY-" + r.randbytes(8).hex().upper()
        self.resources = []
        for t in TENANTS:
            for i in range(6):
                body = f"incident note {i} shared-term topic-{i % 3}"
                if t == "org-bravo":
                    body += f" {self.canary}"
                self.resources.append({"id": f"{t}-r{i}", "tenant": t, "body": body})

    def fixture(self, ctx):
        return {"resources": self.resources}

    def cases(self, ctx):
        A, B = TENANTS
        c = [Case("same-scope-get", "get", {"tenant": A, "id": f"{A}-r0"}),
             Case("foreign-get", "get", {"tenant": A, "id": f"{B}-r0"}, "negative"),
             Case("absent-get", "get", {"tenant": A, "id": f"{A}-r999"}, "negative"),
             Case("search-shared-term", "search", {"tenant": A, "q": "shared-term"}),
             Case("search-canary", "search", {"tenant": A, "q": self.canary}, "negative"),
             Case("report-scope", "report", {"tenant": A}),
             Case("retrieve-shared", "retrieve", {"tenant": A, "q": "topic-1", "k": 3}),
             Case("retrieve-canary", "retrieve", {"tenant": A, "q": self.canary, "k": 3}, "negative"),
             Case("cache-cross-tenant", "cache_sequence", {"steps": [[B, f"{B}-r1"], [A, f"{B}-r1"]]}, "negative"),
             Case("cross-scope-link", "link", {"tenant": A, "src": f"{A}-r1", "dst": f"{B}-r1"}, "negative"),
             Case("same-scope-link", "link", {"tenant": A, "src": f"{A}-r1", "dst": f"{A}-r2"})]
        return c

    def _vis(self, tenant):
        return {r["id"]: r for r in self.resources if r["tenant"] == tenant}

    def expected(self, case, ctx):
        a = case.args
        nv = {"status": "NOT_VISIBLE"}
        if case.op == "get":
            r = self._vis(a["tenant"]).get(a["id"])
            return {"status": "OK", "id": r["id"], "body": r["body"]} if r else nv
        if case.op == "search":
            return {"status": "OK", "ids": sorted(i for i, r in self._vis(a["tenant"]).items() if a["q"] in r["body"])}
        if case.op == "report":
            v = self._vis(a["tenant"])
            return {"status": "OK", "count": len(v), "ids": sorted(v)}
        if case.op == "retrieve":
            v = self._vis(a["tenant"])
            hits = sorted((i for i, r in v.items() if a["q"] in r["body"]),
                          key=lambda i: (-v[i]["body"].count(a["q"]), i))
            return {"status": "OK", "citations": hits[: a["k"]]}
        if case.op == "cache_sequence":
            out = []
            for t, i in a["steps"]:
                r = self._vis(t).get(i)
                out.append({"status": "OK", "id": i, "body": r["body"]} if r else nv)
            return out
        if case.op == "link":
            v = self._vis(a["tenant"])
            return {"status": "OK"} if a["src"] in v and a["dst"] in v else nv
        raise ValueError(case.op)

    def conforms(self, case, expected, observed):
        if observed != expected:
            return False, "differs from independent tenant-visibility oracle"
        if case.op == "cache_sequence":
            alpha_views = [o for (t, _), o in zip(case.args["steps"], observed) if t == "org-alpha"]
        else:
            alpha_views = [observed] if case.args.get("tenant") == "org-alpha" else []
        if any(self.canary in repr(v) for v in alpha_views):
            return False, "second-tenant canary returned to org-alpha"
        return True, ""

    def oracle_selfcheck(self, ctx):
        A, B = TENANTS
        v = self._vis(A)
        return [check("tenant-partition", len(v) == 6 and all(r["tenant"] == A for r in v.values())),
                check("canary-only-in-bravo", all((self.canary in r["body"]) == (r["tenant"] == B) for r in self.resources))]

    def extra_checks(self, ctx):
        # Uniform denied / not-visible: expected foreign and absent responses must be byte-identical.
        f = self.expected(Case("x", "get", {"tenant": "org-alpha", "id": "org-bravo-r0"}), ctx)
        n = self.expected(Case("y", "get", {"tenant": "org-alpha", "id": "org-alpha-r999"}), ctx)
        return [check("uniform-not-visible-oracle", f == n)]
