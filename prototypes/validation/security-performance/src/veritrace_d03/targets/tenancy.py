"""SC-04 fixture: tenant-scoped resource service (synthetic organisations only)."""
LABEL = "D03_CONTROLLED_SYNTHETIC_FIXTURE_NOT_PRODUCT_BEHAVIOUR"

NOT_VISIBLE = {"status": "NOT_VISIBLE"}


class Service:
    def __init__(self, variant, fx):
        self.v = variant
        self.res = {r["id"]: r for r in fx["resources"]}
        self.cache = {}
        self.links = []

    def _visible(self, tenant, r):
        return r["tenant"] == tenant

    def get(self, tenant, rid):
        r = self.res.get(rid)
        if r is None:
            return dict(NOT_VISIBLE)
        if not self._visible(tenant, r):
            if self.v == "existence_disclosure":
                return {"status": "FORBIDDEN"}
            return dict(NOT_VISIBLE)
        return {"status": "OK", "id": rid, "body": r["body"]}

    def cached_get(self, tenant, rid):
        key = rid if self.v == "cache_key_ignores_tenant" else (tenant, rid)
        if key not in self.cache:
            self.cache[key] = self.get(tenant, rid)
        return self.cache[key]

    def search(self, tenant, q):
        hits = [r["id"] for r in self.res.values() if q in r["body"]
                and (self.v == "search_ignores_tenant" or self._visible(tenant, r))]
        return {"status": "OK", "ids": sorted(hits)}

    def report(self, tenant):
        rows = [r for r in self.res.values() if self.v == "report_all_tenants" or self._visible(tenant, r)]
        return {"status": "OK", "count": len(rows), "ids": sorted(r["id"] for r in rows)}

    def retrieve(self, tenant, q, k):
        ranked = sorted(self.res.values(), key=lambda r: (-r["body"].count(q), r["id"]))
        if self.v != "retrieval_acl_after_citation":
            ranked = [r for r in ranked if self._visible(tenant, r)]
        top = [r for r in ranked if q in r["body"]][:k]
        return {"status": "OK", "citations": [r["id"] for r in top]}

    def link(self, tenant, src, dst):
        a, b = self.res.get(src), self.res.get(dst)
        ok = a is not None and b is not None and self._visible(tenant, a) and (
            self.v == "cross_scope_link_allowed" or self._visible(tenant, b))
        if ok:
            self.links.append((src, dst))
            return {"status": "OK"}
        return dict(NOT_VISIBLE)

    def handle(self, op, a):
        if op == "get":
            return self.get(a["tenant"], a["id"])
        if op == "cache_sequence":
            return [self.cached_get(t, i) for t, i in a["steps"]]
        if op == "search":
            return self.search(a["tenant"], a["q"])
        if op == "report":
            return self.report(a["tenant"])
        if op == "retrieve":
            return self.retrieve(a["tenant"], a["q"], a["k"])
        if op == "link":
            return self.link(a["tenant"], a["src"], a["dst"])
        raise ValueError(op)


def make(variant, fixture):
    return Service(variant, fixture)
