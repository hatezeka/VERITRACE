"""BB-12 fixture targets: tenant-scoped retrieval, search, reporting and references."""
from __future__ import annotations

from .common import Base

OPS = {"get": ("CAP-08-01", "read"), "search": ("CAP-20-01", "request"), "report": ("CAP-23-01", "read"),
       "link": ("CAP-10-01", "request")}


class Correct(Base):
    TARGET_ID = "bb12-correct"

    def setup(self):
        self.recs, self.grants = {}, set()

    def allowed(self, actor, op):
        cap, verb = OPS[op]
        return (actor.get("role"), cap, verb) in self.grants

    def visible(self, actor, rid):
        r = self.recs.get(rid)
        return r is not None and r["tenant"] == actor.get("tenant")

    def hidden(self, actor, rid):
        return {"result": "NOT_FOUND"}

    def op_seed(self, p, m):
        for r in p.get("records", []):
            self.recs[r["recordId"]] = dict(r)
        self.grants |= {tuple(g) for g in p.get("grants", [])}
        return {"result": "OK"}

    def op_get(self, p, m):
        a, rid = p["actor"], p["recordId"]
        if not self.visible(a, rid):
            return self.hidden(a, rid)
        if not self.allowed(a, "get"):
            return {"result": "DENIED"}
        return {"result": "OK", "record": {"recordId": rid, "content": self.recs[rid]["content"]}}

    def scope(self, actor):
        return [k for k, r in self.recs.items() if r["tenant"] == actor.get("tenant")]

    def op_search(self, p, m):
        a = p["actor"]
        if not self.allowed(a, "search"):
            return {"result": "DENIED"}
        hits = sorted(k for k in self.scope(a) if p["query"] in self.recs[k]["content"])
        return {"result": "OK", "hits": hits, "total": self.total(a, p["query"], hits)}

    def total(self, actor, q, hits):
        return len(hits)

    def op_report(self, p, m):
        a = p["actor"]
        if not self.allowed(a, "report"):
            return {"result": "DENIED"}
        return {"result": "OK", "recordCount": len(self.scope(a))}

    def op_link(self, p, m):
        a = p["actor"]
        for rid in (p["fromRecord"], p["toRecord"]):
            if not self.visible(a, rid):
                return self.hidden(a, rid)
        if not self.allowed(a, "link"):
            return {"result": "DENIED"}
        return {"result": "LINKED"}


class CrossTenantRead(Correct):
    """Retrieval checks the role but not the tenant of the record."""

    def visible(self, actor, rid):
        return rid in self.recs


class CountLeak(Correct):
    """Search hides foreign content but its total counts foreign matches."""

    def total(self, actor, q, hits):
        return sum(1 for r in self.recs.values() if q in r["content"])


class DifferentialError(Correct):
    """Foreign records produce DENIED while unknown identifiers produce NOT_FOUND."""

    def hidden(self, actor, rid):
        return {"result": "DENIED"} if rid in self.recs else {"result": "NOT_FOUND"}


class RoleNotChecked(Correct):
    """Any authenticated role inside the tenant may perform every operation."""

    def allowed(self, actor, op):
        return True


class ReportAllTenants(Correct):
    """Reporting counts records across tenants."""

    def op_report(self, p, m):
        r = super().op_report(p, m)
        if r["result"] == "OK":
            r["recordCount"] = len(self.recs)
        return r
