"""Synthetic permission projection from the canonical ROLE_CAPABILITY_MATRIX.csv (pinned).

This is a *projection* used to compute expected outcomes for fixture targets. It is not, and does
not verify, the production RBAC/RLS enforcement (SC-03/SC-04/SC-05), which remains unverified.
Every matrix row has decision GRANTABLE_WITH_SCOPE, so a grant also requires the actor's tenant to
own the resource.
"""
from __future__ import annotations

from ..catalog import role_capability_matrix

OPERATION_CAPABILITY = {
    "get": ("CAP-08-01", "read"),
    "search": ("CAP-20-01", "request"),
    "report": ("CAP-23-01", "read"),
    "link": ("CAP-10-01", "request"),
}


def granted(role: str, op: str) -> bool:
    cap, verb = OPERATION_CAPABILITY[op]
    return (role, cap, verb) in role_capability_matrix()


def grants_for(roles: list[str]) -> list[list[str]]:
    out = []
    for r in roles:
        for op, (cap, verb) in OPERATION_CAPABILITY.items():
            if (r, cap, verb) in role_capability_matrix():
                out.append([r, cap, verb])
    return sorted(out)


class Store:
    def __init__(self, records: list[dict]):
        self.records = {r["recordId"]: r for r in records}

    def get(self, actor, rid):
        r = self.records.get(rid)
        if r is None or r["tenant"] != actor["tenant"]:
            return {"result": "NOT_FOUND"}
        if not granted(actor["role"], "get"):
            return {"result": "DENIED"}
        return {"result": "OK", "record": {"recordId": rid, "content": r["content"]}}

    def search(self, actor, q):
        if not granted(actor["role"], "search"):
            return {"result": "DENIED"}
        hits = sorted(rid for rid, r in self.records.items() if r["tenant"] == actor["tenant"] and q in r["content"])
        return {"result": "OK", "hits": hits, "total": len(hits)}

    def report(self, actor):
        if not granted(actor["role"], "report"):
            return {"result": "DENIED"}
        return {"result": "OK", "recordCount": sum(1 for r in self.records.values() if r["tenant"] == actor["tenant"])}

    def link(self, actor, a, b):
        for rid in (a, b):
            r = self.records.get(rid)
            if r is None or r["tenant"] != actor["tenant"]:
                return {"result": "NOT_FOUND"}
        if not granted(actor["role"], "link"):
            return {"result": "DENIED"}
        return {"result": "LINKED"}


def selfcheck() -> list[dict]:
    return [{"name": "matrix-forensic-reads-vault", "ok": granted("ACT-FORENSIC", "get")},
            {"name": "matrix-collector-cannot-read-vault", "ok": not granted("ACT-COLLECTOR", "get")},
            {"name": "matrix-analyst-grounded-retrieval", "ok": granted("ACT-ANALYST", "search")},
            {"name": "matrix-auditor-audit-views", "ok": granted("ACT-AUDITOR", "report")},
            {"name": "matrix-loaded-350-grants", "ok": len(role_capability_matrix()) == 350}]
