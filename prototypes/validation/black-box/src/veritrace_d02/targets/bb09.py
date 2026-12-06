"""BB-09 fixture targets: provenance graph and custody records (independent implementation)."""
from __future__ import annotations

import hashlib

from .common import Base

ACYCLIC = {"derived_from", "custody_successor"}


def _att(e):
    return hashlib.sha256(f"{e['eventId']}|{e['action']}|{e['custodian']}|{e['predecessorEventId']}".encode()).hexdigest()


class Correct(Base):
    TARGET_ID = "bb09-correct"

    def setup(self):
        self.nodes, self.out_edges, self.edges = {}, {}, []
        self.events, self.cust = {}, {}

    def _vis(self, tenant, nid):
        n = self.nodes.get(nid)
        return n is not None and n["tenant"] == tenant

    def not_visible(self, tenant, nid):
        return {"result": "NOT_FOUND"}

    def identity_conflict(self, p, ident):
        for k, n in self.nodes.items():
            if k != p["nodeId"] and n["tenant"] == p["actor"]["tenant"] and n["identity"] and \
                    n["identity"]["evidenceId"] == ident["evidenceId"] and n["identity"]["sha256"] != ident["sha256"]:
                return True
        return False

    def op_add_node(self, p, m):
        t = p["actor"]["tenant"]
        if p["nodeId"] in self.nodes:
            return {"result": "DUPLICATE"} if self.nodes[p["nodeId"]]["tenant"] == t else self.not_visible(t, p["nodeId"])
        ident = p.get("evidenceIdentity")
        self.nodes[p["nodeId"]] = {"tenant": t, "type": p["nodeType"], "identity": ident}
        if ident and self.identity_conflict(p, ident):
            return {"result": "IDENTITY_CONFLICT"}
        return {"result": "CREATED"}

    def creates_cycle(self, a, b, etype):
        if etype not in ACYCLIC:
            return False
        frontier, seen = [b], set()
        while frontier:
            x = frontier.pop()
            if x == a:
                return True
            if x not in seen:
                seen.add(x)
                frontier += [y for (y, t) in self.out_edges.get(x, []) if t == etype]
        return False

    def store_support(self, s):
        return s

    def op_add_edge(self, p, m):
        t = p["actor"]["tenant"]
        for nid in (p["fromNode"], p["toNode"]):
            if not self._vis(t, nid):
                return self.not_visible(t, nid)
        if self.creates_cycle(p["fromNode"], p["toNode"], p["edgeType"]):
            return {"result": "REJECTED_CYCLE"}
        e = {"from": p["fromNode"], "to": p["toNode"], "type": p["edgeType"], "support": self.store_support(p["support"])}
        self.edges.append(e)
        self.out_edges.setdefault(e["from"], []).append((e["to"], e["type"]))
        return {"result": "CREATED"}

    def attestation_ok(self, e):
        return e["attestationSha256"] == _att(e)

    def count_event(self, c):
        c["events"] += 1

    def op_custody_event(self, p, m):
        t, node = p["actor"]["tenant"], p["evidenceNode"]
        if not self._vis(t, node):
            return self.not_visible(t, node)
        c = self.cust.setdefault(node, {"events": 0, "gaps": [], "disputes": [], "invalidAttestations": []})
        if not self.attestation_ok(p):
            c["invalidAttestations"].append(p["eventId"])
            return {"result": "INVALID_ATTESTATION"}
        key = (p["action"], p["custodian"], p["predecessorEventId"])
        if p["eventId"] in self.events:
            if self.events[p["eventId"]] == key:
                return self.on_duplicate(c, p)
            c["disputes"].append(p["eventId"])
            return {"result": "DISPUTED"}
        self.events[p["eventId"]] = key
        self.count_event(c)
        if p["predecessorEventId"] is not None and p["predecessorEventId"] not in self.events:
            c["gaps"].append(p["eventId"])
            return {"result": "RECORDED_WITH_GAP"}
        return {"result": "RECORDED"}

    def on_duplicate(self, c, p):
        return {"result": "DUPLICATE"}

    def op_view(self, p, m):
        t, nid = p["actor"]["tenant"], p["nodeId"]
        if not self._vis(t, nid):
            return self.not_visible(t, nid)
        n = self.nodes[nid]
        conflicts = []
        if n["identity"]:
            ev = n["identity"]["evidenceId"]
            same = sorted(k for k, x in self.nodes.items() if x["tenant"] == t and x["identity"] and x["identity"]["evidenceId"] == ev)
            if len({self.nodes[k]["identity"]["sha256"] for k in same}) > 1:
                conflicts = [{"evidenceId": ev, "nodes": same}]
        edges = sorted((dict(e) for e in self.edges if nid in (e["from"], e["to"])), key=lambda e: (e["from"], e["to"], e["type"]))
        gap = n["type"] == "DERIVED" and not any(e["from"] == nid and e["type"] == "derived_from" for e in self.edges)
        c = self.cust.get(nid, {"events": 0, "gaps": [], "disputes": [], "invalidAttestations": []})
        return {"result": "OK", "identityConflicts": conflicts, "edges": edges, "provenanceGap": gap,
                "custody": {k: (sorted(v) if isinstance(v, list) else v) for k, v in c.items()}}


class SilentIdentityResolution(Correct):
    """A later identity claim silently replaces the earlier node's identity (conflict hidden)."""

    def op_add_node(self, p, m):
        ident = p.get("evidenceIdentity")
        if ident:
            for n in self.nodes.values():
                if n["identity"] and n["identity"]["evidenceId"] == ident["evidenceId"]:
                    n["identity"] = dict(ident)
        r = super().op_add_node(p, m)
        return {"result": "CREATED"} if r["result"] == "IDENTITY_CONFLICT" else r


class AcceptsCycles(Correct):
    def creates_cycle(self, a, b, etype):
        return False


class ErrorDisclosure(Correct):
    """Foreign-scope references are DENIED while unknown references are NOT_FOUND (existence leak)."""

    def not_visible(self, tenant, nid):
        return {"result": "DENIED"} if nid in self.nodes else {"result": "NOT_FOUND"}


class SupportUpgrade(Correct):
    """Declared relationships are stored as VERIFIED."""

    def store_support(self, s):
        return "VERIFIED" if s == "DECLARED" else s


class DuplicateCustodyCounted(Correct):
    """Exact duplicate custody events are counted again."""

    def on_duplicate(self, c, p):
        c["events"] += 1
        return {"result": "RECORDED"}


class AttestationNotChecked(Correct):
    def attestation_ok(self, e):
        return True
