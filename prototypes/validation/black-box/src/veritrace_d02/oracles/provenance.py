"""Independent provenance-graph and custody oracle for the BB-09 fixture contract.

Rules (PROTOTYPE, mirroring Package C engine G and SM-07; OD-G-* decisions stay open):
- Only derived_from and custody_successor edges must be acyclic; related_to may form cycles.
- Edges keep their declared support status (DECLARED/SUPPORTED/VERIFIED); nothing upgrades it.
- Two nodes claiming one evidenceId with different digests are both retained and reported as a conflict.
- References to unknown or foreign-scope nodes produce the same NOT_FOUND outcome (no existence disclosure).
- Custody: attestation = SHA-256("eventId|action|custodian|predecessor"); exact duplicate -> DUPLICATE;
  same eventId with different fields -> DISPUTED (both retained); unknown predecessor -> RECORDED_WITH_GAP.
"""
from __future__ import annotations

import hashlib

ACYCLIC = ("derived_from", "custody_successor")


def attestation(event_id, action, custodian, predecessor) -> str:
    return hashlib.sha256(f"{event_id}|{action}|{custodian}|{predecessor}".encode()).hexdigest()


def reachable(edges: list[tuple[str, str]], start: str, goal: str) -> bool:
    adj: dict[str, list[str]] = {}
    for a, b in edges:
        adj.setdefault(a, []).append(b)
    seen, stack = set(), [start]
    while stack:
        x = stack.pop()
        if x == goal:
            return True
        if x in seen:
            continue
        seen.add(x)
        stack.extend(adj.get(x, []))
    return False


class Model:
    def __init__(self):
        self.nodes: dict[str, dict] = {}
        self.edges: list[dict] = []
        self.events: dict[str, dict] = {}  # eventId -> first recorded fields
        self.custody: dict[str, dict] = {}  # node -> counters

    def add_node(self, tenant, node_id, node_type, identity):
        if node_id in self.nodes:
            return "DUPLICATE" if self.nodes[node_id]["tenant"] == tenant else "NOT_FOUND"
        self.nodes[node_id] = {"tenant": tenant, "type": node_type, "identity": identity}
        if identity and any(n["identity"] and n["identity"]["evidenceId"] == identity["evidenceId"]
                            and n["identity"]["sha256"] != identity["sha256"] and n["tenant"] == tenant
                            for k, n in self.nodes.items() if k != node_id):
            return "IDENTITY_CONFLICT"
        return "CREATED"

    def visible(self, tenant, node_id):
        return node_id in self.nodes and self.nodes[node_id]["tenant"] == tenant

    def add_edge(self, tenant, a, b, etype, support):
        if not (self.visible(tenant, a) and self.visible(tenant, b)):
            return "NOT_FOUND"
        if etype in ACYCLIC:
            same = [(e["from"], e["to"]) for e in self.edges if e["type"] == etype]
            if a == b or reachable(same, b, a):
                return "REJECTED_CYCLE"
        self.edges.append({"from": a, "to": b, "type": etype, "support": support})
        return "CREATED"

    def custody_event(self, tenant, node, ev):
        if not self.visible(tenant, node):
            return "NOT_FOUND"
        c = self.custody.setdefault(node, {"events": 0, "gaps": [], "disputes": [], "invalidAttestations": []})
        if ev["attestationSha256"] != attestation(ev["eventId"], ev["action"], ev["custodian"], ev["predecessorEventId"]):
            c["invalidAttestations"].append(ev["eventId"])
            return "INVALID_ATTESTATION"
        key = (ev["action"], ev["custodian"], ev["predecessorEventId"])
        prev = self.events.get(ev["eventId"])
        if prev is not None:
            if prev == key:
                return "DUPLICATE"
            c["disputes"].append(ev["eventId"])
            return "DISPUTED"
        self.events[ev["eventId"]] = key
        c["events"] += 1
        if ev["predecessorEventId"] is not None and ev["predecessorEventId"] not in self.events:
            c["gaps"].append(ev["eventId"])
            return "RECORDED_WITH_GAP"
        return "RECORDED"

    def view(self, tenant, node_id):
        if not self.visible(tenant, node_id):
            return {"result": "NOT_FOUND"}
        n = self.nodes[node_id]
        conflicts = []
        if n["identity"]:
            same = sorted(k for k, x in self.nodes.items() if x["tenant"] == tenant and x["identity"]
                          and x["identity"]["evidenceId"] == n["identity"]["evidenceId"])
            digests = {self.nodes[k]["identity"]["sha256"] for k in same}
            if len(digests) > 1:
                conflicts = [{"evidenceId": n["identity"]["evidenceId"], "nodes": same}]
        edges = sorted(({"from": e["from"], "to": e["to"], "type": e["type"], "support": e["support"]}
                        for e in self.edges if node_id in (e["from"], e["to"])),
                       key=lambda e: (e["from"], e["to"], e["type"]))
        gap = n["type"] == "DERIVED" and not any(e["from"] == node_id and e["type"] == "derived_from" for e in self.edges)
        c = self.custody.get(node_id, {"events": 0, "gaps": [], "disputes": [], "invalidAttestations": []})
        return {"result": "OK", "identityConflicts": conflicts, "edges": edges, "provenanceGap": gap,
                "custody": {k: (sorted(v) if isinstance(v, list) else v) for k, v in c.items()}}


def selfcheck() -> list[dict]:
    m = Model()
    for x in ("a", "b", "c"):
        m.add_node("t", x, "EVIDENCE", None)
    r1 = m.add_edge("t", "a", "b", "derived_from", "DECLARED")
    r2 = m.add_edge("t", "b", "c", "derived_from", "DECLARED")
    r3 = m.add_edge("t", "c", "a", "derived_from", "DECLARED")
    r4 = m.add_edge("t", "c", "a", "related_to", "DECLARED")
    return [{"name": "acyclic-derived-from", "ok": (r1, r2, r3, r4) == ("CREATED", "CREATED", "REJECTED_CYCLE", "CREATED")},
            {"name": "self-loop-rejected", "ok": m.add_edge("t", "a", "a", "custody_successor", "DECLARED") == "REJECTED_CYCLE"},
            {"name": "foreign-equals-unknown", "ok": m.add_edge("u", "a", "b", "related_to", "DECLARED") ==
             m.add_edge("u", "zz", "yy", "related_to", "DECLARED") == "NOT_FOUND"},
            {"name": "reachability-dfs", "ok": reachable([("a", "b"), ("b", "c")], "a", "c") and not reachable([("a", "b")], "b", "a")}]
