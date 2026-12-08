"""In-memory reproduction of the MEC05 Engine G hydration rule (F01 qualification, TEST ONLY).

MEC05 (`product/src/veritrace/provenance.py`, feature/veritrace-mec05-forensics-provenance-custody @
ce489385) never holds the whole graph in memory. For each `append_edge` it hydrates a fresh
`ProvenanceGraph(cycle_check_max_nodes=CYCLE_CHECK_MAX_NODES)` with:

  H1  the source, target and evidence nodes;
  H2  for an acyclic type, every edge of that type whose source lies in the region reachable from the
      target over that type (assertion_version = 1 edges define reachability); refused with
      CYCLE_CHECK_BUDGET_EXCEEDED before the engine runs if the region exceeds CYCLE_CHECK_MAX_NODES + 1;
  H3  for custody_successor, every custody_successor edge into the target (rival claims);
  H4  every edge with the same logical binding (type, source, target, actor, evidence), plus any edge
      with the same edge_id;
  and loads endpoint nodes of every loaded edge, replaying edges in creation order.

This module applies exactly that selection to a FULL reference graph and returns the hydrated graph's
decision, so it can be compared with the full graph's decision for the same proposal. It reads the
reference graph's internal indexes read-only and never mutates it.
"""

from __future__ import annotations

from collections import deque

from veritrace_c02 import graph as G


def _region(full: G.ProvenanceGraph, edge_type: G.EdgeType, start: G.NodeId, limit: int) -> list[G.NodeId]:
    seen = {start}
    order = [start]
    q = deque([start])
    while q and len(order) <= limit:
        n = q.popleft()
        for eid in full._out[edge_type].get(n, ()):  # noqa: SLF001 - read-only qualification access
            m = full._edges[eid][0].target  # noqa: SLF001
            if m not in seen:
                seen.add(m)
                order.append(m)
                q.append(m)
    return order


def hydrated_decision(full: G.ProvenanceGraph, edge: G.Edge, *, cycle_check_max_nodes: int,
                      creation_order: dict[str, int]) -> tuple[str, str]:
    """Return (disposition, reason) that MEC05's hydration would produce for `edge`."""
    hyd = G.ProvenanceGraph(cycle_check_max_nodes=cycle_check_max_nodes)
    loaded_nodes: set[G.NodeId] = set()

    def load_node(nid: G.NodeId | None) -> None:
        if nid is None or nid in loaded_nodes:
            return
        node = full._nodes.get(nid)  # noqa: SLF001
        if node is None:
            return
        if node.subject is not None:
            load_node(node.subject) if node.subject in full._nodes else None  # noqa: SLF001
        hyd.add_node(node)
        loaded_nodes.add(nid)

    for nid in (edge.source, edge.target, edge.evidence_ref):
        load_node(nid)
    if any(n is not None and n not in loaded_nodes for n in (edge.source, edge.target, edge.evidence_ref)):
        return "REJECTED", "NOT_VISIBLE"

    rows: dict[tuple[str, int], G.Edge] = {}

    def take(eid: str) -> None:
        for v in full._edges[eid]:  # noqa: SLF001
            rows[(eid, v.assertion_version)] = v

    rule = G.EDGE_RULES[edge.edge_type]
    if rule.acyclic:
        region = _region(full, edge.edge_type, edge.target, cycle_check_max_nodes + 2)
        if len(region) > cycle_check_max_nodes + 1:
            return "REJECTED", "CYCLE_CHECK_BUDGET_EXCEEDED"
        rset = set(region)
        for src, eids in full._out[edge.edge_type].items():  # noqa: SLF001
            if src in rset:
                for eid in eids:
                    take(eid)
    if edge.edge_type is G.EdgeType.CUSTODY_SUCCESSOR:
        for eid in full._in[G.EdgeType.CUSTODY_SUCCESSOR].get(edge.target, ()):  # noqa: SLF001
            take(eid)
    for eid, versions in full._edges.items():  # noqa: SLF001
        first = versions[0]
        if first.binding() == edge.binding() or eid == edge.edge_id:
            take(eid)
    for (eid, ver), e in sorted(rows.items(), key=lambda kv: (creation_order[kv[0][0]], kv[0][0], kv[0][1])):
        for nid in (e.source, e.target, e.evidence_ref):
            load_node(nid)
        hyd.add_edge(e)
    r = hyd.add_edge(edge)
    return r.disposition.value, r.reason.value
