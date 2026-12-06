"""Independent graph and custody-sequence oracle for EXP-07.

Algorithms deliberately differ from the reference SUT: Tarjan strongly connected components
for cycles, breadth-first search for ancestry, dynamic programming over a topological order
for derivation-path counts. Policy (EVIDENCE_PROVENANCE_GRAPH_MODEL.md):
``derived_from`` and ``custody_successor`` must be acyclic; ``correlates_with``/``reports``
may cycle. An edge is VERIFIED only if its endpoints exist in the same tenant, its signature
verifies under the asserting actor's trusted key, and it is not part of a violation;
otherwise it is DECLARED. Nothing here establishes legal or forensic admissibility.
"""
from __future__ import annotations

from collections import deque

ACYCLIC = ("derived_from", "custody_successor")


def tarjan_cyclic_nodes(nodes: list[str], edges: list[tuple[str, str]]) -> set[str]:
    adj: dict[str, list[str]] = {n: [] for n in nodes}
    self_loops = set()
    for a, b in edges:
        adj.setdefault(a, []).append(b)
        adj.setdefault(b, [])
        if a == b:
            self_loops.add(a)
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    on: set[str] = set()
    stack: list[str] = []
    out: set[str] = set(self_loops)
    counter = 0
    for root in sorted(adj):
        if root in index:
            continue
        work = [(root, 0)]
        while work:
            v, i = work.pop()
            if i == 0:
                index[v] = low[v] = counter
                counter += 1
                stack.append(v)
                on.add(v)
            recurse = False
            nbrs = adj[v]
            while i < len(nbrs):
                w = nbrs[i]
                i += 1
                if w not in index:
                    work.append((v, i))
                    work.append((w, 0))
                    recurse = True
                    break
                if w in on:
                    low[v] = min(low[v], index[w])
            if recurse:
                continue
            if low[v] == index[v]:
                comp = []
                while True:
                    w = stack.pop()
                    on.discard(w)
                    comp.append(w)
                    if w == v:
                        break
                if len(comp) > 1:
                    out.update(comp)
            if work:
                parent = work[-1][0]
                low[parent] = min(low[parent], low[v])
    return out


def ancestors_bfs(start: str, edges: list[tuple[str, str]]) -> list[str]:
    adj: dict[str, list[str]] = {}
    for a, b in edges:
        adj.setdefault(a, []).append(b)
    seen = {start}
    q = deque([start])
    while q:
        v = q.popleft()
        for w in adj.get(v, []):
            if w not in seen:
                seen.add(w)
                q.append(w)
    seen.discard(start)
    return sorted(seen)


def count_paths_dp(start: str, edges: list[tuple[str, str]]) -> int:
    """Number of distinct maximal derivation paths from ``start`` to sources (nodes without outgoing edge).
    Requires an acyclic subgraph reachable from ``start``."""
    adj: dict[str, list[str]] = {}
    for a, b in edges:
        adj.setdefault(a, []).append(b)
    reach = [start] + ancestors_bfs(start, edges)
    indeg = {v: 0 for v in reach}
    for v in reach:
        for w in adj.get(v, []):
            indeg[w] += 1
    order, q = [], deque(v for v in reach if indeg[v] == 0)
    while q:
        v = q.popleft()
        order.append(v)
        for w in adj.get(v, []):
            indeg[w] -= 1
            if indeg[w] == 0:
                q.append(w)
    if len(order) != len(reach):
        raise ValueError("cycle in derivation subgraph")
    paths: dict[str, int] = {}
    for v in reversed(order):
        succ = adj.get(v, [])
        paths[v] = 1 if not succ else sum(paths[w] for w in succ)
    return paths[start]


def custody_findings(events: list[dict], verify) -> dict:
    """Sequence oracle for one evidence item's custody events (seq expected 1..max contiguous)."""
    by_seq: dict[int, list[dict]] = {}
    for e in events:
        by_seq.setdefault(e["seq"], []).append(e)
    seqs = sorted(by_seq)
    missing = [s for s in range(1, (seqs[-1] if seqs else 0) + 1) if s not in by_seq]
    duplicates, conflicts = [], []
    for s, es in by_seq.items():
        bodies = {e["body"] for e in es}
        if len(es) > 1 and len(bodies) == 1:
            duplicates.append(s)
        if len(bodies) > 1:
            conflicts.append(s)
    invalid_sig = sorted({e["seq"] for e in events if not verify(e)})
    return {"missingSeq": missing, "duplicateSeq": sorted(duplicates), "conflictingSeq": sorted(conflicts),
            "invalidSignatureSeq": invalid_sig,
            "continuity": "CONTINUOUS" if not (missing or conflicts or invalid_sig) else "BROKEN"}
