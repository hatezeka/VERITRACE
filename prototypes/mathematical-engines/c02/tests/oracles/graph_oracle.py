"""Independent naive graph oracle for Engine G tests.

Deliberately simple and written separately from the engine: integer vertices,
adjacency sets, Warshall transitive closure (O(n^3)), recursive brute-force path
enumeration for small graphs. It shares no code with `veritrace_c02.graph`.
"""

from __future__ import annotations


def closure(n: int, edges: set[tuple[int, int]]) -> list[list[bool]]:
    """reach[i][j] is True iff a non-empty directed path i -> j exists (Warshall)."""
    reach = [[False] * n for _ in range(n)]
    for a, b in edges:
        reach[a][b] = True
    for k in range(n):
        for i in range(n):
            if reach[i][k]:
                row_k = reach[k]
                row_i = reach[i]
                for j in range(n):
                    if row_k[j]:
                        row_i[j] = True
    return reach


def accept_dag_edges(n: int, proposals: list[tuple[int, int]]) -> list[bool]:
    """Sequentially accept proposals that keep the relation acyclic and irreflexive.

    Recomputes the full closure for every proposal (no incremental cleverness).
    A duplicate (a, b) already present is reported as not newly accepted.
    """
    accepted: set[tuple[int, int]] = set()
    out = []
    for a, b in proposals:
        if a == b or (a, b) in accepted:
            out.append(False)
            continue
        reach = closure(n, accepted)
        if reach[b][a]:
            out.append(False)
            continue
        accepted.add((a, b))
        out.append(True)
    return out


def reachable_from(n: int, edges: set[tuple[int, int]], start: int) -> set[int]:
    reach = closure(n, edges)
    return {j for j in range(n) if reach[start][j]}


def all_simple_paths(edges: set[tuple[int, int]], start: int, stop) -> list[tuple[int, ...]]:
    """Every simple path from start that ends where `stop(node)` holds (recursive; small graphs only)."""
    succ: dict[int, list[int]] = {}
    for a, b in edges:
        succ.setdefault(a, []).append(b)
    res: list[tuple[int, ...]] = []

    def go(path: tuple[int, ...]) -> None:
        last = path[-1]
        if stop(last):
            res.append(path)
            return
        for m in succ.get(last, []):
            if m not in path:
                go(path + (m,))

    go((start,))
    return res


def has_cycle_members(n: int, edges: set[tuple[int, int]]) -> set[int]:
    """Vertices lying on some directed cycle (reach[i][i])."""
    reach = closure(n, edges)
    return {i for i in range(n) if reach[i][i]}


def scc_partition(n: int, edges: set[tuple[int, int]]) -> set[frozenset[int]]:
    """Non-trivial strongly connected components via mutual reachability."""
    reach = closure(n, edges)
    comps: set[frozenset[int]] = set()
    for i in range(n):
        if reach[i][i]:
            comps.add(frozenset(j for j in range(n) if (reach[i][j] and reach[j][i]) or j == i))
    return comps
