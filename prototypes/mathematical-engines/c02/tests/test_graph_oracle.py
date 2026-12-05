"""Engine G versus the independent naive oracle on randomly generated graphs (hypothesis, derandomized)."""

from __future__ import annotations

import random

from hypothesis import given
from hypothesis import strategies as st
from helpers import h
from oracles import graph_oracle as O

from veritrace_c02.graph import (Budget, Completeness, ConfidenceBasis, Edge, EdgeType, Node, NodeId, NodeType,
                                 ProvenanceGraph, strongly_connected_components, verify_snapshot)

TEN = "t"
BIG = Budget(10_000, 1_000_000, 10_000, 1_000_000)


def vid(i: int, n_orig: int) -> NodeId:
    return NodeId(TEN, NodeType.EVIDENCE if i < n_orig else NodeType.DERIVED, f"v{i:03d}", 1)


@st.composite
def graphs(draw, max_n: int = 10):
    n = draw(st.integers(2, max_n))
    n_orig = draw(st.integers(1, n - 1))
    proposals = draw(st.lists(st.tuples(st.integers(n_orig, n - 1), st.integers(0, n - 1)), max_size=3 * n))
    return n, n_orig, proposals


def build(n: int, n_orig: int, proposals) -> tuple[ProvenanceGraph, list[bool]]:
    g = ProvenanceGraph()
    for i in range(n):
        assert g.add_node(Node(vid(i, n_orig), h(i))).accepted
    accepted = []
    for j, (a, b) in enumerate(proposals):
        r = g.add_edge(Edge(f"e{j}", 1, TEN, EdgeType.DERIVED_FROM, vid(a, n_orig), vid(b, n_orig), "w",
                            ConfidenceBasis.DECLARED, j))
        accepted.append(r.accepted)
    return g, accepted


@given(graphs())
def test_cycle_prevention_matches_closure_oracle(spec):
    n, n_orig, proposals = spec
    g, accepted = build(n, n_orig, proposals)
    assert accepted == O.accept_dag_edges(n, proposals)
    assert verify_snapshot(*g.snapshot(TEN), TEN).cycles == {}


@given(graphs())
def test_ancestors_descendants_origins_match_oracle(spec):
    n, n_orig, proposals = spec
    g, _ = build(n, n_orig, proposals)
    edges = {p for p, ok in zip(proposals, O.accept_dag_edges(n, proposals)) if ok}
    reach = O.closure(n, edges)
    for i in range(n):
        anc = g.ancestors(TEN, vid(i, n_orig), BIG)
        assert anc.completeness is Completeness.COMPLETE
        assert {int(x.key[1:]) for x in anc.reached()} == {j for j in range(n) if reach[i][j]}
        desc = g.descendants(TEN, vid(i, n_orig), BIG)
        assert {int(x.key[1:]) for x in desc.reached()} == {j for j in range(n) if reach[j][i]}
        closure_i = {i} | {j for j in range(n) if reach[i][j]}
        sinks = {j for j in closure_i if not any(a == j for a, _ in edges)}
        o = g.origins(TEN, vid(i, n_orig), BIG)
        assert {int(x.key[1:]) for x in o.originals} == {j for j in sinks if j < n_orig}
        assert {int(x.key[1:]) for x in o.unresolved_derived} == {j for j in sinks if j >= n_orig}


@given(graphs(max_n=8))
def test_paths_and_impact_match_brute_force(spec):
    n, n_orig, proposals = spec
    g, _ = build(n, n_orig, proposals)
    edges = {p for p, ok in zip(proposals, O.accept_dag_edges(n, proposals)) if ok}
    sources = {a for a, _ in edges}
    for i in range(n):
        expected = O.all_simple_paths(edges, i, lambda v: v not in sources)
        got = g.provenance_paths(TEN, vid(i, n_orig), BIG)
        assert got.completeness is Completeness.COMPLETE
        assert sorted(tuple(int(x.key[1:]) for x in p) for p in got.paths) == sorted(expected)
    for x in range(n):
        imp = g.impact_of(TEN, vid(x, n_orig), BIG)
        reach = O.closure(n, edges)
        for d in (j for j in range(n) if reach[j][x]):
            paths = O.all_simple_paths(edges, d, lambda v: v < n_orig)
            independent = any(p[-1] < n_orig and p[-1] != x and x not in p for p in paths)
            want = "HAS_INDEPENDENT_LINEAGE" if independent else "FULLY_DEPENDENT"
            assert imp.classification[vid(d, n_orig)] == want


@given(graphs(max_n=9), st.data())
def test_claimed_path_validation_matches_edge_set(spec, data):
    n, n_orig, proposals = spec
    g, _ = build(n, n_orig, proposals)
    edges = {p for p, ok in zip(proposals, O.accept_dag_edges(n, proposals)) if ok}
    path = data.draw(st.lists(st.integers(0, n - 1), min_size=2, max_size=5, unique=True))
    expected = all((a, b) in edges for a, b in zip(path, path[1:]))
    assert g.verify_derivation_path(TEN, [vid(i, n_orig) for i in path]).valid is expected


@given(st.integers(2, 12), st.lists(st.tuples(st.integers(0, 11), st.integers(0, 11)), max_size=40))
def test_iterative_tarjan_matches_mutual_reachability(n, raw_edges):
    edges = {(a % n, b % n) for a, b in raw_edges if a % n != b % n}
    ids = [NodeId(TEN, NodeType.DERIVED, f"v{i:03d}", 1) for i in range(n)]
    succ: dict[NodeId, list[NodeId]] = {}
    for a, b in sorted(edges):
        succ.setdefault(ids[a], []).append(ids[b])
    comps = {frozenset(int(x.key[1:]) for x in c) for c in strongly_connected_components(ids, succ) if len(c) > 1}
    assert comps == O.scc_partition(n, edges)
    snap_nodes = tuple(Node(i, h(i)) for i in ids)
    snap_edges = tuple(Edge(f"s{k}", 1, TEN, EdgeType.DERIVED_FROM, ids[a], ids[b], "w", ConfidenceBasis.DECLARED, 0)
                       for k, (a, b) in enumerate(sorted(edges)))
    rep = verify_snapshot(snap_nodes, snap_edges, TEN)
    found = {frozenset(int(x.key[1:]) for x in c) for c in rep.cycles.get(EdgeType.DERIVED_FROM, ())}
    assert found == O.scc_partition(n, edges)
    assert rep.consistent is (not found)


@given(graphs(), st.randoms(use_true_random=False))
def test_projection_digest_independent_of_insertion_order(spec, rnd):
    n, n_orig, proposals = spec
    # Keep only edges that the oracle accepts in the drawn order, then insert them in a shuffled order:
    # an acyclic edge set is accepted in any order, so the projection must be identical.
    keep = [p for p, ok in zip(proposals, O.accept_dag_edges(n, proposals)) if ok]
    def make(order: list[int]) -> str:
        g = ProvenanceGraph()
        nodes = list(range(n))
        rnd.shuffle(nodes)
        for i in nodes:
            g.add_node(Node(vid(i, n_orig), h(i)))
        for k in order:
            a, b = keep[k]
            assert g.add_edge(Edge(f"k{k}", 1, TEN, EdgeType.DERIVED_FROM, vid(a, n_orig), vid(b, n_orig), "w",
                                   ConfidenceBasis.DECLARED, k)).accepted
        return g.projection_digest(TEN)
    order = list(range(len(keep)))
    shuffled = order[:]
    rnd.shuffle(shuffled)
    assert make(order) == make(shuffled)


def test_large_random_dag_against_oracle_seeded():
    rng = random.Random(0xC02)
    n, n_orig = 60, 15
    proposals = [(rng.randrange(n_orig, n), rng.randrange(n)) for _ in range(400)]
    g, accepted = build(n, n_orig, proposals)
    assert accepted == O.accept_dag_edges(n, proposals)
    edges = {p for p, ok in zip(proposals, accepted) if ok}
    reach = O.closure(n, edges)
    for i in range(n_orig, n):
        assert {int(x.key[1:]) for x in g.ancestors(TEN, vid(i, n_orig), BIG).reached()} == \
            {j for j in range(n) if reach[i][j]}
