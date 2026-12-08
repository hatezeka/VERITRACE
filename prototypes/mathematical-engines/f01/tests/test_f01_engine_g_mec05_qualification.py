"""Engine G qualification against the published MEC05 behaviour (hydrated, bounded evaluation).

MEC05 evaluates every proposal on a partially hydrated graph. Qualification question: for every proposal, does
the hydrated decision equal the full-graph decision of the same (byte-identical) Engine G? OD-G-1..6 are NOT
decided here; the tests use Engine G's current rules as they stand.
"""

from __future__ import annotations

import hashlib
import random

from conftest import SEED

from veritrace_c02 import graph as G
from veritrace_c02.common import Interval
from veritrace_f01.g_hydration import hydrated_decision

TEN = "t"
CB = G.ConfidenceBasis.DECLARED


def h(x) -> bytes:
    return hashlib.sha256(repr(x).encode()).digest()


def build_nodes(rnd: random.Random):
    nodes = []
    ev = [G.Node(G.NodeId(TEN, G.NodeType.EVIDENCE, f"e{i}", 1), h(("e", i)),
                 Interval(rnd.randint(0, 50), rnd.randint(50, 100))) for i in range(5)]
    nodes += ev
    der = []
    for i in range(7):
        parents = ()
        if rnd.random() < 0.5:
            tgt = rnd.choice(ev + der) if der else rnd.choice(ev)
            parents = (G.ParentRef(tgt.id, tgt.digest if rnd.random() < 0.7 else h("wrong")),)
        n = G.Node(G.NodeId(TEN, G.NodeType.DERIVED, f"d{i}", 1), h(("d", i)),
                   Interval(rnd.randint(0, 80), rnd.randint(80, 160)), declared_parents=parents)
        der.append(n)
    nodes += der
    subj = G.NodeId(TEN, G.NodeType.EVIDENCE, "e0", 1)
    cust = [G.Node(G.NodeId(TEN, G.NodeType.CUSTODY_ACTION, f"c{i}", 1), None,
                   Interval(rnd.randint(0, 40) + 10 * i, rnd.randint(40, 60) + 10 * i),
                   subject=subj if rnd.random() < 0.85 else G.NodeId(TEN, G.NodeType.EVIDENCE, "e1", 1))
            for i in range(6)]
    nodes += cust
    acts = [G.Node(G.NodeId(TEN, G.NodeType.ACTIVITY, f"a{i}", 1), None, Interval(0, 200)) for i in range(2)]
    agents = [G.Node(G.NodeId(TEN, G.NodeType.AGENT, f"g{i}", 1)) for i in range(2)]
    nodes += acts + agents
    return nodes, ev, der, cust, acts, agents


def random_edge(rnd, j, ev, der, cust, acts, agents, used_ids):
    t = rnd.choice([G.EdgeType.DERIVED_FROM] * 4 + [G.EdgeType.CUSTODY_SUCCESSOR] * 3 +
                   [G.EdgeType.GENERATED_BY, G.EdgeType.PERFORMED_BY, G.EdgeType.CORRELATES_WITH])
    if t is G.EdgeType.DERIVED_FROM:
        s, d = rnd.choice(der), rnd.choice(ev + der)
    elif t is G.EdgeType.CUSTODY_SUCCESSOR:
        s, d = rnd.choice(cust), rnd.choice(cust)
    elif t is G.EdgeType.GENERATED_BY:
        s, d = rnd.choice(ev + der), rnd.choice(acts)
    elif t is G.EdgeType.PERFORMED_BY:
        s, d = rnd.choice(acts), rnd.choice(agents)
    else:
        allnodes = ev + der + cust
        s, d = rnd.choice(allnodes), rnd.choice(allnodes)
    eid = f"x{j}"
    version = 1
    if used_ids and rnd.random() < 0.08:
        eid = rnd.choice(sorted(used_ids))  # identity reuse: duplicate / conflict / version paths
        version = rnd.choice([1, 2])
    actor = rnd.choice(["w1", "w2"])
    return G.Edge(eid, version, TEN, t, s.id, d.id, actor, CB, j)


def _unbounded_path(full: G.ProvenanceGraph, et: G.EdgeType, start: G.NodeId, goal: G.NodeId) -> bool:
    """Independent unbounded reachability oracle over the full graph (no budget, no shortcut)."""
    if start == goal:
        return True
    seen, stack = {start}, [start]
    while stack:
        n = stack.pop()
        for eid in full._out[et].get(n, ()):  # noqa: SLF001 - read-only oracle
            m = full._edges[eid][0].target  # noqa: SLF001
            if m == goal:
                return True
            if m not in seen:
                seen.add(m)
                stack.append(m)
    return False


def run_sequence(seed: int, steps: int, cap: int) -> tuple[int, list]:
    rnd = random.Random(seed)
    full = G.ProvenanceGraph(cycle_check_max_nodes=cap)
    nodes, ev, der, cust, acts, agents = build_nodes(rnd)
    for n in nodes:
        assert full.add_node(n).accepted
    order: dict[str, int] = {}
    mismatches = []
    compared = 0
    for j in range(steps):
        e = random_edge(rnd, j, ev, der, cust, acts, agents, set(order))
        hyd = hydrated_decision(full, e, cycle_check_max_nodes=cap, creation_order=order)
        closes = G.EDGE_RULES[e.edge_type].acyclic and _unbounded_path(full, e.edge_type, e.target, e.source)
        r = full.add_edge(e)
        compared += 1
        if (r.disposition.value, r.reason.value) != hyd:
            mismatches.append((j, e.edge_type.value, (r.disposition.value, r.reason.value), hyd, closes))
        if e.edge_id not in order and r.disposition in (G.Disposition.APPENDED, G.Disposition.APPENDED_DISPUTED):
            order[e.edge_id] = j
    return compared, mismatches


def test_hydrated_decision_equals_full_graph_decision_without_budget_pressure():
    total = 0
    for k in range(60):
        compared, mism = run_sequence(SEED + 100 + k, 120, cap=10_000)
        total += compared
        assert mism == [], mism[:5]
    assert total == 60 * 120


def test_under_budget_pressure_divergences_are_budget_accounting_only_and_never_close_a_cycle():
    """F01-G-01 / F01-G-02. Under a small cycle budget the MEC05 hydrated path and the full engine can disagree,
    because they account the budget differently: MEC05 refuses when the region reachable from the target exceeds
    the budget (before Engine G's own validation runs); Engine G counts nodes visited by its BFS after an O(1)
    shortcut on the source's incoming edges. Asserted, with an independent unbounded reachability oracle:
      * a hydrated APPEND never closes a forbidden cycle (soundness);
      * every hydrated refusal in a divergence is CYCLE_CHECK_BUDGET_EXCEEDED (fail closed);
      * every full-engine refusal in a divergence that the hydrated path appended is budget exhaustion.
    OD-G-5 (bounded fail-closed cycle check) stays OPEN; F01 records the two budget semantics."""
    kinds = {"both_refuse": 0, "mec05_over_refusal": 0, "mec05_refuses_idempotent": 0,
             "mec05_appends_engine_budget_refusal": 0}
    for k in range(80):
        _, mism = run_sequence(SEED + 500 + k, 120, cap=3)
        for j, et, full_r, hyd_r, closes in mism:
            assert et in ("derived_from", "custody_successor")
            appended = ("APPENDED", "APPENDED_DISPUTED")
            budget = "CYCLE_CHECK_BUDGET_EXCEEDED"
            assert budget in (full_r[1], hyd_r[1]), (j, et, full_r, hyd_r)  # only budget accounting diverges
            if hyd_r[0] in appended:
                assert not closes, (j, et, full_r, hyd_r)  # soundness: never closes a forbidden cycle
                assert full_r == ("REJECTED", budget), (j, et, full_r, hyd_r)
                kinds["mec05_appends_engine_budget_refusal"] += 1
            elif hyd_r[0] == "REJECTED" and full_r[0] == "REJECTED":
                kinds["both_refuse"] += 1
            elif full_r[0] in appended:
                assert hyd_r == ("REJECTED", budget) and not closes
                kinds["mec05_over_refusal"] += 1
            else:
                assert hyd_r == ("REJECTED", budget) and full_r[0] in ("DUPLICATE", "CONFLICT"), (full_r, hyd_r)
                kinds["mec05_refuses_idempotent"] += 1
    assert kinds["mec05_over_refusal"] > 0 and kinds["mec05_appends_engine_budget_refusal"] > 0
    print("F01-G-01/02 divergence counts:", kinds)
