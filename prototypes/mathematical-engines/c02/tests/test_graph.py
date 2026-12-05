"""Engine G unit, boundary, negative and adversarial tests (expectations written from the canonical spec)."""

from __future__ import annotations

import dataclasses

import pytest
from helpers import h

from veritrace_c02.common import Interval, ValidationError
from veritrace_c02.graph import (Availability, Budget, Completeness, ConfidenceBasis, Disposition, Edge, EdgeType,
                                 GReason, Node, NodeId, NodeType, Origin, ParentRef, ProvenanceGraph, verify_snapshot)
from veritrace_math.outcomes import Outcome

T, E = NodeType, EdgeType
TEN = "tenant-a"
BIG = Budget(max_depth=1_000_000, max_nodes=1_000_000, max_fanout=10_000, max_paths=10_000)


def nid(t: NodeType, k: str, v: int = 1, tenant: str = TEN) -> NodeId:
    return NodeId(tenant, t, k, v)


def ev(k: str, **kw) -> Node:
    return Node(nid(T.EVIDENCE, k, tenant=kw.pop("tenant", TEN)), h(k), **kw)


def dv(k: str, parents=(), **kw) -> Node:
    return Node(nid(T.DERIVED, k, tenant=kw.pop("tenant", TEN)), h(k),
                declared_parents=tuple(ParentRef(p, h(p.key)) for p in parents), **kw)


_n = [0]


def edge(s: NodeId, t: NodeId, et: EdgeType = E.DERIVED_FROM, eid: str | None = None, **kw) -> Edge:
    _n[0] += 1
    return Edge(eid or f"e{_n[0]}", kw.pop("version", 1), kw.pop("tenant", s.tenant), et, s, t,
                kw.pop("actor", "worker"), kw.pop("basis", ConfidenceBasis.DECLARED), kw.pop("receipt", 0), **kw)


def chain_graph(length: int) -> tuple[ProvenanceGraph, list[NodeId]]:
    g = ProvenanceGraph()
    ids = [nid(T.EVIDENCE, "c0")]
    g.add_node(ev("c0"))
    for i in range(1, length):
        n = dv(f"c{i}", [ids[-1]])
        assert g.add_node(n).accepted
        assert g.add_edge(edge(n.id, ids[-1], eid=f"c{i}")).accepted
        ids.append(n.id)
    return g, ids


# ------------------------------------------------------------------ identity


class TestNodeIdentity:
    @pytest.mark.parametrize("bad", [
        dict(tenant=""), dict(tenant=7), dict(key=""), dict(key="a\nb"), dict(key="x" * 257),
        dict(version=-1), dict(version=True), dict(version=1.0), dict(node_type="EVIDENCE"),
    ])
    def test_invalid_identity_components_rejected(self, bad):
        args = dict(tenant=TEN, node_type=T.EVIDENCE, key="k", version=1) | bad
        with pytest.raises(ValidationError):
            NodeId(**args)

    def test_evidence_requires_exact_digest(self):
        g = ProvenanceGraph()
        r = g.add_node(Node(nid(T.EVIDENCE, "x")))
        assert (r.disposition, r.reason) == (Disposition.REJECTED, GReason.MALFORMED)
        r = g.add_node(Node(nid(T.EVIDENCE, "x"), b"\x00" * 31))
        assert r.reason is GReason.MALFORMED
        assert g.revision == 0 and g.rejection_log()

    def test_hex_digest_is_normalized_to_bytes(self):
        g = ProvenanceGraph()
        assert g.add_node(Node(nid(T.EVIDENCE, "x"), "ab" * 32)).accepted
        assert g.node(TEN, nid(T.EVIDENCE, "x")).digest == bytes.fromhex("ab" * 32)

    def test_duplicate_identical_node_is_idempotent(self):
        g = ProvenanceGraph()
        assert g.add_node(ev("a")).accepted
        rev = g.revision
        r = g.add_node(ev("a"))
        assert (r.disposition, r.reason) == (Disposition.DUPLICATE, GReason.DUPLICATE_IDENTICAL)
        assert g.revision == rev and g.node_count() == 1

    def test_conflicting_node_with_same_identity_never_overwrites(self):
        g = ProvenanceGraph()
        g.add_node(ev("a"))
        competing = Node(nid(T.EVIDENCE, "a"), h("other"))
        r = g.add_node(competing)
        assert (r.disposition, r.reason) == (Disposition.CONFLICT, GReason.IDENTITY_CONFLICT)
        assert g.node(TEN, nid(T.EVIDENCE, "a")).digest == h("a")  # original retained
        (c,) = g.conflicts(TEN)
        assert c.competing == competing and c.category is GReason.IDENTITY_CONFLICT

    def test_versions_are_distinct_identities(self):
        g = ProvenanceGraph()
        assert g.add_node(Node(nid(T.EVIDENCE, "a", 1), h(1))).accepted
        assert g.add_node(Node(nid(T.EVIDENCE, "a", 2), h(2))).accepted
        assert g.node_count() == 2

    @pytest.mark.parametrize("node", [
        Node(nid(T.EVIDENCE, "x"), h(1), declared_parents=(ParentRef(nid(T.EVIDENCE, "p")),)),
        Node(nid(T.CUSTODY_ACTION, "c")),
        Node(nid(T.VERIFICATION_RESULT, "v"), subject=nid(T.EVIDENCE, "x")),
        Node(nid(T.EXTERNAL_COMMITMENT, "c"), subject=nid(T.EVIDENCE, "x", tenant="tenant-b")),
        Node(nid(T.DERIVED, "d"), h(1), declared_parents=(ParentRef(nid(T.EVIDENCE, "p", tenant="tenant-b")),)),
        Node(nid(T.DERIVED, "d"), h(1), declared_parents=("not a parent ref",)),
        Node(nid(T.SOURCE, "s"), availability="AVAILABLE"),
        Node(nid(T.SOURCE, "s"), interval=(0, 1)),
        Node(nid(T.SOURCE, "s"), digest=b"short"),
    ])
    def test_structurally_invalid_nodes_rejected(self, node):
        r = ProvenanceGraph().add_node(node)
        assert (r.disposition, r.reason) == (Disposition.REJECTED, GReason.MALFORMED)

    def test_interval_validation(self):
        with pytest.raises(ValidationError):
            Interval(5, 4)
        with pytest.raises(ValidationError):
            Interval(True, 4)
        assert Interval(1, 2).definitely_before(Interval(3, 4))
        assert not Interval(1, 3).definitely_before(Interval(3, 4))
        assert Interval(1, 3).overlaps(Interval(3, 4)) and not Interval(1, 2).overlaps(Interval(3, 4))

    def test_origin_scope_is_preserved(self):
        g = ProvenanceGraph()
        o = Origin("src", "stream", "ep-1", 42)
        g.add_node(ev("a", origin=o))
        assert g.node(TEN, nid(T.EVIDENCE, "a")).origin == o
        with pytest.raises(ValidationError):
            Origin("src", "", "ep")


# --------------------------------------------------------------------- edges


class TestEdgeValidation:
    def setup_method(self):
        self.g = ProvenanceGraph()
        for n in (ev("e1"), dv("d1"), dv("d2"), Node(nid(T.ACTIVITY, "act")), Node(nid(T.AGENT, "ag")),
                  Node(nid(T.EVENT, "evt")), Node(nid(T.ASSET, "as")), Node(nid(T.SOURCE, "src"))):
            assert self.g.add_node(n).accepted

    # Expected matrix written by hand from the canonical direction column.
    @pytest.mark.parametrize("et,s,t,ok", [
        (E.DERIVED_FROM, (T.DERIVED, "d1"), (T.EVIDENCE, "e1"), True),
        (E.DERIVED_FROM, (T.DERIVED, "d1"), (T.DERIVED, "d2"), True),
        (E.DERIVED_FROM, (T.EVIDENCE, "e1"), (T.DERIVED, "d1"), False),  # an original is never derived
        (E.DERIVED_FROM, (T.DERIVED, "d1"), (T.ACTIVITY, "act"), False),
        (E.GENERATED_BY, (T.DERIVED, "d1"), (T.ACTIVITY, "act"), True),
        (E.GENERATED_BY, (T.ACTIVITY, "act"), (T.DERIVED, "d1"), False),  # direction is evidence -> activity
        (E.PERFORMED_BY, (T.ACTIVITY, "act"), (T.AGENT, "ag"), True),
        (E.PERFORMED_BY, (T.AGENT, "ag"), (T.ACTIVITY, "act"), False),
        (E.REPORTS, (T.EVENT, "evt"), (T.ASSET, "as"), True),
        (E.REPORTS, (T.AGENT, "ag"), (T.EVENT, "evt"), False),
        (E.CORRELATES_WITH, (T.SOURCE, "src"), (T.ASSET, "as"), True),
        (E.VERIFIED_BY, (T.EVIDENCE, "e1"), (T.EVENT, "evt"), False),
        (E.ANCHORED_TO, (T.EVIDENCE, "e1"), (T.ASSET, "as"), False),
        (E.CUSTODY_SUCCESSOR, (T.DERIVED, "d1"), (T.DERIVED, "d2"), False),
    ])
    def test_endpoint_typing(self, et, s, t, ok):
        r = self.g.add_edge(edge(nid(*s), nid(*t), et))
        assert r.accepted is ok
        if not ok:
            assert r.reason is GReason.INVALID_ENDPOINT_TYPE

    def test_invalid_relationship_type_rejected(self):
        bad = dataclasses.replace(edge(nid(T.DERIVED, "d1"), nid(T.EVIDENCE, "e1")), edge_type="derived_from")
        assert self.g.add_edge(bad).reason is GReason.MALFORMED

    @pytest.mark.parametrize("field,value", [("edge_id", ""), ("assertion_version", 0), ("asserting_actor", ""),
                                             ("confidence_basis", "DECLARED"), ("receipt_time", 1.5),
                                             ("event_interval", (0, 1)), ("evidence_ref", "x"), ("source", "x")])
    def test_malformed_edge_fields_rejected(self, field, value):
        bad = dataclasses.replace(edge(nid(T.DERIVED, "d1"), nid(T.EVIDENCE, "e1")), **{field: value})
        r = self.g.add_edge(bad)
        assert (r.disposition, r.reason) == (Disposition.REJECTED, GReason.MALFORMED)

    def test_self_reference_rejected_for_every_type(self):
        for et in EdgeType:
            r = self.g.add_edge(edge(nid(T.DERIVED, "d1"), nid(T.DERIVED, "d1"), et))
            assert r.reason is GReason.SELF_REFERENCE

    def test_missing_and_foreign_endpoints_are_indistinguishable(self):
        self.g.add_node(ev("foreign", tenant="tenant-b"))
        missing = self.g.add_edge(edge(nid(T.DERIVED, "d1"), nid(T.EVIDENCE, "nope"), eid="x1"))
        foreign = self.g.add_edge(edge(nid(T.DERIVED, "d1"), nid(T.EVIDENCE, "foreign", tenant="tenant-b"), eid="x1"))
        assert missing == foreign  # identical result: no cross-tenant existence disclosure
        assert missing.reason is GReason.NOT_VISIBLE and "tenant-b" not in missing.detail
        wrong_tenant = edge(nid(T.DERIVED, "d1"), nid(T.EVIDENCE, "e1"), tenant="tenant-b")
        assert self.g.add_edge(wrong_tenant).reason is GReason.NOT_VISIBLE
        dangling_ref = edge(nid(T.DERIVED, "d1"), nid(T.EVIDENCE, "e1"), evidence_ref=nid(T.EVIDENCE, "nope"))
        assert self.g.add_edge(dangling_ref).reason is GReason.NOT_VISIBLE

    def test_duplicate_relationships(self):
        e = edge(nid(T.DERIVED, "d1"), nid(T.EVIDENCE, "e1"), eid="dup")
        assert self.g.add_edge(e).accepted
        rev = self.g.revision
        assert self.g.add_edge(e).reason is GReason.DUPLICATE_IDENTICAL
        same_binding = dataclasses.replace(e, edge_id="dup-2")
        assert self.g.add_edge(same_binding).reason is GReason.DUPLICATE_ASSERTION
        assert self.g.revision == rev and self.g.edge_count() == 1
        other_actor = dataclasses.replace(e, edge_id="dup-3", asserting_actor="analyst")
        assert self.g.add_edge(other_actor).accepted  # separately attributable corroboration

    def test_conflicting_assertion_with_same_identity_is_retained_not_applied(self):
        e = edge(nid(T.DERIVED, "d1"), nid(T.EVIDENCE, "e1"), eid="c")
        self.g.add_edge(e)
        competing = dataclasses.replace(e, asserting_actor="mallory")
        r = self.g.add_edge(competing)
        assert (r.disposition, r.reason) == (Disposition.CONFLICT, GReason.IDENTITY_CONFLICT)
        assert self.g.current_edge(TEN, "c").asserting_actor == "worker"

    def test_assertion_versions_append_and_endpoints_are_immutable(self):
        e = edge(nid(T.DERIVED, "d1"), nid(T.EVIDENCE, "e1"), eid="v", receipt=1)
        self.g.add_edge(e)
        v2 = dataclasses.replace(e, assertion_version=2, receipt_time=2, event_interval=Interval(0, 5))
        assert self.g.add_edge(v2).accepted
        assert [x.assertion_version for x in self.g.edge_versions(TEN, "v")] == [1, 2]
        moved = dataclasses.replace(e, assertion_version=3, target=nid(T.DERIVED, "d2"))
        assert self.g.add_edge(moved).reason is GReason.ENDPOINT_IMMUTABLE
        skipped = dataclasses.replace(e, assertion_version=5)
        assert self.g.add_edge(skipped).reason is GReason.VERSION_SEQUENCE
        assert self.g.add_edge(dataclasses.replace(e, edge_id="new", assertion_version=2)).reason is GReason.VERSION_SEQUENCE
        assert self.g.add_edge(v2).reason is GReason.DUPLICATE_IDENTICAL
        assert self.g.edge_versions("tenant-b", "v") == ()

    def test_stale_revision_refused(self):
        r0 = self.g.revision
        assert self.g.add_edge(edge(nid(T.DERIVED, "d1"), nid(T.EVIDENCE, "e1")), expected_revision=r0).accepted
        r = self.g.add_edge(edge(nid(T.DERIVED, "d2"), nid(T.EVIDENCE, "e1")), expected_revision=r0)
        assert r.reason is GReason.STALE_REVISION
        assert self.g.add_node(dv("d9"), expected_revision=r0).reason is GReason.STALE_REVISION


class TestCycles:
    def test_derivation_cycle_rejected_with_witness(self):
        g, ids = chain_graph(6)
        r = g.add_edge(edge(ids[1], ids[5], eid="back"))
        assert r.reason is GReason.FORBIDDEN_CYCLE
        assert r.witness[0] == ids[5] and r.witness[-1] == ids[1] and len(r.witness) == 5
        assert g.edge_count() == 5

    def test_concurrent_proposals_that_jointly_form_a_cycle(self):
        g = ProvenanceGraph()
        a, b = dv("a"), dv("b")
        g.add_node(a), g.add_node(b)
        base = g.revision
        p1 = edge(a.id, b.id, eid="p1")
        p2 = edge(b.id, a.id, eid="p2")
        assert g.add_edge(p1, expected_revision=base).accepted
        assert g.add_edge(p2, expected_revision=base).reason is GReason.STALE_REVISION
        assert g.add_edge(p2, expected_revision=g.revision).reason is GReason.FORBIDDEN_CYCLE
        assert g.edge_count() == 1  # the previously allowed path remains intact

    def test_custody_cycle_rejected(self):
        g = ProvenanceGraph()
        g.add_node(ev("item"))
        acts = [Node(nid(T.CUSTODY_ACTION, f"c{i}"), subject=nid(T.EVIDENCE, "item")) for i in range(3)]
        for a in acts:
            g.add_node(a)
        assert g.add_edge(edge(acts[1].id, acts[0].id, E.CUSTODY_SUCCESSOR)).accepted
        assert g.add_edge(edge(acts[2].id, acts[1].id, E.CUSTODY_SUCCESSOR)).accepted
        assert g.add_edge(edge(acts[0].id, acts[2].id, E.CUSTODY_SUCCESSOR)).reason is GReason.FORBIDDEN_CYCLE

    def test_correlation_cycles_are_legitimate_and_traversal_terminates(self):
        g = ProvenanceGraph()
        ns = [Node(nid(T.EVENT, f"x{i}")) for i in range(5)]
        for n in ns:
            g.add_node(n)
        for i in range(5):
            assert g.add_edge(edge(ns[i].id, ns[(i + 1) % 5].id, E.CORRELATES_WITH)).accepted
        tr = g.traverse(TEN, ns[0].id, (E.CORRELATES_WITH,), reverse=False, budget=BIG)
        assert tr.completeness is Completeness.COMPLETE and len(tr.nodes) == 5 and len(tr.edges) == 5

    def test_cycle_check_budget_fails_closed(self):
        g, ids = chain_graph(50)
        capped = ProvenanceGraph(cycle_check_max_nodes=10)
        for n, _ in [(g.node(TEN, i), None) for i in ids]:
            capped.add_node(n)
        for i in range(1, 50):
            assert capped.add_edge(edge(ids[i], ids[i - 1], eid=f"k{i}")).accepted  # O(1) path: no incoming
        extra = dv("extra")
        capped.add_node(extra)
        capped.add_edge(edge(ids[0 + 1], extra.id, eid="side"))  # gives ids[1] two outputs
        r = capped.add_edge(edge(extra.id, ids[49], eid="probe"))
        assert r.reason is GReason.CYCLE_CHECK_BUDGET_EXCEEDED and not r.accepted
        with pytest.raises(ValidationError):
            ProvenanceGraph(cycle_check_max_nodes=0)


class TestSemanticDisputes:
    def test_timeline_incompatibility_creates_conflict_preserving_both(self):
        g = ProvenanceGraph()
        g.add_node(ev("in", interval=Interval(100, 200)))
        g.add_node(dv("out", [nid(T.EVIDENCE, "in")], interval=Interval(10, 20)))
        r = g.add_edge(edge(nid(T.DERIVED, "out"), nid(T.EVIDENCE, "in")))
        assert (r.disposition, r.reason) == (Disposition.APPENDED_DISPUTED, GReason.TIMELINE_INCOMPATIBLE)
        assert g.edge_count() == 1 and len(g.conflicts(TEN)) == 1

    def test_overlapping_intervals_are_not_ordered(self):
        g = ProvenanceGraph()
        g.add_node(ev("in", interval=Interval(10, 30)))
        g.add_node(dv("out", [nid(T.EVIDENCE, "in")], interval=Interval(5, 15)))
        assert g.add_edge(edge(nid(T.DERIVED, "out"), nid(T.EVIDENCE, "in"))).disposition is Disposition.APPENDED

    def test_generated_by_interval_and_lineage_digest_checks(self):
        g = ProvenanceGraph()
        g.add_node(Node(nid(T.ACTIVITY, "act"), interval=Interval(50, 60)))
        g.add_node(ev("x", interval=Interval(0, 10)))
        assert g.add_edge(edge(nid(T.EVIDENCE, "x"), nid(T.ACTIVITY, "act"), E.GENERATED_BY)).reason \
            is GReason.TIMELINE_INCOMPATIBLE
        g.add_node(Node(nid(T.DERIVED, "d"), h("d"), declared_parents=(ParentRef(nid(T.EVIDENCE, "x"), h("WRONG")),)))
        assert g.add_edge(edge(nid(T.DERIVED, "d"), nid(T.EVIDENCE, "x"))).reason is GReason.LINEAGE_DIGEST_MISMATCH

    def test_custody_subject_mismatch_and_parallel_claims(self):
        g = ProvenanceGraph()
        g.add_node(ev("i1")), g.add_node(ev("i2"))
        c0 = Node(nid(T.CUSTODY_ACTION, "c0"), subject=nid(T.EVIDENCE, "i1"))
        ca = Node(nid(T.CUSTODY_ACTION, "ca"), subject=nid(T.EVIDENCE, "i1"))
        cb = Node(nid(T.CUSTODY_ACTION, "cb"), subject=nid(T.EVIDENCE, "i1"))
        other = Node(nid(T.CUSTODY_ACTION, "o"), subject=nid(T.EVIDENCE, "i2"))
        for n in (c0, ca, cb, other):
            g.add_node(n)
        assert g.add_edge(edge(other.id, c0.id, E.CUSTODY_SUCCESSOR)).reason is GReason.SUBJECT_MISMATCH
        assert g.add_edge(edge(ca.id, c0.id, E.CUSTODY_SUCCESSOR, eid="ca")).disposition is Disposition.APPENDED
        r = g.add_edge(edge(cb.id, c0.id, E.CUSTODY_SUCCESSOR, eid="cb"))
        assert (r.disposition, r.reason) == (Disposition.APPENDED_DISPUTED, GReason.PARALLEL_CUSTODY_CLAIM)
        (c,) = g.conflicts(TEN)
        assert {"ca", "cb"} <= set(c.refs)
        tr = g.reverse_dependencies(TEN, c0.id, BIG, (E.CUSTODY_SUCCESSOR,))
        assert set(tr.reached()) == {ca.id, cb.id}  # both claims remain traceable

    def test_verification_binding(self):
        g = ProvenanceGraph()
        g.add_node(ev("x")), g.add_node(ev("y"))
        ok = Node(nid(T.VERIFICATION_RESULT, "ok"), subject=nid(T.EVIDENCE, "x"), subject_digest=h("x"),
                  verification_outcome=Outcome.VALID)
        wrong_subject = Node(nid(T.VERIFICATION_RESULT, "ws"), subject=nid(T.EVIDENCE, "y"),
                             verification_outcome=Outcome.VALID)
        wrong_digest = Node(nid(T.VERIFICATION_RESULT, "wd"), subject=nid(T.EVIDENCE, "x"),
                            subject_digest=h("tampered"), verification_outcome=Outcome.VALID)
        for n in (ok, wrong_subject, wrong_digest):
            g.add_node(n)
        assert g.add_edge(edge(nid(T.EVIDENCE, "x"), ok.id, E.VERIFIED_BY)).disposition is Disposition.APPENDED
        assert g.add_edge(edge(nid(T.EVIDENCE, "x"), wrong_subject.id, E.VERIFIED_BY)).reason is GReason.SUBJECT_MISMATCH
        assert g.add_edge(edge(nid(T.EVIDENCE, "x"), wrong_digest.id, E.VERIFIED_BY)).reason is GReason.DIGEST_MISMATCH

    def test_dispute_appends_without_rewriting(self):
        g = ProvenanceGraph()
        g.add_node(ev("x")), g.add_node(dv("d"))
        g.add_edge(edge(nid(T.DERIVED, "d"), nid(T.EVIDENCE, "x"), eid="z"))
        before = g.current_edge(TEN, "z")
        assert g.dispute_edge(TEN, "z", "reviewer", "contested attribution").reason is GReason.DISPUTED_ASSERTION
        assert g.current_edge(TEN, "z") == before and g.support_status(TEN, "z").status == "CONFLICTED"
        assert g.dispute_edge("tenant-b", "z", "r", "x").reason is GReason.NOT_VISIBLE
        assert g.dispute_edge(TEN, "z", "", "x").reason is GReason.MALFORMED


# ---------------------------------------------------------------- traversal


class TestTraversal:
    def test_deep_chain_is_iterative(self):
        g, ids = chain_graph(30_000)  # far beyond the default recursion limit
        anc = g.ancestors(TEN, ids[-1], BIG)
        assert anc.completeness is Completeness.COMPLETE and len(anc.nodes) == 30_000
        assert anc.depth[ids[0]] == 29_999
        assert g.origins(TEN, ids[-1], BIG).originals == (ids[0],)
        assert len(g.descendants(TEN, ids[0], BIG).reached()) == 29_999
        assert g.impact_of(TEN, ids[0], BIG).classification[ids[-1]] == "FULLY_DEPENDENT"

    def test_budgets_label_truncation(self):
        g, ids = chain_graph(10)
        tr = g.ancestors(TEN, ids[-1], Budget(3, 100, 10))
        assert tr.completeness is Completeness.PARTIAL and ("DEPTH" in {r for _, r in tr.truncated})
        assert len(tr.nodes) == 4
        tr = g.ancestors(TEN, ids[-1], Budget(100, 4, 10))
        assert tr.completeness is Completeness.PARTIAL and "NODE_BUDGET" in {r for _, r in tr.truncated}
        o = g.origins(TEN, ids[-1], Budget(3, 100, 10))
        assert o.completeness is Completeness.PARTIAL and o.originals == ()  # not claimed absent, just unreached

    def test_fanout_budget_and_convergence(self):
        g = ProvenanceGraph()
        g.add_node(ev("root"))
        fan = [dv(f"f{i}", [nid(T.EVIDENCE, "root")]) for i in range(6)]
        for f in fan:
            g.add_node(f)
            g.add_edge(edge(f.id, nid(T.EVIDENCE, "root")))
        sink = dv("sink", [f.id for f in fan])
        g.add_node(sink)
        for f in fan:
            g.add_edge(edge(sink.id, f.id))
        tr = g.ancestors(TEN, sink.id, Budget(10, 100, 3))
        assert "FANOUT" in {r for _, r in tr.truncated} and len(tr.nodes) == 5
        full = g.ancestors(TEN, sink.id, BIG)
        assert len(full.nodes) == 8 and full.depth[nid(T.EVIDENCE, "root")] == 2  # converging paths, visited once
        paths = g.provenance_paths(TEN, sink.id, BIG)
        assert len(paths.paths) == 6 and paths.completeness is Completeness.COMPLETE
        limited = g.provenance_paths(TEN, sink.id, Budget(10, 100, 10, max_paths=2))
        assert len(limited.paths) == 2 and "MAX_PATHS" in limited.truncated
        assert "FANOUT" in g.provenance_paths(TEN, sink.id, Budget(10, 100, 2, 100)).truncated
        assert "DEPTH" in g.provenance_paths(TEN, sink.id, Budget(1, 100, 10, 100)).truncated
        assert "NODE_BUDGET" in g.provenance_paths(TEN, sink.id, Budget(10, 1, 10, 100)).truncated
        to_target = g.provenance_paths(TEN, sink.id, BIG, target=fan[0].id)
        assert to_target.paths == ((sink.id, fan[0].id),)

    def test_withheld_nodes_stop_traversal_without_claiming_absence(self):
        g, ids = chain_graph(5)
        g.record_availability(TEN, ids[2], Availability.WITHHELD, "policy", "case restriction")
        tr = g.ancestors(TEN, ids[4], BIG)
        assert tr.completeness is Completeness.PARTIAL and ids[0] not in tr.depth
        assert (str(ids[2]), "WITHHELD") in tr.truncated
        imp = g.impact_of(TEN, ids[4], BIG)
        assert imp.classification == {}  # nothing downstream of the chain head
        imp = g.impact_of(TEN, ids[3], BIG)
        assert imp.classification[ids[4]] == "FULLY_DEPENDENT"

    def test_unavailable_nodes_are_reported_and_traversed(self):
        g, ids = chain_graph(4)
        g.record_availability(TEN, ids[0], Availability.UNAVAILABLE, "vault", "read failure")
        o = g.origins(TEN, ids[3], BIG)
        assert o.originals == (ids[0],) and o.unavailable_originals == (ids[0],)
        assert o.completeness is Completeness.PARTIAL
        assert g.record_availability("tenant-b", ids[0], Availability.AVAILABLE, "x", "y").reason is GReason.NOT_VISIBLE
        assert g.record_availability(TEN, ids[0], "AVAILABLE", "x", "y").reason is GReason.MALFORMED

    def test_cross_tenant_queries_are_not_visible(self):
        g, ids = chain_graph(3)
        foreign = NodeId("tenant-b", ids[1].node_type, ids[1].key, ids[1].version)
        for fn in (g.ancestors, g.descendants, g.origins, g.provenance_paths, g.impact_of, g.conflicting_ancestry):
            r = fn("tenant-b", ids[1], BIG)
            assert r.completeness is Completeness.NOT_VISIBLE
        assert g.ancestors(TEN, foreign, BIG).completeness is Completeness.NOT_VISIBLE
        assert g.node("tenant-b", ids[1]) is None
        assert not g.verify_derivation_path("tenant-b", ids[::-1]).valid
        assert g.support_status("tenant-b", "c1").status == "NOT_VISIBLE"

    def test_multiple_components_stay_separate(self):
        g1, a = chain_graph(4)
        for i in range(3):
            g1.add_node(ev(f"iso{i}"))
        anc = g1.ancestors(TEN, a[-1], BIG)
        assert not any(n.key.startswith("iso") for n in anc.nodes)
        assert g1.descendants(TEN, nid(T.EVIDENCE, "iso0"), BIG).reached() == ()

    def test_derivation_path_validation(self):
        g, ids = chain_graph(4)
        assert g.verify_derivation_path(TEN, ids[::-1]).valid
        assert g.verify_derivation_path(TEN, [ids[3], ids[1]]).first_invalid_hop == 0
        assert not g.verify_derivation_path(TEN, [ids[3]]).valid
        assert not g.verify_derivation_path(TEN, [ids[3], ids[2], ids[3]]).valid
        assert not g.verify_derivation_path(TEN, [ids[3], nid(T.EVIDENCE, "ghost")]).valid
        assert not g.verify_derivation_path(TEN, ids).valid  # direction matters

    def test_dependencies_follow_activity_and_actor(self):
        g = ProvenanceGraph()
        g.add_node(ev("raw")), g.add_node(dv("d", [nid(T.EVIDENCE, "raw")]))
        g.add_node(Node(nid(T.ACTIVITY, "act"))), g.add_node(Node(nid(T.AGENT, "ag")))
        g.add_edge(edge(nid(T.DERIVED, "d"), nid(T.EVIDENCE, "raw")))
        g.add_edge(edge(nid(T.DERIVED, "d"), nid(T.ACTIVITY, "act"), E.GENERATED_BY))
        g.add_edge(edge(nid(T.ACTIVITY, "act"), nid(T.AGENT, "ag"), E.PERFORMED_BY))
        deps = g.dependencies(TEN, nid(T.DERIVED, "d"), BIG)
        assert set(deps.reached()) == {nid(T.EVIDENCE, "raw"), nid(T.ACTIVITY, "act"), nid(T.AGENT, "ag")}
        assert deps.depth[nid(T.AGENT, "ag")] == 2
        rdeps = g.reverse_dependencies(TEN, nid(T.AGENT, "ag"), BIG)
        assert set(rdeps.reached()) == {nid(T.ACTIVITY, "act"), nid(T.DERIVED, "d")}
        hist = g.custody_history(TEN, nid(T.DERIVED, "d"), BIG)
        assert hist.reached() == ()
        with pytest.raises(ValidationError):
            g.traverse(TEN, nid(T.DERIVED, "d"), (E.DERIVED_FROM,), reverse=False, budget=(1, 2, 3))
        with pytest.raises(ValidationError):
            Budget(0, 1, 1)

    def test_impact_independent_lineage_and_undetermined(self):
        g = ProvenanceGraph()
        g.add_node(ev("a")), g.add_node(ev("b"))
        g.add_node(dv("x", [nid(T.EVIDENCE, "a")])), g.add_node(dv("y", [nid(T.EVIDENCE, "a"), nid(T.EVIDENCE, "b")]))
        g.add_node(dv("z", [nid(T.DERIVED, "x"), nid(T.DERIVED, "y")]))
        for s, t in [("x", "a"), ("y", "a"), ("y", "b")]:
            g.add_edge(edge(nid(T.DERIVED, s), nid(T.EVIDENCE, t)))
        g.add_edge(edge(nid(T.DERIVED, "z"), nid(T.DERIVED, "x")))
        g.add_edge(edge(nid(T.DERIVED, "z"), nid(T.DERIVED, "y")))
        imp = g.impact_of(TEN, nid(T.EVIDENCE, "a"), BIG)
        assert imp.classification == {nid(T.DERIVED, "x"): "FULLY_DEPENDENT", nid(T.DERIVED, "y"): "HAS_INDEPENDENT_LINEAGE",
                                      nid(T.DERIVED, "z"): "HAS_INDEPENDENT_LINEAGE"}
        tight = g.impact_of(TEN, nid(T.EVIDENCE, "a"), Budget(10, 3, 10))
        assert tight.completeness is Completeness.PARTIAL
        assert "FULLY_DEPENDENT" not in tight.classification.values()  # never claimed under truncation

    def test_conflicting_ancestry(self):
        g = ProvenanceGraph()
        g.add_node(ev("a", interval=Interval(100, 101)))
        g.add_node(dv("b", [nid(T.EVIDENCE, "a")], interval=Interval(0, 1)))
        g.add_node(dv("c", [nid(T.DERIVED, "b")]))
        g.add_edge(edge(nid(T.DERIVED, "b"), nid(T.EVIDENCE, "a")))
        g.add_edge(edge(nid(T.DERIVED, "c"), nid(T.DERIVED, "b")))
        g.add_node(Node(nid(T.EVIDENCE, "a"), h("other")))
        res = g.conflicting_ancestry(TEN, nid(T.DERIVED, "c"), BIG)
        assert {c.category for c in res.conflicts} == {GReason.TIMELINE_INCOMPATIBLE, GReason.IDENTITY_CONFLICT}
        assert g.conflicting_ancestry(TEN, nid(T.EVIDENCE, "a"), BIG).conflicts  # identity conflict on itself


# ------------------------------------------------------------- support model


class TestSupportStatus:
    def setup_method(self):
        g = self.g = ProvenanceGraph()
        g.add_node(ev("fact")), g.add_node(ev("support")), g.add_node(Node(nid(T.EVENT, "evt")))
        g.add_node(Node(nid(T.VERIFICATION_RESULT, "vr"), subject=nid(T.EVIDENCE, "support"),
                        subject_digest=h("support"), verification_outcome=Outcome.VALID))
        g.add_node(Node(nid(T.EXTERNAL_COMMITMENT, "anchor"), subject=nid(T.EVIDENCE, "fact")))

    def test_declared_vs_supported_vs_verified(self):
        g = self.g
        g.add_edge(edge(nid(T.EVENT, "evt"), nid(T.EVIDENCE, "fact"), E.REPORTS, eid="declared",
                        basis=ConfidenceBasis.INDEPENDENTLY_VERIFIED))
        assert g.support_status(TEN, "declared").status == "DECLARED"  # asserted basis never upgrades status
        g.add_edge(edge(nid(T.EVENT, "evt"), nid(T.EVIDENCE, "fact"), E.REPORTS, eid="supported", actor="a2",
                        evidence_ref=nid(T.EVIDENCE, "support")))
        assert g.support_status(TEN, "supported").status == "EVIDENCE_SUPPORTED"
        g.add_edge(edge(nid(T.EVIDENCE, "support"), nid(T.VERIFICATION_RESULT, "vr"), E.VERIFIED_BY))
        s = g.support_status(TEN, "supported")
        assert s.status == "INDEPENDENTLY_VERIFIED" and "does not establish" in s.note
        g.record_availability(TEN, nid(T.EVIDENCE, "support"), Availability.TOMBSTONED, "ret", "disposal")
        assert g.support_status(TEN, "supported").status == "MISSING_SUPPORT"
        g.record_availability(TEN, nid(T.EVIDENCE, "fact"), Availability.UNAVAILABLE, "vault", "outage")
        assert g.support_status(TEN, "supported").status == "UNRESOLVED"

    def test_valid_result_without_a_bound_digest_does_not_verify(self):
        # A VALID result that names the subject but records no subject digest is not bound to these bytes.
        g = self.g
        g.add_node(Node(nid(T.VERIFICATION_RESULT, "unbound"), subject=nid(T.EVIDENCE, "support"),
                        verification_outcome=Outcome.VALID))
        assert g.add_edge(edge(nid(T.EVIDENCE, "support"), nid(T.VERIFICATION_RESULT, "unbound"),
                               E.VERIFIED_BY)).accepted
        g.add_edge(edge(nid(T.EVENT, "evt"), nid(T.EVIDENCE, "fact"), E.REPORTS, eid="s2",
                        evidence_ref=nid(T.EVIDENCE, "support")))
        assert g.support_status(TEN, "s2").status == "EVIDENCE_SUPPORTED"

    def test_non_valid_verification_does_not_verify(self):
        g = self.g
        g.add_node(Node(nid(T.VERIFICATION_RESULT, "bad"), subject=nid(T.EVIDENCE, "support"),
                        subject_digest=h("support"), verification_outcome=Outcome.INDETERMINATE))
        g.add_edge(edge(nid(T.EVIDENCE, "support"), nid(T.VERIFICATION_RESULT, "bad"), E.VERIFIED_BY))
        g.add_edge(edge(nid(T.EVENT, "evt"), nid(T.EVIDENCE, "fact"), E.REPORTS, eid="s",
                        evidence_ref=nid(T.EVIDENCE, "support")))
        assert g.support_status(TEN, "s").status == "EVIDENCE_SUPPORTED"

    def test_anchor_stays_external_pending(self):
        self.g.add_edge(edge(nid(T.EVIDENCE, "fact"), nid(T.EXTERNAL_COMMITMENT, "anchor"), E.ANCHORED_TO, eid="anc"))
        assert self.g.support_status(TEN, "anc").status == "EXTERNAL_PENDING"


class TestMissingReferencesAndSnapshots:
    def test_missing_reference_kinds(self):
        g = ProvenanceGraph()
        g.add_node(ev("a"))
        g.add_node(dv("absent-parent", [nid(T.EVIDENCE, "ghost")]))
        g.add_node(dv("unlinked", [nid(T.EVIDENCE, "a")]))
        g.add_node(Node(nid(T.CUSTODY_ACTION, "c"), subject=nid(T.EVIDENCE, "ghost2")))
        kinds = {(m.kind, m.holder.split("/")[2]) for m in g.missing_references(TEN)}
        assert ("DECLARED_PARENT_ABSENT", "absent-parent@1") in kinds
        assert ("DECLARED_PARENT_NOT_LINKED", "unlinked@1") in kinds
        assert ("DERIVED_WITHOUT_INPUT", "unlinked@1") in kinds
        assert ("SUBJECT_ABSENT", "c@1") in kinds
        assert g.missing_references("tenant-b") == ()

    def test_snapshot_of_valid_graph_is_consistent(self):
        g, _ = chain_graph(20)
        rep = verify_snapshot(*g.snapshot(TEN), TEN)
        assert rep.consistent and rep.violations == ()

    def test_mutated_snapshots_are_detected(self):
        g, ids = chain_graph(6)
        nodes, edges = g.snapshot(TEN)
        cyc = Edge("inj", 1, TEN, E.DERIVED_FROM, ids[0].__class__(TEN, T.DERIVED, "c1", 1), ids[5], "x",
                   ConfidenceBasis.DECLARED, 0)
        rep = verify_snapshot(nodes, edges + (cyc,), TEN)
        assert not rep.consistent and rep.cycles[E.DERIVED_FROM]
        assert set(rep.cycles[E.DERIVED_FROM][0]) == set(ids[1:6])
        bad_edges = [
            dataclasses.replace(edges[0], target=nid(T.EVIDENCE, "ghost")),
            dataclasses.replace(edges[0], edge_id=edges[1].edge_id),
            dataclasses.replace(edges[0], target=edges[0].source),
            dataclasses.replace(edges[0], tenant="tenant-b"),
            dataclasses.replace(edges[0], source=nid(T.EVIDENCE, "c0"), target=edges[0].source),
            dataclasses.replace(edges[0], edge_id="", ),
        ]
        expected = ["MISSING_ENDPOINT", "DUPLICATE_EDGE_ID", "SELF_REFERENCE", "CROSS_SCOPE_EDGE",
                    "INVALID_ENDPOINT_TYPE", "MALFORMED_EDGE"]
        for bad, kind in zip(bad_edges, expected):
            rep = verify_snapshot(nodes, (bad,) + edges[1:] + ((edges[1],) if kind == "DUPLICATE_EDGE_ID" else ()), TEN)
            assert kind in {v.kind for v in rep.violations}, kind
            assert not rep.consistent
        dup_binding = dataclasses.replace(edges[0], edge_id="other")
        assert "DUPLICATE_ASSERTION" in {v.kind for v in verify_snapshot(nodes, edges + (dup_binding,), TEN).violations}
        conflicting_nodes = nodes + (dataclasses.replace(nodes[0], digest=h("x")),)
        assert "IDENTITY_CONFLICT" in {v.kind for v in verify_snapshot(conflicting_nodes, edges, TEN).violations}
        foreign = nodes + (Node(nid(T.EVIDENCE, "f", tenant="tenant-b"), h(1)),)
        assert "FOREIGN_NODE" in {v.kind for v in verify_snapshot(foreign, edges, TEN).violations}
        bad_node = nodes + (Node(nid(T.EVIDENCE, "nodigest")),)
        assert "MALFORMED_NODE" in {v.kind for v in verify_snapshot(bad_node, edges, TEN).violations}

    def test_snapshot_subject_and_dangling_refs(self):
        g = ProvenanceGraph()
        g.add_node(ev("i1")), g.add_node(ev("i2"))
        c0 = Node(nid(T.CUSTODY_ACTION, "c0"), subject=nid(T.EVIDENCE, "i1"))
        c1 = Node(nid(T.CUSTODY_ACTION, "c1"), subject=nid(T.EVIDENCE, "i2"))
        vr = Node(nid(T.VERIFICATION_RESULT, "v"), subject=nid(T.EVIDENCE, "i2"), verification_outcome=Outcome.VALID)
        nodes = g.snapshot(TEN)[0] + (c0, c1, vr)
        edges = (Edge("x", 1, TEN, E.CUSTODY_SUCCESSOR, c1.id, c0.id, "a", ConfidenceBasis.DECLARED, 0),
                 Edge("y", 1, TEN, E.VERIFIED_BY, nid(T.EVIDENCE, "i1"), vr.id, "a", ConfidenceBasis.DECLARED, 0),
                 Edge("z", 1, TEN, E.REPORTS, nid(T.EVIDENCE, "i1"), nid(T.EVIDENCE, "i2"), "a",
                      ConfidenceBasis.DECLARED, 0, evidence_ref=nid(T.EVIDENCE, "gone")))
        rep = verify_snapshot(nodes, edges, TEN)
        kinds = [v.kind for v in rep.violations]
        assert kinds.count("SUBJECT_MISMATCH") == 2 and "MISSING_EVIDENCE_REF" in kinds


class TestProjection:
    def test_projection_is_insertion_order_independent(self):
        def build(order):
            g = ProvenanceGraph()
            nodes = [ev("r1"), ev("r2"), dv("d1", [nid(T.EVIDENCE, "r1")]), dv("d2", [nid(T.DERIVED, "d1")])]
            edges = [edge(nid(T.DERIVED, "d1"), nid(T.EVIDENCE, "r1"), eid="x1"),
                     edge(nid(T.DERIVED, "d2"), nid(T.DERIVED, "d1"), eid="x2"),
                     edge(nid(T.DERIVED, "d2"), nid(T.EVIDENCE, "r2"), eid="x3")]
            for n in (nodes if order else nodes[::-1]):
                g.add_node(n)
            for e in (edges if order else edges[::-1]):
                g.add_edge(e)
            return g
        a, b = build(True), build(False)
        assert a.projection(TEN) == b.projection(TEN)
        assert a.projection_digest(TEN) == b.projection_digest(TEN)
        a.add_node(ev("r3"))
        assert a.projection_digest(TEN) != b.projection_digest(TEN)

    def test_projection_excludes_other_tenants(self):
        g = ProvenanceGraph()
        g.add_node(ev("x")), g.add_node(ev("y", tenant="tenant-b"))
        assert [n["id"] for n in g.projection(TEN)["nodes"]] == ["tenant-a/EVIDENCE/x@1"]
        assert g.node_count(TEN) == 1 and g.node_count() == 2
