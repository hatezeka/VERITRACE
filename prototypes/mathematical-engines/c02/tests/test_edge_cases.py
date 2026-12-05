"""Targeted boundary and negative cases for paths not reached by the broader suites."""

from __future__ import annotations

import pytest
from helpers import KEY, SCOPE, contiguous_detector, h, obs

from veritrace_c02.common import Interval, ValidationError
from veritrace_c02.gaps import (Arrival, EpochRecord, FixedGracePolicy, GapState, Heartbeat, HeartbeatPolicy,
                                MissingEvidenceDetector, Observation, Scope, SequenceSemantics, StreamKey,
                                StreamProfile, TrustedCheckpoint)
from veritrace_c02.graph import (Availability, Budget, ConfidenceBasis, Edge, EdgeType, GReason, Node, NodeId,
                                 NodeType, ProvenanceGraph)

G = GapState
T = "t"
FIX = {KEY: FixedGracePolicy(10, "fixed-10").decide()}


def nid(kind: NodeType, key: str) -> NodeId:
    return NodeId(T, kind, key, 1)


def edge(eid, kind, a, b, **kw):
    return Edge(eid, 1, T, kind, a, b, "actor", ConfidenceBasis.DECLARED, 0, **kw)


class TestGraphEdges:
    def test_custody_timeline_incompatibility_is_a_dispute_not_a_rewrite(self):
        g = ProvenanceGraph()
        item = nid(NodeType.EVIDENCE, "item")
        g.add_node(Node(item, h("item")))
        prior = nid(NodeType.CUSTODY_ACTION, "prior")
        later = nid(NodeType.CUSTODY_ACTION, "later")
        g.add_node(Node(prior, h("p"), interval=Interval(50, 60), subject=item))
        g.add_node(Node(later, h("l"), interval=Interval(10, 20), subject=item))
        r = g.add_edge(edge("c1", EdgeType.CUSTODY_SUCCESSOR, later, prior))
        assert r.accepted and r.reason is GReason.TIMELINE_INCOMPATIBLE
        assert g.conflicts(T) and g.current_edge(T, "c1") is not None

    def test_impact_is_undetermined_when_the_search_is_exhausted(self):
        g = ProvenanceGraph()
        x, o2 = nid(NodeType.EVIDENCE, "x"), nid(NodeType.EVIDENCE, "o2")
        d1, d2 = nid(NodeType.DERIVED, "d1"), nid(NodeType.DERIVED, "d2")
        for n in (x, o2, d1, d2):
            g.add_node(Node(n, h(n)))
        g.add_edge(edge("e1", EdgeType.DERIVED_FROM, d1, x))
        g.add_edge(edge("e2", EdgeType.DERIVED_FROM, d1, d2))
        g.add_edge(edge("e3", EdgeType.DERIVED_FROM, d2, o2))
        full = g.impact_of(T, x, Budget(10, 100, 10, 10))
        assert full.classification[d1] == "HAS_INDEPENDENT_LINEAGE"
        tight = g.impact_of(T, x, Budget(10, 2, 10, 10))  # node budget stops the independent-lineage search
        assert tight.classification[d1] == "UNDETERMINED" and tight.completeness.value == "PARTIAL"
        g.record_availability(T, d2, Availability.WITHHELD, "custodian", "hold")
        withheld = g.impact_of(T, x, Budget(10, 100, 10, 10))
        assert withheld.classification[d1] == "UNDETERMINED"  # never claims full dependence it cannot see

    @pytest.mark.parametrize("bad", ["not a node", None, 3])
    def test_malformed_inputs_are_rejected_without_state_change(self, bad):
        g = ProvenanceGraph()
        assert not g.add_node(bad).accepted and not g.add_edge(bad).accepted
        assert g.node_count() == 0 and g.edge_count() == 0


class TestDetectorEdges:
    def test_unsequenced_identity_bound_in_another_stream_is_a_conflict(self):
        d = contiguous_detector(SCOPE)
        un = Scope("tenant-a", "src-1", "free-text", "ep-1")
        d.register_profile(StreamProfile(un.key, SequenceSemantics.UNSEQUENCED, "pv"))
        d.observe(obs(SCOPE, 0, evidence="shared-id"))
        r = d.observe(Observation(un, None, "shared-id", h("x"), 1, "u1"))
        assert r.arrival is Arrival.CONFLICT_IDENTITY

    def test_checkpoint_for_an_epoch_that_is_neither_active_nor_ended_is_refused(self):
        d = contiguous_detector(SCOPE)
        d.observe(obs(SCOPE, 0))
        other = Scope(SCOPE.tenant, SCOPE.source, SCOPE.stream, "ep-2")
        d.register_epoch(EpochRecord(other, True, 0, "restart-proof"))
        r = d.apply_checkpoint(TrustedCheckpoint(other, 9, "cp", True, 5))
        assert r.arrival is Arrival.UNKNOWN_EPOCH and d.gaps(other) == ()

    def test_checkpoint_starts_an_idle_authenticated_epoch(self):
        d = contiguous_detector(SCOPE, start=3)
        assert d.high_water_mark(SCOPE) is None
        r = d.apply_checkpoint(TrustedCheckpoint(SCOPE, 5, "cp", True, 0))
        assert r.arrival is Arrival.ACCEPTED_GAP_OPENED and d.active_epoch(KEY) == "ep-1"
        assert d.missing_intervals(SCOPE) == ((3, 5, G.PENDING),) and d.high_water_mark(SCOPE) == 2

    def test_board_without_start_or_observations_has_no_high_water_mark(self):
        d = contiguous_detector(SCOPE, start=None)
        assert d.apply_checkpoint(TrustedCheckpoint(SCOPE, 5, "cp", True, 0)).arrival is Arrival.UNKNOWN_EPOCH
        assert d.high_water_mark(SCOPE) is None and d.gaps(Scope("x", "y", "z", "w")) == ()

    def test_heartbeats_that_start_after_the_basis_leave_health_unknown(self):
        d = contiguous_detector(SCOPE, heartbeat=None)
        d.register_heartbeat_policy(KEY, HeartbeatPolicy(10, 0, 0))
        d.observe(obs(SCOPE, 0, 0))
        d.observe(obs(SCOPE, 3, 1))
        for t in range(5, 40, 5):
            d.record_heartbeat(Heartbeat(KEY, "ep-1", t, f"hb{t}", True))
        (_, t), = d.evaluate(20, FIX, clock_qualified={KEY: True})
        assert (t.to, t.reason) == (G.UNKNOWN, "HEALTH_UNKNOWN")

    def test_unregistered_heartbeat_stream_is_refused(self):
        d = MissingEvidenceDetector(max_open_gaps_per_epoch=1)
        with pytest.raises(ValidationError):
            d.record_heartbeat(Heartbeat(StreamKey("a", "b", "c"), "e", 0, "hb", True))
