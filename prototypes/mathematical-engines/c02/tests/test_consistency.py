"""Cross-engine consistency checks (Engine G/H + C01 Engines A, B, D). Expected values computed independently."""

from __future__ import annotations

import hashlib
import json

from helpers import KEY, SCOPE, contiguous_detector, obs

from veritrace_c02.consistency import (LineageAssessment, assess_lineage, verify_lineage_digests,
                                       verify_manifest_digest, verify_node_content, verify_observation_binding,
                                       verify_sequence_chain)
from veritrace_c02.gaps import EpochRecord, MissingEvidenceDetector, Observation, Scope, StreamProfile, \
    SequenceSemantics, TrustedCheckpoint
from veritrace_c02.graph import (Availability, Budget, ConfidenceBasis, Edge, EdgeType, Node, NodeId, NodeType,
                                 Origin, ParentRef, ProvenanceGraph)
from veritrace_math.outcomes import Outcome

T = "tenant-a"
BUDGET = Budget(100, 10_000, 1_000, 100)


def sha(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def independent_head(digests: list[bytes]) -> bytes:
    head = bytes(32)  # C_0 per the canonical hash-chain definition, recomputed here with hashlib only
    for d in digests:
        head = sha(head + d)
    return head


def ev(key: str) -> NodeId:
    return NodeId(T, NodeType.EVIDENCE, key, 1)


def dv(key: str) -> NodeId:
    return NodeId(T, NodeType.DERIVED, key, 1)


def lineage_graph(parent_digest_override: bytes | None = None):
    g = ProvenanceGraph()
    raw = {ev("a"): b"original-a", ev("b"): b"original-b"}
    for nid, content in raw.items():
        assert g.add_node(Node(nid, sha(content))).accepted
    parents = (ParentRef(ev("a"), parent_digest_override or sha(raw[ev("a")])), ParentRef(ev("b"), sha(raw[ev("b")])))
    assert g.add_node(Node(dv("m"), sha(b"merged"), declared_parents=parents)).accepted
    for i, p in enumerate((ev("a"), ev("b"))):
        g.add_edge(Edge(f"e{i}", 1, T, EdgeType.DERIVED_FROM, dv("m"), p, "parser", ConfidenceBasis.DECLARED, i))
    return g, raw


class TestContent:
    def test_node_content_outcomes(self):
        g, raw = lineage_graph()
        assert verify_node_content(g, T, ev("a"), raw[ev("a")]).outcome is Outcome.VALID
        assert verify_node_content(g, T, ev("a"), b"tampered").outcome is Outcome.INVALID
        assert verify_node_content(g, T, ev("a"), None).outcome is Outcome.MISSING
        assert verify_node_content(g, "tenant-b", ev("a"), raw[ev("a")]).outcome is Outcome.MISSING
        g.record_availability(T, ev("a"), Availability.WITHHELD, "custodian", "legal hold")
        assert verify_node_content(g, T, ev("a"), None).outcome is Outcome.UNAVAILABLE
        g.add_node(Node(NodeId(T, NodeType.AGENT, "x", 1)))
        assert verify_node_content(g, T, NodeId(T, NodeType.AGENT, "x", 1), b"").outcome is Outcome.NOT_APPLICABLE

    def test_manifest_digest_uses_rfc8785(self):
        text = '{"b":1,"a":[true,null,"x"]}'
        canonical = b'{"a":[true,null,"x"],"b":1}'  # written by hand per RFC 8785 member ordering
        assert verify_manifest_digest(text, sha(canonical)).outcome is Outcome.VALID
        assert verify_manifest_digest(text, sha(text.encode())).outcome is Outcome.INVALID
        assert verify_manifest_digest('{"a":1,"a":2}', sha(b"")).outcome is not Outcome.VALID


class TestLineage:
    def test_lineage_digests_valid_and_mismatch(self):
        g, _ = lineage_graph()
        assert [c.outcome for c in verify_lineage_digests(g, T, dv("m"))] == [Outcome.VALID, Outcome.VALID]
        g2 = ProvenanceGraph()
        g2.add_node(Node(ev("a"), sha(b"original-a")))
        g2.add_node(Node(dv("m"), sha(b"m"), declared_parents=(ParentRef(ev("a"), sha(b"other")),
                                                                 ParentRef(ev("z"), sha(b"z")),
                                                                 ParentRef(ev("a"), None))))
        assert [c.outcome for c in verify_lineage_digests(g2, T, dv("m"))] == [
            Outcome.INVALID, Outcome.MISSING, Outcome.INDETERMINATE]
        assert verify_lineage_digests(g2, T, dv("nope"))[0].outcome is Outcome.MISSING

    def test_assessment_verified_scope_is_limited(self):
        g, raw = lineage_graph()
        a = assess_lineage(g, T, dv("m"), raw, BUDGET)
        assert (a.outcome, a.conclusion) == (Outcome.VALID, "LINEAGE_INTEGRITY_VERIFIED")
        assert set(a.originals) == {ev("a"), ev("b")}
        assert "does not establish" in LineageAssessment.SCOPE_NOTE

    def test_assessment_missing_content_is_incomplete_not_valid(self):
        g, raw = lineage_graph()
        a = assess_lineage(g, T, dv("m"), {ev("a"): raw[ev("a")]}, BUDGET)
        assert (a.outcome, a.conclusion) == (Outcome.INDETERMINATE, "INCOMPLETE_PROVENANCE")

    def test_assessment_tampered_original_is_invalid(self):
        g, raw = lineage_graph()
        a = assess_lineage(g, T, dv("m"), {ev("a"): b"tampered", ev("b"): raw[ev("b")]}, BUDGET)
        assert (a.outcome, a.conclusion) == (Outcome.INVALID, "INVALID_LINEAGE")

    def test_assessment_lineage_digest_mismatch_is_invalid(self):
        g, raw = lineage_graph(parent_digest_override=sha(b"what the parser saw"))
        a = assess_lineage(g, T, dv("m"), raw, BUDGET)
        assert a.outcome is Outcome.INVALID

    def test_assessment_unavailable_original(self):
        g, raw = lineage_graph()
        g.record_availability(T, ev("b"), Availability.UNAVAILABLE, "custodian", "storage loss")
        a = assess_lineage(g, T, dv("m"), {ev("a"): raw[ev("a")]}, BUDGET)
        assert (a.outcome, a.conclusion) == (Outcome.UNAVAILABLE, "ORIGINAL_UNAVAILABLE")

    def test_assessment_truncated_and_invisible(self):
        g, raw = lineage_graph()
        a = assess_lineage(g, T, dv("m"), raw, Budget(10, 10, 1, 10))  # fan-out 1 < 2 parents
        assert a.outcome is Outcome.INDETERMINATE and any("truncated" in r for r in a.reasons)
        assert assess_lineage(g, "tenant-b", dv("m"), raw, BUDGET).conclusion == "NOT_VISIBLE"

    def test_assessment_conflicted(self):
        g, raw = lineage_graph()
        # A second, different revision claim of the same node identity records an identity conflict.
        g.add_node(Node(ev("a"), sha(b"a different capture")))
        a = assess_lineage(g, T, dv("m"), raw, BUDGET)
        assert (a.outcome, a.conclusion) == (Outcome.INDETERMINATE, "CONFLICTED_LINEAGE")


class TestObservationBinding:
    def setup_method(self):
        self.g = ProvenanceGraph()
        self.o = obs(SCOPE, 7, 3)
        self.nid = NodeId(T, NodeType.EVIDENCE, self.o.evidence_id, 1)
        self.g.add_node(Node(self.nid, self.o.digest, origin=Origin(SCOPE.source, SCOPE.stream, SCOPE.epoch, 7)))

    def test_valid(self):
        assert verify_observation_binding(self.g, self.o, self.nid).outcome is Outcome.VALID

    def test_digest_scope_identity_and_absence(self):
        bad_digest = Observation(SCOPE, 7, self.o.evidence_id, sha(b"x"), 3, "o2")
        assert verify_observation_binding(self.g, bad_digest, self.nid).outcome is Outcome.INVALID
        other_epoch = Observation(Scope(T, SCOPE.source, SCOPE.stream, "ep-9"), 7, self.o.evidence_id,
                                  self.o.digest, 3, "o3")
        assert verify_observation_binding(self.g, other_epoch, self.nid).outcome is Outcome.INVALID
        other_seq = Observation(SCOPE, 8, self.o.evidence_id, self.o.digest, 3, "o4")
        assert verify_observation_binding(self.g, other_seq, self.nid).outcome is Outcome.INVALID
        other_id = Observation(SCOPE, 7, "ev-other", self.o.digest, 3, "o5")
        assert verify_observation_binding(self.g, other_id, self.nid).outcome is Outcome.INVALID
        foreign = Observation(Scope("tenant-b", SCOPE.source, SCOPE.stream, SCOPE.epoch), 7, self.o.evidence_id,
                              self.o.digest, 3, "o6")
        assert verify_observation_binding(self.g, foreign, self.nid).outcome is Outcome.MISSING
        nid2 = NodeId(T, NodeType.EVIDENCE, "ev-no-origin", 1)
        self.g.add_node(Node(nid2, self.o.digest))
        o7 = Observation(SCOPE, 7, "ev-no-origin", self.o.digest, 3, "o7")
        assert verify_observation_binding(self.g, o7, nid2).outcome is Outcome.INDETERMINATE


class TestSequenceChain:
    def setup_method(self):
        self.d = contiguous_detector(SCOPE, start=0)
        self.digests = {k: sha(json.dumps({"seq": k}, separators=(",", ":")).encode()) for k in range(6)}
        for k in range(6):
            self.d.observe(obs(SCOPE, k, k))
        self.head = independent_head([self.digests[k] for k in range(6)])

    def cp(self, head, trusted=True, last=5):
        return TrustedCheckpoint(SCOPE, last, "cp", trusted, 10, head)

    def test_valid_and_tampered(self):
        r = verify_sequence_chain(self.d, SCOPE, self.cp(self.head), self.digests, chain_order_equals_sequence=True)
        assert r.outcome is Outcome.VALID
        swapped = dict(self.digests)
        swapped[2], swapped[3] = swapped[3], swapped[2]
        r = verify_sequence_chain(self.d, SCOPE, self.cp(self.head), swapped, chain_order_equals_sequence=True)
        assert r.outcome is Outcome.INVALID
        r = verify_sequence_chain(self.d, SCOPE, self.cp(self.head, last=4), self.digests,
                                  chain_order_equals_sequence=True)
        assert r.outcome is Outcome.INVALID  # a prefix does not reproduce the full head

    def test_not_applicable_missing_and_indeterminate(self):
        assert verify_sequence_chain(self.d, SCOPE, self.cp(self.head), self.digests,
                                     chain_order_equals_sequence=False).outcome is Outcome.NOT_APPLICABLE
        assert verify_sequence_chain(self.d, SCOPE, self.cp(None), self.digests,
                                     chain_order_equals_sequence=True).outcome is Outcome.MISSING
        assert verify_sequence_chain(self.d, SCOPE, self.cp(self.head, trusted=False), self.digests,
                                     chain_order_equals_sequence=True).outcome is Outcome.MISSING
        partial = {k: v for k, v in self.digests.items() if k != 4}
        assert verify_sequence_chain(self.d, SCOPE, self.cp(self.head), partial,
                                     chain_order_equals_sequence=True).outcome is Outcome.MISSING
        unknown_start = Scope(T, "src-1", "stream-1", "ep-x")
        d2 = MissingEvidenceDetector(max_open_gaps_per_epoch=10)
        d2.register_profile(StreamProfile(KEY, SequenceSemantics.CONTIGUOUS, "pv"))
        d2.register_epoch(EpochRecord(unknown_start, True, None, "auth"))
        cp = TrustedCheckpoint(unknown_start, 5, "cp", True, 10, self.head)
        assert verify_sequence_chain(d2, unknown_start, cp, self.digests,
                                     chain_order_equals_sequence=True).outcome is Outcome.INDETERMINATE

    def test_gap_in_range_blocks_recomputation(self):
        d = contiguous_detector(SCOPE, start=0)
        for k in (0, 1, 3, 4, 5):
            d.observe(obs(SCOPE, k, k))
        r = verify_sequence_chain(d, SCOPE, self.cp(self.head), self.digests, chain_order_equals_sequence=True)
        assert r.outcome is Outcome.MISSING and r.observed["missing_intervals"] == [(2, 2)]
