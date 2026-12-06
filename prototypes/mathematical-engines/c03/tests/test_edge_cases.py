"""Boundary and invalid-input cases not covered by the scenario files."""

from __future__ import annotations

import dataclasses
import hashlib
import math

import pytest

from veritrace_c02.common import Interval
from veritrace_c02.graph import Budget, ConfidenceBasis, Edge, EdgeType, Node, NodeId, NodeType
from veritrace_c03 import batching as bt
from veritrace_c03 import simulator as sim
from veritrace_c03 import trust
from veritrace_c03 import verifier as v
from veritrace_c03 import workflow as wf
from veritrace_c03.common import Outcome, ValidationError, check, require_probability, snapshot_digest

W = wf.build_world(8, batch_cap=4)
CFG = wf.reference_config(W)
POL = wf.reference_policy(W)
I = 3


def oc(rep, name):
    c = rep.by_name()[name]
    return c.outcome.value, c.reason


def verify(pol=POL, cfg=CFG, **over):
    return v.verify_package(wf.package(W, I, **over), pol, cfg)


def _prov(**kw):
    return dataclasses.replace(wf.package(W, I).provenance, **kw)


def test_signature_without_any_key_is_indeterminate():
    rep = verify(cfg=wf.reference_config(W, keys=False), package_public_key=None)
    assert oc(rep, "ed25519_signature") == ("INDETERMINATE", "MISSING_REFERENCE")
    assert oc(verify(signature=None), "ed25519_signature") == ("MISSING", "MISSING_EVIDENCE")


def test_malformed_claimed_root_is_a_root_mismatch_under_a_trusted_checkpoint():
    b, idx = W.member_of[f"ev-{I}"]
    rep = verify(merkle=v.MerkleClaim(b.batch_ref, idx, b.tree_size, b.proofs[idx], "not-a-digest"))
    assert oc(rep, "merkle_inclusion") == ("INVALID", "ROOT_MISMATCH")
    assert oc(verify(merkle=None), "merkle_inclusion") == ("MISSING", "MISSING_EVIDENCE")


def test_malformed_chain_digest_at_membership_position():
    ents = list(W.chain)
    ents[I] = dataclasses.replace(ents[I], manifest_digest="zz")
    rep = verify(chain=v.ChainClaim(wf.TENANT, wf.STREAM, wf.EPOCH, tuple(ents), I + 1))
    assert oc(rep, "chain_membership") == ("INVALID", "CONTENT_MISMATCH")
    assert oc(rep, "hash_chain")[0] == "INDETERMINATE"
    rep = verify(chain=None)
    assert oc(rep, "hash_chain") == oc(rep, "chain_membership") == ("MISSING", "MISSING_EVIDENCE")


def test_provenance_malformed_rejected_and_edge_conflict():
    bad = Node(NodeId(wf.TENANT, NodeType.CUSTODY_ACTION, "orphan", 1))  # custody action without a subject
    rep = verify(provenance=_prov(nodes=tuple(W.graph_nodes) + (bad,)))
    assert oc(rep, "provenance_lineage") == ("INDETERMINATE", "MALFORMED_INPUT")
    ev = W.evidence_node(I)
    loop = Edge("loop", 1, wf.TENANT, EdgeType.DERIVED_FROM, ev, ev, "x", ConfidenceBasis.DECLARED, 1)
    rep = verify(provenance=_prov(edges=tuple(W.graph_edges) + (loop,)))
    assert oc(rep, "provenance_lineage") == ("INVALID", "INVALID_REFERENCE")
    first = W.graph_edges[0]
    twin = dataclasses.replace(first, receipt_time=first.receipt_time + 1)
    rep = verify(provenance=_prov(edges=tuple(W.graph_edges) + (twin,)))
    assert oc(rep, "provenance_lineage") == ("INDETERMINATE", "CONFLICTING_EVIDENCE")
    assert oc(verify(provenance=None), "provenance_lineage") == ("MISSING", "MISSING_EVIDENCE")


def test_custody_not_visible_conflicting_and_truncated():
    ghost = NodeId(wf.TENANT, NodeType.CUSTODY_ACTION, "ghost", 1)
    assert oc(verify(provenance=_prov(custody_head=ghost)), "custody_continuity") == ("MISSING", "MISSING_REFERENCE")
    head = W.custody_heads[I]
    node = next(n for n in W.graph_nodes if n.id == head)
    twin = dataclasses.replace(node, interval=Interval(500, 500))
    rep = verify(provenance=_prov(nodes=tuple(W.graph_nodes) + (twin,)))
    assert oc(rep, "custody_continuity") == ("INDETERMINATE", "CONFLICTING_EVIDENCE")
    pol = dataclasses.replace(POL, traversal_budget=Budget(max_depth=1, max_nodes=10_000, max_fanout=1000))
    assert oc(verify(pol=pol), "custody_continuity") == ("INDETERMINATE", "BOUND_EXCEEDED")


def test_policy_decisions_on_empty_queue_and_immediate_wakeup():
    q = bt._ScopeQueue(("t",))
    assert bt.FixedTimePolicy(5).decide(q, 0, 0, 4) == bt.Decision(False, "", None)
    assert bt.AdaptiveDeadlinePolicy(1, 1.0, 1.0).decide(q, 0, 0, 4) == bt.Decision(False, "", None)
    sc = bt.BatchScheduler(policy=bt.FixedSizePolicy(1), limits=bt.Limits(4, 10), service_bound=0)
    sc.admit(bt.BatchItem("t", "e", hashlib.sha256(b"e").digest(), 0, None, None, "s", "e1"), 0)
    assert sc.next_wakeup(7) == 7 and sc.next_wakeup(7) == 7  # a pending seal is due now
    (b,) = sc.step(7)
    assert bt.assert_no_mixed_scope([b], {"t|e": ("t", "other", "e1")}) == [b.batch_id]


def test_empty_simulation_reports_no_percentiles():
    m = sim.simulate([], bt.FixedSizePolicy(4), bt.Limits(4, 10), sim.ServiceModel(1, 0.0), service_bound=1,
                     cost=sim.CostParams(1.0, 0.0, 0.0), seed=1)
    assert m["batches"] == 0 and m["waitMs"]["p95"] is None and m["conserved"]


def test_common_validation_and_projection_helpers():
    with pytest.raises(ValidationError):
        require_probability("0.5", "p")
    d1 = snapshot_digest({"b": b"\x01", "e": Outcome.VALID, "f": math.inf, "s": frozenset({2, 1})})
    d2 = snapshot_digest({"b": b"\x01", "e": "VALID", "f": "inf", "s": [1, 2]})
    assert d1 == d2 and len(d1) == 64
    c = check("x", Outcome.INVALID, "CONTENT_MISMATCH", "d", blob=b"\xff")
    assert c.to_dict()["observed"] == {"blob": "ff"}


def test_model_flags_must_be_bool():
    with pytest.raises(ValidationError):
        trust.ModelAssessment(trust.ModelKind.ML, "m", "score", 1.0, 1, True)
