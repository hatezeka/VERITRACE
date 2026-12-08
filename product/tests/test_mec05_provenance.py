"""MEC05 P20: persistent Engine G provenance graph against real PostgreSQL.

Independent expectations: the DAG acceptance sequence is computed by the Package C naive graph oracle
(Warshall closure, shares no code with Engine G or this product), and the edge policy table of
EVIDENCE_PROVENANCE_GRAPH_MODEL.md (only derived_from and custody_successor are acyclic; correlation may cycle).
"""

from __future__ import annotations

import hashlib
import importlib.util
import random
import threading
import uuid
from pathlib import Path

import pytest

from mec05_helpers import evidence
from test_workflow_services import login
from veritrace.errors import BadRequest, NotVisible
from veritrace.provenance import ProvenanceRejected, budget_from

ORACLE = Path(__file__).resolve().parent / "engines" / "c02" / "c02_oracles" / "graph_oracle.py"
_spec = importlib.util.spec_from_file_location("pkgc_graph_oracle", ORACLE)
O = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(O)


def _nodes(s, p, n, kind="DERIVED", prefix=None):
    prefix = prefix or uuid.uuid4().hex[:8]
    out = []
    with s.db.tenant_tx(p.tenant_id) as t:
        for i in range(n):
            out.append(s.provenance.ensure_node(t, p.tenant_id, p.principal_id, kind, f"{prefix}-{i}", 1,
                                                digest=hashlib.sha256(f"{prefix}-{i}".encode()).digest()
                                                if kind in ("DERIVED", "EVIDENCE") else None))
    return out


def _clean(s, p, ids) -> bool:
    """Engine G snapshot verification of the tenant graph shows no violation touching these nodes (the shared
    test database also holds deliberately corrupted graphs from mutation and tamper tests in t-bravo)."""
    rep = s.provenance.consistency(p.tenant_id)
    return not any(set(v["refs"]) & set(ids) for v in rep["violations"])


def _edge(s, p, etype, a, b, **kw):
    with s.db.tenant_tx(p.tenant_id) as t:
        return s.provenance.append_edge(t, p.tenant_id, p.principal_id, etype, a, b, correlation_id="t", **kw)


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_persisted_dag_acceptance_matches_independent_oracle(lab_env, services, seed):
    s = services
    p = login(s, "t-alpha", "forensic")
    n = 9
    ids = _nodes(s, p, n)
    rng = random.Random(seed)
    proposals = [(rng.randrange(n), rng.randrange(n)) for _ in range(40)]
    expected = O.accept_dag_edges(n, proposals)
    got = []
    for a, b in proposals:
        try:
            r = _edge(s, p, "derived_from", ids[a], ids[b])
            got.append(r["disposition"] in ("APPENDED", "APPENDED_DISPUTED"))
        except (ProvenanceRejected, BadRequest):
            got.append(False)
    assert got == expected
    accepted = {pr for pr, ok in zip(proposals, expected) if ok}
    assert not O.has_cycle_members(n, accepted)
    assert _clean(s, p, ids)
    assert s.provenance.consistency(p.tenant_id)["status"] == "VALID"  # t-alpha holds no corrupted fixture


def test_cycle_refusal_carries_witness_and_correlation_may_cycle(lab_env, services):
    s = services
    p = login(s, "t-alpha", "forensic")
    a, b, c = _nodes(s, p, 3)
    _edge(s, p, "derived_from", a, b)
    _edge(s, p, "derived_from", b, c)
    with pytest.raises(ProvenanceRejected) as ei:
        _edge(s, p, "derived_from", c, a)
    assert ei.value.detail["reason"] == "FORBIDDEN_CYCLE" and ei.value.detail["witness"] == [a, b, c]
    # correlates_with is not acyclic in the canonical table: a cycle is permitted, traversal stays bounded
    _edge(s, p, "correlates_with", a, b)
    _edge(s, p, "correlates_with", b, a)
    pj = s.provenance.projection(p.tenant_id, a, edge_types=["correlates_with"], direction="forward",
                                 budget=budget_from({}))
    assert pj["completeness"] == "COMPLETE" and {n["node_id"] for n in pj["nodes"]} == {a, b}
    with pytest.raises(ProvenanceRejected) as ei:  # OD-G-3 (open): self-loops refused for every type
        _edge(s, p, "correlates_with", a, a)
    assert ei.value.detail["reason"] == "SELF_REFERENCE"


def test_concurrent_writers_cannot_jointly_close_a_cycle(lab_env, services):
    s = services
    p = login(s, "t-alpha", "forensic")
    for _ in range(5):
        a, b = _nodes(s, p, 2)
        out, barrier = [], threading.Barrier(2)

        def go(x, y):
            barrier.wait()
            try:
                out.append(_edge(s, p, "derived_from", x, y)["disposition"])
            except ProvenanceRejected as e:
                out.append(e.detail["reason"])
        ths = [threading.Thread(target=go, args=(a, b)), threading.Thread(target=go, args=(b, a))]
        [t.start() for t in ths]
        [t.join(30) for t in ths]
        assert sorted(out) == ["APPENDED", "FORBIDDEN_CYCLE"]
        assert _clean(s, p, [a, b])


def test_endpoint_types_duplicates_and_versions(lab_env, services):
    s = services
    p = login(s, "t-alpha", "forensic")
    ev = _nodes(s, p, 2, kind="EVIDENCE")
    dv = _nodes(s, p, 1)
    with pytest.raises(ProvenanceRejected) as ei:  # derived_from needs a DERIVED source
        _edge(s, p, "derived_from", ev[0], ev[1])
    assert ei.value.detail["reason"] == "INVALID_ENDPOINT_TYPE"
    r1 = _edge(s, p, "derived_from", dv[0], ev[0])
    r2 = _edge(s, p, "derived_from", dv[0], ev[0])
    assert r2 == {"edge_id": r1["edge_id"], "disposition": "DUPLICATE", "reason": "DUPLICATE_ASSERTION"}
    # a second actor asserting the same relation is a separate attributed assertion
    p2 = login(s, "t-alpha", "custodian")
    assert _edge(s, p2, "derived_from", dv[0], ev[0])["edge_id"] != r1["edge_id"]
    # assertion versions append; endpoints stay fixed
    with s.db.tenant_tx(p.tenant_id) as t:
        v2 = s.provenance.append_edge(t, p.tenant_id, p.principal_id, "derived_from", dv[0], ev[0],
                                      edge_id=r1["edge_id"], assertion_version=2, basis="EVIDENCE_SUPPORTED",
                                      correlation_id="t")
    assert v2["disposition"] == "APPENDED"
    with pytest.raises(ProvenanceRejected) as ei:
        with s.db.tenant_tx(p.tenant_id) as t:
            s.provenance.append_edge(t, p.tenant_id, p.principal_id, "derived_from", dv[0], ev[1],
                                     edge_id=r1["edge_id"], assertion_version=3, correlation_id="t")
    assert ei.value.detail["reason"] == "ENDPOINT_IMMUTABLE"
    with pytest.raises(BadRequest):
        _edge(s, p, "caused_by", dv[0], ev[0])


def test_tenant_consistent_edges_and_no_foreign_disclosure(lab_env, services):
    s = services
    pa, pb = login(s, "t-alpha", "forensic"), login(s, "t-bravo", "forensic")
    a = _nodes(s, pa, 1)[0]
    b = _nodes(s, pb, 1, kind="EVIDENCE")[0]
    with pytest.raises(ProvenanceRejected) as ei:
        _edge(s, pa, "derived_from", a, b)
    assert ei.value.detail["reason"] == "NOT_VISIBLE"
    with pytest.raises(ProvenanceRejected) as e2:
        _edge(s, pa, "derived_from", a, str(uuid.uuid4()))
    assert e2.value.detail == ei.value.detail  # missing and foreign are indistinguishable
    with pytest.raises(NotVisible):
        s.provenance.projection(pb.tenant_id, a, edge_types=["derived_from"], direction="forward",
                                budget=budget_from({}))


def test_traversal_truncation_is_explicit(lab_env, services):
    s = services
    p = login(s, "t-alpha", "forensic")
    chain = _nodes(s, p, 12)
    for x, y in zip(chain, chain[1:]):
        _edge(s, p, "derived_from", x, y)
    full = s.provenance.projection(p.tenant_id, chain[0], edge_types=["derived_from"], direction="forward",
                                   budget=budget_from({"max_depth": "20"}))
    assert full["completeness"] == "COMPLETE" and len(full["nodes"]) == 12
    part = s.provenance.projection(p.tenant_id, chain[0], edge_types=["derived_from"], direction="forward",
                                   budget=budget_from({"max_depth": "4"}))
    assert part["completeness"] == "PARTIAL" and len(part["nodes"]) == 5
    assert part["truncated"] == [{"node_id": chain[4], "reason": "DEPTH"}]
    hub = _nodes(s, p, 1)[0]
    leaves = _nodes(s, p, 6, kind="EVIDENCE")
    for leaf in leaves:
        _edge(s, p, "derived_from", hub, leaf)
    fan = s.provenance.projection(p.tenant_id, hub, edge_types=["derived_from"], direction="forward",
                                  budget=budget_from({"max_fanout": "3"}))
    assert fan["completeness"] == "PARTIAL" and {"node_id": hub, "reason": "FANOUT"} in fan["truncated"]
    # deterministic projection for the same graph and request
    again = s.provenance.projection(p.tenant_id, chain[0], edge_types=["derived_from"], direction="forward",
                                    budget=budget_from({"max_depth": "20"}))
    assert again["projection_sha256"] == full["projection_sha256"]
    for bad in ({"max_depth": "0"}, {"max_nodes": "999999"}, {"max_fanout": "x"}):
        with pytest.raises(BadRequest):
            budget_from(bad)


def test_missing_content_is_unavailable_not_absent(lab_env, services):
    import os
    from mec05_helpers import examination, stored_path
    s = services
    eid = evidence(s, data=b"availability-" + uuid.uuid4().bytes)
    f, xid = examination(s, evidence_ids=[eid])
    d = s.forensics.register_derived(f, xid, parents=[{"type": "EVIDENCE", "id": eid}], transformation="copy",
                                     tool_name="t", tool_version="1", purpose="p", media_type="text/plain",
                                     data=b"derived-" + uuid.uuid4().bytes, correlation_id="t")
    path = stored_path(s, f.tenant_id, eid)
    data = path.read_bytes()
    path.unlink()
    try:
        pj = s.provenance.projection(f.tenant_id, d["provenance_node_id"], edge_types=["derived_from"],
                                     direction="forward", budget=budget_from({}))
        ev_node = [n for n in pj["nodes"] if n["key"] == eid][0]
        assert ev_node["availability"] == "UNAVAILABLE" and ev_node["node_id"] in pj["unavailable"]
        assert pj["edges"][0]["support_status"] == "UNRESOLVED"
    finally:
        path.write_bytes(data)
        os.chmod(path, 0o400)


def test_dispute_conflict_review_lifecycle(lab_env, services):
    from mec05_helpers import examination
    s = services
    c = login(s, "t-alpha", "custodian")
    eid = evidence(s)
    p, xid = examination(s, evidence_ids=[eid])
    d = s.forensics.register_derived(p, xid, parents=[{"type": "EVIDENCE", "id": eid}], transformation="copy",
                                     tool_name="t", tool_version="1", purpose="p", media_type="text/plain",
                                     data=b"dispute-" + uuid.uuid4().bytes, correlation_id="t")
    with s.db.tenant_tx(p.tenant_id) as t:  # real records: both nodes resolve to stored content
        a, b = d["provenance_node_id"], s.provenance.find_node(t, "EVIDENCE", eid)
    e = _edge(s, p, "correlates_with", a, b, evidence_node_id=b)
    pj = lambda: s.provenance.projection(p.tenant_id, a, edge_types=["correlates_with"], direction="forward",
                                         budget=budget_from({}))
    assert pj()["edges"][0]["support_status"] == "EVIDENCE_SUPPORTED"
    with s.db.tenant_tx(p.tenant_id) as t:
        cid = s.provenance.dispute_edge(t, p.tenant_id, c.principal_id, e["edge_id"], "derivation tool log missing",
                                        "t")
    assert pj()["edges"][0]["support_status"] == "CONFLICTED"
    with s.db.tenant_tx(p.tenant_id) as t:
        with pytest.raises(Exception):  # the raiser cannot resolve their own dispute
            s.provenance.review_conflict(t, p.tenant_id, c.principal_id, cid, "RESOLVED", "resolving my own claim", "t")
    with s.db.tenant_tx(p.tenant_id) as t:
        s.provenance.review_conflict(t, p.tenant_id, p.principal_id, cid, "UNDER_REVIEW", "looking at tool logs", "t")
    with s.db.tenant_tx(p.tenant_id) as t:
        s.provenance.review_conflict(t, p.tenant_id, p.principal_id, cid, "RESOLVED", "tool log located and attached", "t")
    assert pj()["edges"][0]["support_status"] == "EVIDENCE_SUPPORTED"  # resolved conflicts stop overriding
    with s.db.tenant_tx(p.tenant_id) as t:
        conf = s.provenance.conflicts_for(t, [f"edge:{e['edge_id']}"])
        hist = t.q("SELECT decision FROM vt.prov_conflict_review WHERE conflict_id = $1 ORDER BY decided_at", cid)
    assert conf[0]["status"] == "RESOLVED" and [h["decision"] for h in hist] == ["UNDER_REVIEW", "RESOLVED"]


def test_parallel_custody_claims_are_preserved_as_disputes(lab_env, services):
    """Engine G custody rule: two successors of the same prior action are both kept, with a conflict record."""
    s = services
    p = login(s, "t-alpha", "custodian")
    ev = _nodes(s, p, 1, kind="EVIDENCE")[0]
    with s.db.tenant_tx(p.tenant_id) as t:
        cs = [s.provenance.ensure_node(t, p.tenant_id, p.principal_id, "CUSTODY_ACTION", f"ca-{uuid.uuid4()}", 1,
                                       subject_node_id=ev) for _ in range(3)]
    assert _edge(s, p, "custody_successor", cs[1], cs[0])["disposition"] == "APPENDED"
    r = _edge(s, p, "custody_successor", cs[2], cs[0])
    assert r["disposition"] == "APPENDED_DISPUTED" and r["reason"] == "PARALLEL_CUSTODY_CLAIM"
    with pytest.raises(ProvenanceRejected) as ei:
        _edge(s, p, "custody_successor", cs[0], cs[2])
    assert ei.value.detail["reason"] == "FORBIDDEN_CYCLE"


def test_snapshot_consistency_detects_an_injected_cycle(lab_env, services):
    """The independent snapshot check re-verifies the stored graph (owner-side tampering is detected)."""
    s = services
    owner = lab_env["owner"]
    from veritrace.db import pgwire  # noqa: F401
    p = login(s, "t-bravo", "forensic")
    a, b = _nodes(s, p, 2)
    _edge(s, p, "derived_from", a, b)
    assert _clean(s, p, [a, b])
    owner.execute("BEGIN")
    owner.execute("SELECT set_config('veritrace.tenant_id', $1, true)", (p.tenant_id,))
    owner.execute("INSERT INTO vt.prov_edge (edge_id, assertion_version, tenant_id, edge_type, source_node_id, "
                  "target_node_id, asserting_actor, confidence_basis, receipt_time_ms, disposition, engine_reason, "
                  "correlation_id) VALUES ($1,1,$2,'derived_from',$3,$4,$5,'DECLARED',0,'APPENDED','OK','tamper')",
                  (str(uuid.uuid4()), p.tenant_id, b, a, p.principal_id))
    owner.execute("COMMIT")
    rep = s.provenance.consistency(p.tenant_id)
    assert rep["status"] == "INVALID"
    assert any("CYCLE" in v["kind"] and {a, b} <= set(v["refs"]) for v in rep["violations"]), rep["violations"]
