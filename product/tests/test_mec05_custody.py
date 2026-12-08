"""MEC05 P21: chain of custody (SM-07) against real PostgreSQL.

Expected outcomes come from STATE_MACHINE_SPECIFICATION.md SM-07, US-M11-001, IF-13 and the ENT-CUSTODY
catalog entry (separate requester/approver/executor, predecessor guard, append-only correction), not from
the implementation.
"""

from __future__ import annotations

import datetime as dt
import os
import threading
import uuid

import pytest

from mec05_helpers import REASON, approved, audit_rows, established, evidence, stored_path
from test_workflow_services import login
from veritrace.errors import BadRequest, Conflict, Forbidden, NotVisible, StateNotReady


def test_full_lifecycle_and_reconstruction(lab_env, services):
    s = services
    eid = evidence(s)
    a = established(s, eid)
    c1, f = login(s, "t-alpha", "custodian"), login(s, "t-alpha", "forensic")
    b = approved(s, c1, eid, "EXAMINATION_HANDOVER", a, recipient_username="forensic")
    assert s.custody.record(f, b, correlation_id="t")["state"] == "RECORDED"
    c = approved(s, f, eid, "RETURN", b, recipient_username="custodian")
    s.custody.record(c1, c, correlation_id="t")
    d = approved(s, c1, eid, "STORAGE_ASSIGNMENT", c, storage_location="vault shelf A-3")
    s.custody.record(c1, d, correlation_id="t")
    e = approved(s, c1, eid, "CLOSE", d)
    s.custody.record(c1, e, correlation_id="t")
    tl = s.custody.timeline(c1, eid)
    assert tl["recorded_chain"] == [a, b, c, d, e] and tl["status"] == "CONSISTENT"
    assert [h["holder_after"] for h in tl["holders"]] == ["custodian", "forensic", "custodian", None, None]
    assert tl["head"] == {"action_id": e, "revision": 5, "holder": "custodian", "storage_location": "vault shelf A-3",
                          "closed": True}
    with pytest.raises(Conflict):  # closure: no further action
        s.custody.propose(c1, eid, kind="TRANSFER", expected_predecessor_id=e, reason=REASON,
                          recipient_username="forensic", idempotency_key=uuid.uuid4().hex, correlation_id="t")
    for x in tl["actions"]:
        assert x["approval"]["approver"]["username"] == "custodian-2"
        assert x["approval"]["intent_sha256"] == x["request_sha256"]
    # custody is linked into the provenance graph as a custody_successor chain
    with s.db.tenant_tx(c1.tenant_id) as t:
        nodes = [s.provenance.find_node(t, "CUSTODY_ACTION", x, 1) for x in (a, b, c, d, e)]
        edges = t.q("SELECT source_node_id, target_node_id FROM vt.prov_edge WHERE edge_type = 'custody_successor' "
                    "AND source_node_id = ANY($1::uuid[])", tuple(nodes))
    assert sorted((str(r["source_node_id"]), str(r["target_node_id"])) for r in edges) == \
        sorted(zip(nodes[1:], nodes[:-1]))


def test_separation_of_duties_is_enforced_and_denials_are_audited(lab_env, services):
    s = services
    eid = evidence(s)
    c1, c2, f = (login(s, "t-alpha", u) for u in ("custodian", "custodian-2", "forensic"))
    a = s.custody.propose(c1, eid, kind="ESTABLISH", expected_predecessor_id=None, reason=REASON,
                          idempotency_key=uuid.uuid4().hex, correlation_id="sod")
    with pytest.raises(Forbidden):
        s.custody.decide(c1, a["action_id"], decision="APPROVED", reason="self approval attempt", valid_until=None,
                         correlation_id="sod")
    denied = audit_rows(s, c1.tenant_id, "custody.decide", a["action_id"])
    assert [r["outcome"] for r in denied] == ["DENIED"] and denied[0]["detail"]["reason"] == "SELF_APPROVAL"
    s.custody.decide(c2, a["action_id"], decision="APPROVED", reason="independent approval", valid_until=None,
                     correlation_id="sod")
    with pytest.raises(Forbidden):  # only the named executor records
        s.custody.record(c2, a["action_id"], correlation_id="sod")
    s.custody.record(c1, a["action_id"], correlation_id="sod")
    # recipient may not approve the handover to themselves
    b = s.custody.propose(c1, eid, kind="TRANSFER", expected_predecessor_id=a["action_id"], reason=REASON,
                          recipient_username="custodian-2", idempotency_key=uuid.uuid4().hex, correlation_id="sod")
    with pytest.raises(Forbidden):
        s.custody.decide(c2, b["action_id"], decision="APPROVED", reason="recipient self approval",
                         valid_until=None, correlation_id="sod")
    # a non-holder cannot propose the next action
    with pytest.raises(Forbidden):
        s.custody.propose(f, eid, kind="TRANSFER", expected_predecessor_id=a["action_id"], reason=REASON,
                          recipient_username="custodian", idempotency_key=uuid.uuid4().hex, correlation_id="sod")
    assert audit_rows(s, c1.tenant_id, "custody.propose")[-1]["outcome"] == "DENIED"


def test_rejection_is_terminal_and_never_moves_the_head(lab_env, services):
    s = services
    eid = evidence(s)
    a = established(s, eid)
    c1, c2 = login(s, "t-alpha", "custodian"), login(s, "t-alpha", "custodian-2")
    b = s.custody.propose(c1, eid, kind="TRANSFER", expected_predecessor_id=a, reason=REASON,
                          recipient_username="forensic", idempotency_key=uuid.uuid4().hex, correlation_id="t")
    r = s.custody.decide(c2, b["action_id"], decision="DENIED", reason="recipient not authorized for this case",
                         valid_until=None, correlation_id="t")
    assert r["state"] == "REJECTED"
    with pytest.raises(StateNotReady):
        s.custody.record(login(s, "t-alpha", "forensic"), b["action_id"], correlation_id="t")
    with pytest.raises(Conflict):  # one decision per action
        s.custody.decide(login(s, "t-alpha", "orgadmin"), b["action_id"], decision="APPROVED",
                         reason="second opinion", valid_until=None, correlation_id="t")
    assert s.custody.timeline(c1, eid)["head"]["action_id"] == a


def test_stale_predecessor_is_refused_at_proposal(lab_env, services):
    s = services
    eid = evidence(s)
    a = established(s, eid)
    c1 = login(s, "t-alpha", "custodian")
    with pytest.raises(Conflict):
        s.custody.propose(c1, eid, kind="TRANSFER", expected_predecessor_id=str(uuid.uuid4()), reason=REASON,
                          recipient_username="forensic", idempotency_key=uuid.uuid4().hex, correlation_id="t")
    with pytest.raises(Conflict):  # second establishment
        s.custody.propose(c1, eid, kind="ESTABLISH", expected_predecessor_id=None, reason=REASON,
                          idempotency_key=uuid.uuid4().hex, correlation_id="t")
    assert s.custody.timeline(c1, eid)["recorded_chain"] == [a]


def test_competing_authorized_transfers_record_exactly_one(lab_env, services):
    """Two approved transfers from the same head: the second to record becomes DISPUTED (predecessor moved)."""
    s = services
    eid = evidence(s)
    a = established(s, eid)
    c1 = login(s, "t-alpha", "custodian")
    b1 = approved(s, c1, eid, "TRANSFER", a, recipient_username="forensic")
    b2 = approved(s, c1, eid, "TRANSFER", a, recipient_username="forensic-2")
    s.custody.record(login(s, "t-alpha", "forensic"), b1, correlation_id="t")
    with pytest.raises(Conflict):
        s.custody.record(login(s, "t-alpha", "forensic-2"), b2, correlation_id="t")
    tl = s.custody.timeline(c1, eid)
    states = {x["action_id"]: x["state"] for x in tl["actions"]}
    assert states[b1] == "RECORDED" and states[b2] == "DISPUTED"
    assert tl["head"]["holder"] == "forensic"
    assert any(c["category"] == "CUSTODY_STALE_PREDECESSOR" for c in tl["conflicts"])


@pytest.mark.parametrize("n", [8])
def test_concurrent_recording_never_yields_two_successors(lab_env, services, n):
    s = services
    eid = evidence(s)
    a = established(s, eid)
    c1 = login(s, "t-alpha", "custodian")
    users = ["forensic", "forensic-2"] * (n // 2)
    actions = [approved(s, c1, eid, "TRANSFER", a, recipient_username=u) for u in users]
    results, barrier = [], threading.Barrier(n)

    def go(aid, user):
        p = login(s, "t-alpha", user)
        barrier.wait()
        try:
            results.append(s.custody.record(p, aid, correlation_id="race")["state"])
        except Conflict:
            results.append("CONFLICT")
    ths = [threading.Thread(target=go, args=(x, u)) for x, u in zip(actions, users)]
    [t.start() for t in ths]
    [t.join(60) for t in ths]
    assert sorted(results) == ["CONFLICT"] * (n - 1) + ["RECORDED"]
    tl = s.custody.timeline(c1, eid)
    assert len(tl["recorded_chain"]) == 2 and tl["head"]["revision"] == 2
    assert sum(1 for x in tl["actions"] if x["state"] == "DISPUTED") == n - 1


def test_same_action_recorded_concurrently_is_idempotent(lab_env, services):
    s = services
    eid = evidence(s)
    a = established(s, eid)
    c1 = login(s, "t-alpha", "custodian")
    b = approved(s, c1, eid, "TRANSFER", a, recipient_username="forensic")
    out, barrier = [], threading.Barrier(4)

    def go():
        p = login(s, "t-alpha", "forensic")
        barrier.wait()
        r = s.custody.record(p, b, correlation_id="dup")
        out.append((r["state"], r["replayed"]))
    ths = [threading.Thread(target=go) for _ in range(4)]
    [t.start() for t in ths]
    [t.join(60) for t in ths]
    assert sorted(out) == [("RECORDED", False)] + [("RECORDED", True)] * 3
    assert len([r for r in audit_rows(s, c1.tenant_id, "custody.record", b) if r["outcome"] == "SUCCESS"]) == 1


def test_idempotent_proposal_replay_and_conflicting_reuse(lab_env, services):
    s = services
    eid = evidence(s)
    c1 = login(s, "t-alpha", "custodian")
    key = uuid.uuid4().hex
    a = s.custody.propose(c1, eid, kind="ESTABLISH", expected_predecessor_id=None, reason=REASON,
                          idempotency_key=key, correlation_id="t")
    again = s.custody.propose(c1, eid, kind="ESTABLISH", expected_predecessor_id=None, reason=REASON,
                              idempotency_key=key, correlation_id="t")
    assert again["action_id"] == a["action_id"] and again["replayed"] and not a["replayed"]
    with pytest.raises(Conflict):
        s.custody.propose(c1, eid, kind="ESTABLISH", expected_predecessor_id=None, reason=REASON + " (changed)",
                          idempotency_key=key, correlation_id="t")
    assert audit_rows(s, c1.tenant_id, "custody.propose", a["action_id"])[-1]["outcome"] == "CONFLICT"


def test_approval_replay_and_expiry(lab_env, services):
    s = services
    eid = evidence(s)
    c1, c2 = login(s, "t-alpha", "custodian"), login(s, "t-alpha", "custodian-2")
    a = s.custody.propose(c1, eid, kind="ESTABLISH", expected_predecessor_id=None, reason=REASON,
                          idempotency_key=uuid.uuid4().hex, correlation_id="t")
    soon = dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=1)
    s.custody.decide(c2, a["action_id"], decision="APPROVED", reason="short-lived approval", valid_until=soon,
                     correlation_id="t")
    assert s.custody.decide(c2, a["action_id"], decision="APPROVED", reason="short-lived approval", valid_until=soon,
                            correlation_id="t")["replayed"]
    import time
    time.sleep(1.2)
    with pytest.raises(StateNotReady):
        s.custody.record(c1, a["action_id"], correlation_id="t")
    assert s.custody.action(c1, a["action_id"])["state"] == "AUTHORIZED"  # held, not recorded
    with pytest.raises(BadRequest):
        s.custody.decide(c2, a["action_id"], decision="APPROVED", reason="past expiry",
                         valid_until=dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=5), correlation_id="t")


def test_integrity_failure_blocks_recording(lab_env, services):
    s = services
    eid = evidence(s, data=f"integrity gate {uuid.uuid4()}".encode())
    c1 = login(s, "t-alpha", "custodian")
    a = established(s, eid)
    b = approved(s, c1, eid, "TRANSFER", a, recipient_username="forensic")
    path = stored_path(s, c1.tenant_id, eid)
    original = path.read_bytes()
    os.chmod(path, 0o600)
    path.write_bytes(original + b"tampered")
    try:
        with pytest.raises(Conflict):
            s.custody.record(login(s, "t-alpha", "forensic"), b, correlation_id="t")
    finally:
        path.write_bytes(original)
        os.chmod(path, 0o400)
    tl = s.custody.timeline(c1, eid)
    assert {x["action_id"]: x["state"] for x in tl["actions"]}[b] == "DISPUTED"
    assert tl["head"]["action_id"] == a and tl["head"]["holder"] == "custodian"
    assert any(c["category"] == "CUSTODY_EVIDENCE_INTEGRITY_FAILURE" for c in tl["conflicts"])


def test_decline_challenge_and_correction(lab_env, services):
    s = services
    eid = evidence(s)
    a = established(s, eid)
    c1, c2, f = (login(s, "t-alpha", u) for u in ("custodian", "custodian-2", "forensic"))
    b = approved(s, c1, eid, "TRANSFER", a, recipient_username="forensic")
    with pytest.raises(Forbidden):
        s.custody.decline(c1, b, reason="not the recipient", correlation_id="t")
    assert s.custody.decline(f, b, reason="recipient refuses: wrong item label", correlation_id="t")["state"] == "DISPUTED"
    # challenge a recorded action: the facts and head remain
    with pytest.raises(Forbidden):
        s.custody.challenge(c1, a, reason="party to the action", supporting_refs=[], correlation_id="t")
    r = s.custody.challenge(c2, a, reason="seal number on intake form differs", supporting_refs=["form:17"],
                            correlation_id="t")
    assert r["state"] == "DISPUTED" and r["recorded_at"] is not None
    tl = s.custody.timeline(c1, eid)
    assert tl["head"]["action_id"] == a and tl["status"] == "DISPUTED"
    # DISPUTED -> PROPOSED [successor]: a correction appended after the disputed head
    corr = approved(s, c1, eid, "CORRECTION", a, corrects_action_id=a, recipient_username="custodian")
    s.custody.record(c1, corr, correlation_id="t")
    tl = s.custody.timeline(c1, eid)
    assert tl["recorded_chain"] == [a, corr]
    states = {x["action_id"]: x["state"] for x in tl["actions"]}
    assert states[a] == "DISPUTED" and states[corr] == "RECORDED"
    with pytest.raises(StateNotReady):  # only disputed actions are corrected
        s.custody.propose(c1, eid, kind="CORRECTION", expected_predecessor_id=corr, corrects_action_id=corr,
                          reason=REASON, idempotency_key=uuid.uuid4().hex, correlation_id="t")


def test_rollback_leaves_no_partial_transition(lab_env, services, monkeypatch):
    s = services
    eid = evidence(s)
    a = established(s, eid)
    c1 = login(s, "t-alpha", "custodian")
    b = approved(s, c1, eid, "TRANSFER", a, recipient_username="forensic")

    def boom(*a_, **k):
        raise RuntimeError("injected failure after the head update")
    monkeypatch.setattr(s.custody, "_provenance", boom)
    with pytest.raises(RuntimeError):
        s.custody.record(login(s, "t-alpha", "forensic"), b, correlation_id="rb")
    monkeypatch.undo()
    assert s.custody.action(c1, b)["state"] == "AUTHORIZED"
    tl = s.custody.timeline(c1, eid)
    assert tl["head"]["action_id"] == a and tl["head"]["revision"] == 1
    assert not audit_rows(s, c1.tenant_id, "custody.record", b)
    assert s.custody.record(login(s, "t-alpha", "forensic"), b, correlation_id="rb")["state"] == "RECORDED"


def test_cross_tenant_and_unknown_items_are_not_visible(lab_env, services):
    s = services
    eid = evidence(s)
    a = established(s, eid)
    bravo = login(s, "t-bravo", "custodian")
    for call in (lambda: s.custody.timeline(bravo, eid), lambda: s.custody.action(bravo, a),
                 lambda: s.custody.propose(bravo, eid, kind="ESTABLISH", expected_predecessor_id=None, reason=REASON,
                                           idempotency_key=uuid.uuid4().hex, correlation_id="t"),
                 lambda: s.custody.decide(bravo, a, decision="APPROVED", reason="foreign approval", valid_until=None,
                                          correlation_id="t"),
                 lambda: s.custody.timeline(bravo, "not-a-uuid")):
        with pytest.raises(NotVisible):
            call()
    # recipients must be eligible custody actors of the same tenant
    c1 = login(s, "t-alpha", "custodian")
    for user in ("auditor", "orgadmin", "no-such-user"):
        with pytest.raises(BadRequest):
            s.custody.propose(c1, eid, kind="TRANSFER", expected_predecessor_id=a, reason=REASON,
                              recipient_username=user, idempotency_key=uuid.uuid4().hex, correlation_id="t")


@pytest.mark.parametrize("kw", [
    dict(kind="UNKNOWN"), dict(kind="TRANSFER"), dict(kind="ESTABLISH", recipient_username="forensic"),
    dict(kind="STORAGE_ASSIGNMENT"), dict(kind="ESTABLISH", storage_location="x"), dict(kind="CORRECTION"),
    dict(kind="ESTABLISH", reason="short"), dict(kind="ESTABLISH", reason="x" * 2001),
])
def test_invalid_custody_requests_are_rejected(lab_env, services, kw):
    s = services
    eid = evidence(s)
    c1 = login(s, "t-alpha", "custodian")
    args = dict(expected_predecessor_id=None, reason=REASON, idempotency_key=uuid.uuid4().hex, correlation_id="t")
    args.update(kw)
    with pytest.raises(BadRequest):
        s.custody.propose(c1, eid, **args)
