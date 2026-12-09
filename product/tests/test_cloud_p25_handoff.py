"""P25 controlled incident handoff (US-M15-002, CAP-15-02; PRB-CL-19/20, docs/problems/CLOUD_PROBLEM_REGISTER.json).

PRB-CL-19: the handoff recipient was free text and the deciding custodian could approve a handoff naming
itself as recipient (the published lifecycle test did exactly that). US-M15-002 requires separately eligible
requester, approver and executing authorities.
PRB-CL-20: an approved handoff only queued an INCIDENT_HANDOFF_REQUEST work item that no worker consumes, so no
custody transfer could ever follow; "custodial and recipient approval precede release" had no product path.
"""

from __future__ import annotations

import uuid

import pytest

from conftest import drain
from mec05_helpers import REASON, established, evidence
from test_http import PW
from test_workflow_services import login
from veritrace import cli
from veritrace.errors import BadRequest, Forbidden, NotVisible, StateNotReady
from veritrace.soc_incidents import incident_action, open_incident, read_incident

CID = "p25-handoff"


def _principals(lab_env, suffix):
    owner, tenant = lab_env["owner"], lab_env["creds"]["t-alpha"]["tenant_id"]
    names = {}
    for key, role in (("handler", "ACT-INCIDENT"), ("custodian", "ACT-CUSTODIAN"), ("custodian2", "ACT-CUSTODIAN"),
                      ("examiner", "ACT-FORENSIC"), ("auditor", "ACT-AUDITOR")):
        names[key] = f"p25h-{key}-{suffix}"
        cli.create_principal(owner, tenant, names[key], names[key], [role], PW.format(t="t-alpha", u=names[key]))
    return names


def _case(s, lab_env):
    names = _principals(lab_env, uuid.uuid4().hex[:8])
    who = {k: login(s, "t-alpha", v) for k, v in names.items()}
    eid = evidence(s, data=f"handoff evidence {uuid.uuid4()}".encode())
    drain(s)
    with s.db.tenant_tx(who["handler"].tenant_id) as t:
        row = t.one("SELECT version, encode(raw_sha256,'hex') AS h FROM vt.evidence WHERE evidence_id=$1", eid)
    ref = {"kind": "EVIDENCE", "ref_id": eid, "version": str(row["version"]), "digest": "sha256:" + row["h"]}
    iid = open_incident(s.db, who["handler"], "Synthetic exfiltration", [ref], [], CID)["incident_id"]
    incident_action(s.db, who["handler"], iid, "triage",
                    {"expected_revision": 1, "assignees": [who["handler"].principal_id], "reason": "Assigned"}, CID)
    incident_action(s.db, who["handler"], iid, "investigate", {"expected_revision": 2, "reason": "Scope set"}, CID)
    return who, eid, ref, iid


def _handoff(s, who, iid, ref, recipient, revision=3):
    return incident_action(s.db, who["handler"], iid, "handoff",
                           {"expected_revision": revision, "recipient": recipient, "purpose": "Examination copy",
                            "evidence": [ref]}, CID)


def test_prb_cl_19_handoff_recipient_is_an_eligible_distinct_principal(lab_env, services):
    s = services
    who, _, ref, iid = _case(s, lab_env)
    with pytest.raises(BadRequest) as error:
        _handoff(s, who, iid, ref, "someone-outside")
    assert (error.value.detail or {}).get("reason") == "HANDOFF_RECIPIENT_NOT_ELIGIBLE"
    with pytest.raises(BadRequest) as error:
        _handoff(s, who, iid, ref, who["auditor"].principal_id)   # a member, but not a custody actor
    assert (error.value.detail or {}).get("reason") == "HANDOFF_RECIPIENT_NOT_ELIGIBLE"
    with pytest.raises(BadRequest) as error:
        _handoff(s, who, iid, ref, who["handler"].principal_id)
    assert (error.value.detail or {}).get("reason") == "HANDOFF_RECIPIENT_IS_REQUESTER"
    _handoff(s, who, iid, ref, who["custodian"].principal_id)
    handoff = read_incident(s.db, who["handler"], iid, CID)["handoffs"][0]
    with pytest.raises(Forbidden) as error:   # the recipient cannot approve its own release
        incident_action(s.db, who["custodian"], iid, "handoff-decision",
                        {"expected_revision": 4, "handoff_id": handoff["handoff_id"], "approve": True,
                         "reason": "self"}, CID)
    assert (error.value.detail or {}).get("reason") == "SELF_APPROVAL_PROHIBITED"
    assert read_incident(s.db, who["handler"], iid, CID)["handoffs"][0]["state"] == "PENDING_CUSTODIAL_APPROVAL"
    incident_action(s.db, who["custodian2"], iid, "handoff-decision",
                    {"expected_revision": 4, "handoff_id": handoff["handoff_id"], "approve": True,
                     "reason": "Independent custodian"}, CID)
    assert read_incident(s.db, who["handler"], iid, CID)["handoffs"][0]["state"] == "APPROVED_PENDING_CUSTODY_TRANSFER"
    with s.db.tenant_tx(who["handler"].tenant_id) as t:
        denied = t.q("SELECT detail FROM vt.audit WHERE resource_id=$1 AND action='incident.handoff-decision' "
                     "AND outcome='DENIED'", iid)
    assert [d["detail"]["reason"] for d in denied] == ["SELF_APPROVAL_PROHIBITED"]


def test_prb_cl_20_approved_handoff_reaches_custody_with_recipient_acceptance(lab_env, services):
    from veritrace.soc_incidents import propose_handoff_custody

    s = services
    who, eid, ref, iid = _case(s, lab_env)
    establish = established(s, eid)                       # holder: the laboratory custodian
    holder, approver = login(s, "t-alpha", "custodian"), login(s, "t-alpha", "custodian-2")
    _handoff(s, who, iid, ref, who["examiner"].principal_id)
    hid = read_incident(s.db, who["handler"], iid, CID)["handoffs"][0]["handoff_id"]
    body = {"evidence_id": eid, "expected_predecessor_id": establish, "reason": REASON}
    with pytest.raises(StateNotReady) as error:            # nothing may move before custodial approval
        propose_handoff_custody(s, holder, iid, hid, body, f"h-{uuid.uuid4().hex}", CID)
    assert (error.value.detail or {}).get("reason") == "HANDOFF_NOT_APPROVED"
    incident_action(s.db, who["custodian2"], iid, "handoff-decision",
                    {"expected_revision": 4, "handoff_id": hid, "approve": True, "reason": "Approved"}, CID)
    other = evidence(s, data=f"unrelated {uuid.uuid4()}".encode())
    with pytest.raises(NotVisible):                        # only evidence inside the approved scope
        propose_handoff_custody(s, holder, iid, hid, {**body, "evidence_id": other}, f"h-{uuid.uuid4().hex}", CID)
    with pytest.raises(Forbidden):                         # the requester holds no custody of the item
        propose_handoff_custody(s, who["handler"], iid, hid, body, f"h-{uuid.uuid4().hex}", CID)
    action = propose_handoff_custody(s, holder, iid, hid, body, f"h-{uuid.uuid4().hex}", CID)
    assert action["state"] == "PROPOSED" and action["kind"] == "EXAMINATION_HANDOVER"
    assert action["recipient"]["principal_id"] == who["examiner"].principal_id
    s.custody.decide(approver, action["action_id"], decision="APPROVED", reason="independent approval",
                     valid_until=None, correlation_id=CID)
    s.custody.record(who["examiner"], action["action_id"], correlation_id=CID)   # recipient acceptance
    view = read_incident(s.db, who["handler"], iid, CID)["handoffs"][0]
    assert view["custody"] == [{"evidence_id": eid, "action_id": action["action_id"], "state": "RECORDED"}]
    with s.db.tenant_tx(who["handler"].tenant_id) as t:
        work = t.one("SELECT state FROM vt.work WHERE kind='INCIDENT_HANDOFF_REQUEST' AND subject_id=$1",
                     str(uuid.uuid5(uuid.NAMESPACE_URL, f"INCIDENT_HANDOFF_REQUEST:{iid}:{hid}")))
    assert work["state"] == "COMPLETED"


def test_prb_cl_20_custody_proposal_route_is_guarded(lab_env, http_app):
    from test_http import call, token

    base = http_app["base"]
    names = _principals(lab_env, uuid.uuid4().hex[:8])
    route = f"/api/v1/incidents/{uuid.uuid4()}/handoffs/{uuid.uuid4()}/custody-proposals"
    body = {"evidence_id": str(uuid.uuid4()), "expected_predecessor_id": None, "reason": REASON}
    assert call(base, "POST", route, token(base, "t-alpha", names["auditor"]), body)[0] == 403
    custodian = token(base, "t-alpha", names["custodian"])
    assert call(base, "POST", route, custodian, body)[0] == 400          # Idempotency-Key is required
    assert call(base, "POST", route, custodian, body, {"Idempotency-Key": "k-1"})[0] == 404
