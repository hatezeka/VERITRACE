"""P25 / SM-09: the incident lifecycle is durable, separated by duty, revision-checked and tenant-scoped.

Every step is re-read from PostgreSQL through a new transaction, so the assertions are about persisted state,
not the in-memory engine record.
"""

from __future__ import annotations

import json
import uuid

import pytest

from conftest import drain
from mec05_helpers import evidence
from test_http import PW, call, token
from test_workflow_services import login
from veritrace import cli
from veritrace.errors import Conflict, Forbidden, NotVisible
from veritrace.soc_incidents import incident_action, list_incidents, open_incident, read_incident


def _principals(lab_env, suffix):
    owner, tenant = lab_env["owner"], lab_env["creds"]["t-alpha"]["tenant_id"]
    names = {}
    for key, role in (("handler", "ACT-INCIDENT"), ("manager", "ACT-SOC-MANAGER"), ("manager2", "ACT-SOC-MANAGER"),
                      ("custodian", "ACT-CUSTODIAN"), ("custodian2", "ACT-CUSTODIAN")):
        name = f"inc-{key}-{suffix}"
        cli.create_principal(owner, tenant, name, name, [role], PW.format(t="t-alpha", u=name))
        names[key] = name
    return names


def _trigger(services, eid, tenant_id):
    with services.db.tenant_tx(tenant_id) as t:
        row = t.one("SELECT version, encode(raw_sha256,'hex') AS h FROM vt.evidence WHERE evidence_id=$1", eid)
    return {"kind": "EVIDENCE", "ref_id": eid, "version": str(row["version"]), "digest": "sha256:" + row["h"]}


def test_full_incident_lifecycle_is_persisted_with_separation_of_duties(lab_env, services):
    s, cid = services, "incident-lifecycle"
    names = _principals(lab_env, uuid.uuid4().hex[:8])
    handler = login(s, "t-alpha", names["handler"])
    manager = login(s, "t-alpha", names["manager"])
    manager2 = login(s, "t-alpha", names["manager2"])
    custodian = login(s, "t-alpha", names["custodian"])
    custodian2 = login(s, "t-alpha", names["custodian2"])
    eid = evidence(s, data=f"incident trigger {uuid.uuid4()}".encode())
    drain(s)
    trig = _trigger(s, eid, handler.tenant_id)

    inc = open_incident(s.db, handler, "Synthetic intrusion", [trig], [], cid)
    iid = inc["incident_id"]

    def step(actor, action, **body):
        return incident_action(s.db, actor, iid, action, body, cid)

    def stored():
        return read_incident(s.db, handler, iid, cid)

    step(handler, "triage", expected_revision=1, assignees=[handler.principal_id], reason="Assigned to handler")
    assert stored()["state"] == "TRIAGE" and stored()["assignees"] == [handler.principal_id]
    step(handler, "investigate", expected_revision=2, reason="Scope confirmed")
    with pytest.raises(Conflict):  # stale writer must re-read
        step(handler, "investigate", expected_revision=2, reason="again")
    step(handler, "finding", expected_revision=3, statement="Exfiltration staged on host A", basis="OBSERVED",
         evidence=[trig], uncertainty_reasons=[])
    rec = stored()
    assert len(rec["findings"]) == 1 and rec["findings"][0]["review_status"] == "UNREVIEWED"
    with pytest.raises(NotVisible):  # no approve grant: uniform not-visible, no state change
        step(handler, "close", expected_revision=4, disposition="CONFIRMED_INCIDENT", reason="no grant")
    step(manager, "review", expected_revision=4, reason="Ready for review")
    assert stored()["state"] == "REVIEW" and stored()["submitted_by"] == manager.principal_id
    with pytest.raises(Forbidden):  # the submitter cannot approve its own closure (separation of duties)
        step(manager, "close", expected_revision=5, disposition="CONFIRMED_INCIDENT", reason="self close")
    step(manager2, "close", expected_revision=5, disposition="CONFIRMED_INCIDENT", reason="Confirmed by reviewer")
    rec = stored()
    assert rec["state"] == "CLOSED" and rec["findings"][0]["review_status"] == "REVIEWED"
    assert rec["decisions"][0]["disposition"] == "CONFIRMED_INCIDENT" and rec["decisions"][0]["by"] == \
        manager2.principal_id and rec["decisions"][0]["submitted_by"] == manager.principal_id
    step(handler, "reopen", expected_revision=6, grounds=[trig], reason="New indicator observed")
    rec = stored()
    assert rec["state"] == "REOPENED" and rec["case_revision"] == 2 and rec["submitted_by"] is None
    step(handler, "resume-after-reopen", expected_revision=7, reason="Back to investigation")
    step(handler, "handoff", expected_revision=8, recipient=custodian.principal_id, purpose="Court copy",
         evidence=[trig])
    handoff = stored()["handoffs"][0]
    assert handoff["state"] == "PENDING_CUSTODIAL_APPROVAL"
    with pytest.raises(NotVisible):  # the requester has no review grant
        step(handler, "handoff-decision", expected_revision=9, handoff_id=handoff["handoff_id"], approve=True,
             reason="self")
    # PRB-CL-19: the recipient (custodian) may not approve its own release; a distinct custodian decides.
    step(custodian2, "handoff-decision", expected_revision=9, handoff_id=handoff["handoff_id"], approve=True,
         reason="Custody transfer may be prepared")
    rec = stored()
    assert rec["handoffs"][0]["state"] == "APPROVED_PENDING_CUSTODY_TRANSFER"
    assert [h["to"] for h in rec["history"]] == ["OPEN", "TRIAGE", "INVESTIGATING", "REVIEW", "CLOSED", "REOPENED",
                                                  "INVESTIGATING"]
    with s.db.tenant_tx(handler.tenant_id) as t:
        assert t.one("SELECT count(*) AS n FROM vt.work WHERE kind='INCIDENT_HANDOFF_REQUEST' AND tenant_id=$1",
                     handler.tenant_id)["n"] >= 1
        denied = t.q("SELECT action, outcome, detail FROM vt.audit WHERE resource_id=$1 AND outcome IN "
                     "('DENIED','REFUSED') ORDER BY seq", iid)
        assert [(d["action"], d["outcome"]) for d in denied] == [
            ("incident.close", "DENIED"), ("incident.close", "DENIED"), ("incident.handoff-decision", "DENIED")]
        assert denied[1]["detail"]["reason"] == "SEPARATION_OF_DUTIES"
    page = list_incidents(s.db, handler, "INVESTIGATING", 100, None, cid)
    assert iid in [i["incident_id"] for i in page["items"]]
    assert iid not in [i["incident_id"] for i in list_incidents(s.db, handler, "CLOSED", 100, None, cid)["items"]]
    bravo = login(s, "t-bravo", "auditor")
    assert iid not in [i["incident_id"] for i in list_incidents(s.db, bravo, None, 100, None, cid)["items"]]


def test_incident_routes_list_and_refuse_unknown_actions(lab_env, http_app):
    base = http_app["base"]
    names = _principals(lab_env, uuid.uuid4().hex[:8])
    tok = token(base, "t-alpha", names["handler"])
    status, body, _ = call(base, "GET", "/api/v1/incidents?limit=5", tok)
    assert status == 200 and json.loads(body)["data"]["entity"] == "INCIDENT_LIST"
    assert call(base, "GET", "/api/v1/incidents?limit=0", tok)[0] == 400
    some = str(uuid.uuid4())
    assert call(base, "POST", f"/api/v1/incidents/{some}/actions/delete", tok, {"expected_revision": 1})[0] == 404
    assert call(base, "POST", f"/api/v1/incidents/{some}/actions/triage", tok,
                {"expected_revision": 1, "reason": "x", "assignees": [some], "extra": 1})[0] == 400
    assert call(base, "GET", "/api/v1/incidents", None)[0] == 401


def test_api_advertises_the_canonical_incident_permissions(lab_env, http_app):
    from veritrace_soc import authz

    base = http_app["base"]
    names = _principals(lab_env, uuid.uuid4().hex[:8])
    for principal in (names["handler"], names["manager"]):
        received = token(base, "t-alpha", principal)
        status, body, _ = call(base, "GET", "/api/v1/auth/me", received)
        assert status == 200
        profile = json.loads(body)
        advertised = {operation for operation in profile["operations"] if operation.startswith("incident.")}
        assert advertised == {operation for operation in authz.operations_for(profile["roles"])
                              if operation.startswith("incident.")}
