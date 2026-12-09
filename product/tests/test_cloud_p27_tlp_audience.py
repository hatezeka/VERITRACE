"""P27 restricted-intelligence disclosure and TLP governance (PRB-CL-16..18, docs/problems/CLOUD_PROBLEM_REGISTER.json).

PRB-CL-16: intelligence matches were filtered by CAP-16-03 role only, so a match derived from a non-CLEAR
collection was listed to every analyst of the tenant, including the observable value and the STIX reference.
PRB-CL-17: no product path existed for the CAP-17-03 audience grant, so a TLP:AMBER indicator could never reach
an independent reviewer (the custodian received 404 and the receiver is barred by the two-person rule).
PRB-CL-18: a TLP:RED indicator had no explicit, controlled blocked outcome; the only signals were an
indistinguishable 404 for reviewers and a generic separation-of-duties 403 for the receiver.
"""

from __future__ import annotations

import base64
import json
import time
import uuid
from urllib.parse import quote

from test_http import PW, call, token
from veritrace import cli
from veritrace_soc import authz
from veritrace_soc.events import SourceProfile

MEDIA = {"Content-Type": "application/taxii+json; version=2.1"}
ROLES = (("cti", "ACT-CTI"), ("custodian", "ACT-CUSTODIAN"), ("custodian2", "ACT-CUSTODIAN"),
         ("manager", "ACT-SOC-MANAGER"), ("worker", "ACT-WORKER"), ("analyst", "ACT-ANALYST"),
         ("analyst2", "ACT-ANALYST"), ("auditor", "ACT-AUDITOR"))


def _setup(lab_env, http_app, classification):
    base, owner = http_app["base"], lab_env["owner"]
    tenant = lab_env["creds"]["t-alpha"]["tenant_id"]
    sfx = uuid.uuid4().hex[:10]
    n = uuid.uuid4().int
    ip = f"198.19.{n % 250 + 1}.{(n >> 8) % 250 + 1}"
    names, pid = {}, {}
    for key, role in ROLES:
        names[key] = f"p27t-{key}-{sfx}"
        pid[key] = cli.create_principal(owner, tenant, names[key], names[key], [role],
                                        PW.format(t="t-alpha", u=names[key]))
    tok = {k: token(base, "t-alpha", v) for k, v in names.items()}
    collection, source = f"p27t-col-{sfx}", f"p27t-src-{sfx}"
    assert call(base, "POST", "/api/v1/cti/collections", tok["cti"],
                {"collection_id": collection, "name": "Restricted intel", "classification": classification})[0] == 201
    assert call(base, "POST", "/api/v1/cti/sources", tok["cti"],
                {"source_id": source, "name": "Synthetic feed", "reliability": "UNKNOWN", "basis": "Fixture"})[0] == 201
    version = "2026-12-01T00:00:00.000Z"
    stix = {"type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.uuid4()}", "created": version,
            "modified": version, "name": "Synthetic restricted C2", "pattern": f"[ipv4-addr:value = '{ip}']",
            "pattern_type": "stix", "valid_from": version}
    route = f"/api/v1/cti/collections/{collection}/objects?source_id={source}&assertion_kind=REPORTED_INDICATOR"
    status, body, _ = call(base, "POST", route, tok["cti"], json.dumps({"objects": [stix]}).encode(), MEDIA)
    assert status == 200, body
    key = json.loads(body)["data"]["items"][0]["key"]
    soc_source = f"p27t-soc-{sfx}"
    profile = SourceProfile(tenant, soc_source, "p27t", "1", {"event.action": "evt.action", "source.ip": "evt.src"},
                            None, "rfc3339", "RECEIPT_ONLY", 0).to_dict()
    profile.pop("tenant_id")
    assert call(base, "POST", "/api/v1/soc/profiles", tok["manager"], profile)[0] == 200
    return {"base": base, "tenant": tenant, "tok": tok, "pid": pid, "key": key, "collection": collection,
            "soc_source": soc_source, "sfx": sfx, "ip": ip, "obj": f"/api/v1/cti/objects/{quote(key, safe='')}"}


def _ingest(f, n, ip, when):
    payload = json.dumps({"evt": {"action": "connect", "src": ip}}).encode()
    intake = {"source_id": f["soc_source"], "observation_id": f"p27t-{f['sfx']}-{n}", "receipt_time": when,
              "payload_b64": base64.b64encode(payload).decode()}
    status, body, _ = call(f["base"], "POST", "/api/v1/soc/events:ingest", f["tok"]["worker"], intake)
    assert status == 201, body
    return json.loads(body)["data"]["event"]["event_id"]


def _wait_match(services, f, event_id):
    for _ in range(150):
        with services.db.tenant_tx(f["tenant"]) as t:
            row = t.one("SELECT match_id::text AS m FROM vt.soc_intel_match WHERE event_id=$1", event_id)
        if row:
            return row["m"]
        time.sleep(.1)
    raise AssertionError("no intelligence match was recorded")


def _listed(f, who):
    status, body, _ = call(f["base"], "GET", "/api/v1/cti/matches?limit=100", f["tok"][who])
    assert status == 200, body[:200]
    return {m["match_id"] for m in json.loads(body)["data"]["items"]}


def _reason(body):
    error = json.loads(body).get("error") or {}
    return (error.get("detail") or {}).get("reason")


def _grants(f):
    return f"/api/v1/cti/collections/{f['collection']}/audience-grants"


def _decide(f, who, grant, action, revision):
    return call(f["base"], "POST", f"/api/v1/cti/audience-grants/{grant}/actions/{action}", f["tok"][who],
                {"expected_revision": revision})


def test_prb_cl_16_restricted_collection_matches_are_not_disclosed(lab_env, http_app, services):
    f = _setup(lab_env, http_app, "TLP:AMBER")
    console_ops = {"cti.read", "cti.activate", "cti.revoke", "cti.match.read", "bcbcti.audience.read",
                   "bcbcti.audience.request", "bcbcti.audience.approve", "bcbcti.read", "bcbcti.status.execute"}
    for who in ("cti", "custodian", "analyst", "auditor"):
        status, body, _ = call(f["base"], "GET", "/api/v1/auth/me", f["tok"][who])
        assert status == 200
        principal = json.loads(body)
        assert set(principal["operations"]) & console_ops == console_ops & set(authz.operations_for(principal["roles"]))
    early = _ingest(f, 0, f["ip"], "2026-12-08T08:00:00Z")   # evaluated while the version is still inactive
    time.sleep(1)
    # Fixture: the version is made ACTIVE as an authorized activation would leave it (any activation path).
    with services.db.tenant_tx(f["tenant"]) as t:
        stix_id, version = f["key"].split("|")[1:]
        assert t.run("UPDATE vt.cti_object SET state='ACTIVE', activated_by=$3, policy_ref='fixture', "
                     "revision=revision+1 WHERE stix_id=$1 AND version=$2", stix_id, version,
                     f["pid"]["custodian"]) == 1
    match_id = _wait_match(services, f, _ingest(f, 1, f["ip"], "2026-12-08T10:00:00Z"))
    assert match_id in _listed(f, "cti")                        # the collection owner may see it
    assert match_id not in _listed(f, "analyst")                # tenant analysts without audience may not
    status, body, _ = call(f["base"], "GET", f"/api/v1/cti/matches/{match_id}", f["tok"]["analyst"])
    assert status == 404, (status, body[:200])
    assert f["ip"] not in body.decode()
    status, body, _ = call(f["base"], "GET", f"/api/v1/cti/matches/{match_id}", f["tok"]["cti"])
    assert status == 200 and f["ip"] in body.decode()
    # An independently approved audience grant opens the collection to that analyst only.
    status, body, _ = call(f["base"], "POST", _grants(f), f["tok"]["cti"], {"audience_id": f["pid"]["analyst"]})
    assert status == 201, body[:300]
    assert _decide(f, "custodian2", json.loads(body)["data"]["grant_id"], "approve", 1)[0] == 200
    assert match_id in _listed(f, "analyst")
    assert match_id not in _listed(f, "analyst2")
    # Retrospective correlation by the service principal reports a count, not the restricted content.
    status, body, _ = call(f["base"], "POST", f["obj"] + "/correlations", f["tok"]["worker"],
                           {"start": "2026-12-08T07:00:00Z", "end": "2026-12-08T09:00:00Z"})
    assert status == 200, body[:300]
    data = json.loads(body)["data"]
    assert data["items"] == [] and data["withheld"] == 1 and f["ip"] not in body.decode()
    with services.db.tenant_tx(f["tenant"]) as t:
        assert t.one("SELECT count(*) AS n FROM vt.soc_intel_match WHERE event_id=$1", early)["n"] == 1


def test_restricted_cti_audit_projection_uses_current_audience(lab_env, http_app):
    f = _setup(lab_env, http_app, "TLP:AMBER")
    owner = lab_env["owner"]
    username = f"p27-combined-{f['sfx']}"
    viewer = cli.create_principal(owner, f["tenant"], username, username, ["ACT-AUDITOR", "ACT-ANALYST"],
                                  PW.format(t="t-alpha", u=username))
    bearer = token(f["base"], "t-alpha", username)
    path = "/api/v1/audit?action_prefix=cti."

    def audit_rows():
        status, data, _ = call(f["base"], "GET", path, bearer)
        assert status == 200
        projection = json.loads(data)
        assert projection["chain"]["valid"] is True
        return projection["items"]

    def visible_collection(rows):
        return any(row["resource_id"] == f["collection"] or row["resource_id"] == f["key"] for row in rows)

    initial = audit_rows()
    assert initial and not visible_collection(initial)
    assert all(f["collection"] not in json.dumps(row["detail"]) for row in initial)
    status, filtered, _ = call(f["base"], "GET", path + f"&resource_id={f['collection']}", bearer)
    assert status == 200 and json.loads(filtered)["items"] == []
    status, body, _ = call(f["base"], "POST", _grants(f), f["tok"]["cti"], {"audience_id": viewer})
    assert status == 201
    grant_id = json.loads(body)["data"]["grant_id"]
    assert _decide(f, "custodian2", grant_id, "approve", 1)[0] == 200
    assert visible_collection(audit_rows())
    assert _decide(f, "custodian2", grant_id, "revoke", 2)[0] == 200
    assert not visible_collection(audit_rows())


def test_prb_cl_17_amber_audience_grant_enables_independent_review(lab_env, http_app, services):
    f = _setup(lab_env, http_app, "TLP:AMBER")
    status, body, _ = call(f["base"], "GET", f["obj"], f["tok"]["custodian"])
    assert status == 404                                       # no audience: the reviewer cannot see the version
    status, body, _ = call(f["base"], "POST", _grants(f), f["tok"]["analyst"], {"audience_id": f["pid"]["custodian"]})
    assert status in (403, 404)                                 # only the collection owner may request audience
    status, body, _ = call(f["base"], "POST", _grants(f), f["tok"]["cti"], {"audience_id": f["pid"]["custodian"]})
    assert status == 201, (status, body[:300])
    grant = json.loads(body)["data"]
    assert grant["state"] == "PENDING" and grant["revision"] == 1
    gid = grant["grant_id"]
    status, body, _ = _decide(f, "custodian", gid, "approve", 1)
    assert status == 403 and _reason(body) == "SELF_APPROVAL_PROHIBITED", body[:300]
    status, body, _ = _decide(f, "cti", gid, "approve", 1)
    assert status == 403, body[:300]                            # the requester holds no approval grant
    assert call(f["base"], "GET", f["obj"], f["tok"]["custodian"])[0] == 404
    status, body, _ = _decide(f, "custodian2", gid, "approve", 1)
    assert status == 200 and json.loads(body)["data"]["state"] == "ACTIVE", body[:300]
    status, body, _ = call(f["base"], "GET", f["obj"], f["tok"]["custodian"])
    assert status == 200, body[:200]
    revision = json.loads(body)["data"]["revision"]
    status, body, _ = call(f["base"], "POST", f["obj"] + "/actions/activate", f["tok"]["custodian"],
                           {"expected_revision": revision, "policy_ref": "lab-cti-policy-1", "reason": "Reviewed"})
    assert status == 200 and json.loads(body)["data"]["state"] == "ACTIVE", body[:300]
    assert call(f["base"], "GET", f["obj"], f["tok"]["analyst"])[0] in (403, 404)
    status, body, _ = call(f["base"], "GET", _grants(f), f["tok"]["auditor"])
    assert status == 200 and [g["grant_id"] for g in json.loads(body)["data"]["items"]] == [gid]
    status, body, _ = _decide(f, "custodian2", gid, "revoke", 2)
    assert status == 200 and json.loads(body)["data"]["state"] == "REVOKED", body[:300]
    assert call(f["base"], "GET", f["obj"], f["tok"]["custodian"])[0] == 404
    with services.db.tenant_tx(f["tenant"]) as t:
        history = t.q("SELECT to_state FROM vt.soc_lifecycle_history WHERE entity='AUDIENCE' AND entity_key=$1 "
                      "ORDER BY seq", gid)
        classification = t.one("SELECT classification FROM vt.cti_collection WHERE collection_id=$1",
                               f["collection"])["classification"]
    assert [h["to_state"] for h in history] == ["PENDING", "ACTIVE", "REVOKED"]
    assert classification == "TLP:AMBER"


def test_prb_cl_18_tlp_red_activation_is_explicitly_blocked(lab_env, http_app, services):
    f = _setup(lab_env, http_app, "TLP:RED")
    status, body, _ = call(f["base"], "POST", _grants(f), f["tok"]["cti"], {"audience_id": f["pid"]["custodian"]})
    assert status == 409 and _reason(body) == "TLP_RED_SOURCE_AUTHORIZATION_CONTRACT_ABSENT", (status, body[:300])
    status, body, _ = call(f["base"], "GET", f["obj"], f["tok"]["cti"])
    assert status == 200, body[:200]
    data = json.loads(body)["data"]
    assert data["state"] != "ACTIVE"
    assert data["activation"] == {"outcome": "BLOCKED", "reason": "TLP_RED_NO_INDEPENDENTLY_AUTHORIZED_REVIEWER"}
    status, body, _ = call(f["base"], "POST", f["obj"] + "/actions/activate", f["tok"]["cti"],
                           {"expected_revision": data["revision"], "policy_ref": "p", "reason": "self"})
    assert status == 409 and _reason(body) == "TLP_RED_NO_INDEPENDENTLY_AUTHORIZED_REVIEWER", (status, body[:300])
    # Defence in depth: even a schema-valid ACTIVE grant row does not open TLP:RED to the grantee.
    with services.db.tenant_tx(f["tenant"]) as t:
        t.run("INSERT INTO vt.cti_audience_grant (tenant_id,grant_id,collection_id,audience_id,state,requested_by,"
              "decided_by) VALUES ($1,$2,$3,$4,'ACTIVE',$5,$6)", f["tenant"], str(uuid.uuid4()), f["collection"],
              f["pid"]["custodian"], f["pid"]["cti"], f["pid"]["custodian2"])
    assert call(f["base"], "GET", f["obj"], f["tok"]["custodian"])[0] == 404
    with services.db.tenant_tx(f["tenant"]) as t:
        state = t.one("SELECT c.state, k.classification FROM vt.cti_object c JOIN vt.cti_collection k "
                      "USING (tenant_id, collection_id) WHERE c.stix_id=$1", f["key"].split("|")[1])
        audit = t.q("SELECT detail FROM vt.audit WHERE action='cti.activate' AND resource_id=$1", f["key"])
    assert state["state"] != "ACTIVE" and state["classification"] == "TLP:RED"
    assert any((a["detail"] or {}).get("reason") == "TLP_RED_NO_INDEPENDENTLY_AUTHORIZED_REVIEWER"
               and (a["detail"] or {}).get("domain_outcome") == "BLOCKED" for a in audit), audit
