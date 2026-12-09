"""P27 CTI activation and indicator matching (PRB-CL-08..10, docs/problems/CLOUD_PROBLEM_REGISTER.json).

Before the corrections a received CTI version could never be activated in the product (the durable repository
refused every cti_object update and no route existed), so no indicator could ever match an event; the matching
index existed only in process memory and intelligence matches had no durable store or route.
"""

from __future__ import annotations

import base64
import json
import time
import uuid
from urllib.parse import quote

from test_http import PW, call, token
from veritrace import cli
from veritrace_soc.events import SourceProfile

MEDIA = {"Content-Type": "application/taxii+json; version=2.1"}


def _setup(lab_env, http_app):
    base, owner = http_app["base"], lab_env["owner"]
    tenant = lab_env["creds"]["t-alpha"]["tenant_id"]
    sfx = uuid.uuid4().hex[:10]
    n = uuid.uuid4().int
    ip = f"198.18.{n % 250 + 1}.{(n >> 8) % 250 + 1}"  # unique per test: other tests' active indicators must not match
    names = {}
    for key, role in (("cti", "ACT-CTI"), ("custodian", "ACT-CUSTODIAN"), ("manager", "ACT-SOC-MANAGER"),
                      ("worker", "ACT-WORKER"), ("analyst", "ACT-ANALYST")):
        names[key] = f"p27-{key}-{sfx}"
        cli.create_principal(owner, tenant, names[key], names[key], [role], PW.format(t="t-alpha", u=names[key]))
    tok = {k: token(base, "t-alpha", v) for k, v in names.items()}
    collection, source = f"p27-col-{sfx}", f"p27-src-{sfx}"
    assert call(base, "POST", "/api/v1/cti/collections", tok["cti"],
                {"collection_id": collection, "name": "Shared intel", "classification": "TLP:CLEAR"})[0] == 201
    assert call(base, "POST", "/api/v1/cti/sources", tok["cti"],
                {"source_id": source, "name": "Synthetic feed", "reliability": "UNKNOWN", "basis": "Fixture"})[0] == 201
    version = "2026-12-01T00:00:00.000Z"
    stix = {"type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.uuid4()}", "created": version,
            "modified": version, "name": "Synthetic C2 address", "pattern": f"[ipv4-addr:value = '{ip}']",
            "pattern_type": "stix", "valid_from": version}
    route = f"/api/v1/cti/collections/{collection}/objects?source_id={source}&assertion_kind=REPORTED_INDICATOR"
    status, body, _ = call(base, "POST", route, tok["cti"], json.dumps({"objects": [stix]}).encode(), MEDIA)
    assert status == 200, body
    key = json.loads(body)["data"]["items"][0]["key"]
    soc_source = f"p27-soc-{sfx}"
    profile = SourceProfile(tenant, soc_source, "p27", "1", {"event.action": "evt.action", "source.ip": "evt.src"},
                            None, "rfc3339", "RECEIPT_ONLY", 0).to_dict()
    profile.pop("tenant_id")
    assert call(base, "POST", "/api/v1/soc/profiles", tok["manager"], profile)[0] == 200
    return {"base": base, "tenant": tenant, "tok": tok, "key": key, "soc_source": soc_source, "sfx": sfx, "ip": ip,
            "obj": f"/api/v1/cti/objects/{quote(key, safe='')}"}


def _ingest(f, n, ip, when):
    payload = json.dumps({"evt": {"action": "connect", "src": ip}}).encode()
    intake = {"source_id": f["soc_source"], "observation_id": f"p27-{f['sfx']}-{n}", "receipt_time": when,
              "payload_b64": base64.b64encode(payload).decode()}
    status, body, _ = call(f["base"], "POST", "/api/v1/soc/events:ingest", f["tok"]["worker"], intake)
    assert status == 201, body
    return json.loads(body)["data"]["event"]["event_id"]


def _activate(f):
    status, body, _ = call(f["base"], "GET", f["obj"], f["tok"]["custodian"])
    assert status == 200, body
    rev = json.loads(body)["data"]["revision"]
    return call(f["base"], "POST", f["obj"] + "/actions/activate", f["tok"]["custodian"],
                {"expected_revision": rev, "policy_ref": "lab-cti-policy-1", "reason": "Reviewed synthetic feed"})


def test_prb_cl_08_cti_version_can_be_activated_with_separation_of_duties(lab_env, http_app):
    f = _setup(lab_env, http_app)
    status, body, _ = call(f["base"], "POST", f["obj"] + "/actions/activate", f["tok"]["cti"],
                           {"expected_revision": 1, "policy_ref": "lab-cti-policy-1", "reason": "self"})
    assert status in (403, 404)  # the receiver holds no review grant and could never be the activator
    status, body, _ = _activate(f)
    assert status == 200, (status, body[:300])
    data = json.loads(body)["data"]
    assert data["state"] == "ACTIVE"
    assert json.loads(call(f["base"], "GET", f["obj"], f["tok"]["custodian"])[1])["data"]["state"] == "ACTIVE"


def test_prb_cl_09_new_event_matching_active_indicator_is_recorded(lab_env, http_app, services):
    f = _setup(lab_env, http_app)
    assert _activate(f)[0] == 200
    hit = _ingest(f, 1, f["ip"], "2026-12-08T09:00:00Z")
    miss = _ingest(f, 2, "198.51.100.1", "2026-12-08T09:01:00Z")
    rows = []
    for _ in range(150):
        with services.db.tenant_tx(f["tenant"]) as t:
            rows = t.q("SELECT event_id::text AS e, classification FROM vt.soc_intel_match WHERE stix_id=$1",
                       f["key"].split("|")[1])
        if rows:
            break
        time.sleep(.1)
    assert [(r["e"], r["classification"]) for r in rows] == [(hit, "RELEVANT_ACTIVE")]
    assert miss not in [r["e"] for r in rows]
    status, body, _ = call(f["base"], "GET", "/api/v1/cti/matches?limit=100", f["tok"]["analyst"])
    assert status == 200, body[:200]
    items = [m for m in json.loads(body)["data"]["items"] if m["event"]["ref_id"] == hit]
    assert len(items) == 1 and items[0]["not_proof_of_compromise"] is True


def test_match_reads_audit_against_the_current_chain_after_a_concurrent_append(lab_env, http_app, services, monkeypatch):
    from veritrace import audit, cti_matching
    from veritrace.db.pgwire import DatabaseError

    f = _setup(lab_env, http_app)
    original_services = cti_matching._services
    original_append = audit.append
    database_errors = []

    def observe_append(t, **fields):
        try:
            return original_append(t, **fields)
        except DatabaseError as error:
            database_errors.append(error.sqlstate)
            raise

    def publish_during_read(t, actor, **options):
        result = original_services(t, actor, **options)
        if options.get("viewer") is not None:
            t.one("SELECT count(*) AS n FROM vt.soc_intel_match")
            with services.db.tenant_tx(actor.tenant_id) as writer:
                original_append(writer, tenant_id=actor.tenant_id, principal_id=actor.principal_id,
                                action="synthetic.concurrent", resource_type="cti_match", resource_id="*",
                                outcome="SUCCESS", correlation_id="fixture-concurrent-audit")
        return result

    monkeypatch.setattr(cti_matching, "_services", publish_during_read)
    monkeypatch.setattr(audit, "append", observe_append)
    status, body, _ = call(f["base"], "GET", "/api/v1/cti/matches?limit=100", f["tok"]["analyst"])
    assert status == 200, database_errors
    assert json.loads(body)["data"]["entity"] == "INTELLIGENCE_MATCH_LIST"
    with services.db.tenant_tx(f["tenant"]) as t:
        assert audit.verify_chain(t, f["tenant"])["valid"] is True


def test_prb_cl_10_retrospective_window_correlation(lab_env, http_app, services):
    f = _setup(lab_env, http_app)
    before = _ingest(f, 1, f["ip"], "2026-12-08T08:00:00Z")   # arrives before the indicator is active
    time.sleep(1)
    with services.db.tenant_tx(f["tenant"]) as t:
        assert t.one("SELECT count(*) AS n FROM vt.soc_intel_match WHERE event_id=$1", before)["n"] == 0
    assert _activate(f)[0] == 200
    window = {"start": "2026-12-08T07:00:00Z", "end": "2026-12-08T09:00:00Z"}
    route = f["obj"] + "/correlations"
    assert call(f["base"], "POST", route, f["tok"]["analyst"], window)[0] in (403, 404)
    status, body, _ = call(f["base"], "POST", route, f["tok"]["worker"], window)
    assert status == 200, (status, body[:300])
    data = json.loads(body)["data"]
    assert [m["event"]["ref_id"] for m in data["items"]] == [before]
    status, body, _ = call(f["base"], "POST", route, f["tok"]["worker"], window)  # idempotent
    assert status == 200 and json.loads(body)["data"]["items"] == []
