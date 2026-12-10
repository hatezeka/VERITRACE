"""P27 -> P25: a relevant intelligence match becomes a CONTEXT detection and alert (PRB-CL-26).

The library composition (veritrace_soc.service.SocCti) offers RELEVANT_ACTIVE / PARTIAL_PATTERN_TERM matches to
M13 as the built-in ``builtin.context.cti-match`` detection. The product's durable matcher was built without that
hook, so a match never reached the SOC alert queue. Restricted intelligence must not leak through the alert
(alerts are visible to every SOC role): only matches from TLP:CLEAR collections become alerts; restricted ones are
withheld with an audited, countable outcome.
"""

from __future__ import annotations

import json
import time

from test_cloud_p27_tlp_audience import _ingest, _setup, _wait_match
from test_http import call

RULE = "builtin.context.cti-match"


def _context_alerts(f, who="manager"):
    status, body, _ = call(f["base"], "GET", "/api/v1/soc/alerts?limit=100", f["tok"][who])
    assert status == 200, body[:300]
    out = []
    for item in json.loads(body)["data"]["items"]:
        if item["rule_id"] == RULE:
            status, detail, _ = call(f["base"], "GET", f"/api/v1/soc/alerts/{item['alert_id']}", f["tok"][who])
            assert status == 200, detail[:300]
            out.append(json.loads(detail)["data"])
    return out


def _activate_clear(f):
    status, body, _ = call(f["base"], "GET", f["obj"], f["tok"]["custodian"])
    rev = json.loads(body)["data"]["revision"]
    status, body, _ = call(f["base"], "POST", f["obj"] + "/actions/activate", f["tok"]["custodian"],
                           {"expected_revision": rev, "policy_ref": "lab-cti-policy-1", "reason": "Reviewed"})
    assert status == 200, body[:300]


def test_prb_cl_26_relevant_match_on_clear_intelligence_raises_a_context_alert(lab_env, http_app, services):
    f = _setup(lab_env, http_app, "TLP:CLEAR")
    _activate_clear(f)
    match_id = _wait_match(services, f, _ingest(f, 1, f["ip"], "2026-12-08T12:00:00Z"))
    alerts = []
    for _ in range(50):
        alerts = [a for a in _context_alerts(f) if any(i.get("ref_id") == match_id for i in a["events"])]
        if alerts:
            break
        time.sleep(.1)
    assert len(alerts) == 1, "no CONTEXT alert was raised for a relevant CLEAR match"
    a = alerts[0]
    assert a["rule"]["family"] == "CONTEXT" and a["rule"]["rule_version"] == 0
    assert a["severity"] == "MEDIUM" and a["not_a_confirmed_incident"] is True
    kinds = {i["kind"] for i in a["events"]}
    assert {"EVENT", "CTI_OBJECT", "INTELLIGENCE_MATCH"} <= kinds
    # A second event with the same indicator and observable deduplicates into the same alert.
    _wait_match(services, f, _ingest(f, 2, f["ip"], "2026-12-08T12:05:00Z"))
    time.sleep(.5)
    again = [x for x in _context_alerts(f) if x["alert_id"] == a["alert_id"]]
    assert again and again[0]["occurrences"] == 2


def test_prb_cl_26_restricted_match_is_withheld_from_alerts(lab_env, http_app, services):
    f = _setup(lab_env, http_app, "TLP:AMBER")
    with services.db.tenant_tx(f["tenant"]) as t:   # fixture: an authorized activation of the restricted version
        stix_id, version = f["key"].split("|")[1:]
        t.run("UPDATE vt.cti_object SET state='ACTIVE', activated_by=$3, policy_ref='fixture', revision=revision+1 "
              "WHERE stix_id=$1 AND version=$2", stix_id, version, f["pid"]["custodian"])
    match_id = _wait_match(services, f, _ingest(f, 1, f["ip"], "2026-12-08T12:00:00Z"))
    time.sleep(.5)
    assert not [a for a in _context_alerts(f) if any(i.get("ref_id") == match_id for i in a["events"])]
    assert f["ip"] not in json.dumps(_context_alerts(f))
    with services.db.tenant_tx(f["tenant"]) as t:
        rows = t.q("SELECT detail FROM vt.audit WHERE action='cti.match.context' AND resource_id=$1", match_id)
    assert [r["detail"]["reason"] for r in rows] == ["COLLECTION_NOT_TENANT_VISIBLE"]
