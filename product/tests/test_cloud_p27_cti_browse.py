"""P27 CTI browsing and observable search (DASH-07, CAP-16-01 read; PRB-CL-28).

The library offers CtiService.list (by collection and state) and CtiService.versions (exact version history),
and the matcher already indexes observables, but the product exposed only an exact-key read. A CTI analyst could
not list a collection, see the version history of an indicator or ask where an observable occurs. Every new read
must apply the collection audience rule (PRB-CL-16/17): no restricted intelligence, and no hint of it, for a
principal outside the audience.
"""

from __future__ import annotations

import json
import uuid
from urllib.parse import quote

from test_cloud_p27_tlp_audience import MEDIA, _decide, _grants, _setup
from test_http import call


def _receive(f, stix_id, version, ip, collection=None):
    stix = {"type": "indicator", "spec_version": "2.1", "id": stix_id, "created": "2026-12-01T00:00:00.000Z",
            "modified": version, "name": "Synthetic", "pattern": f"[ipv4-addr:value = '{ip}']",
            "pattern_type": "stix", "valid_from": "2026-12-01T00:00:00.000Z"}
    route = (f"/api/v1/cti/collections/{collection or f['collection']}/objects?source_id=p27t-src-{f['sfx']}"
             "&assertion_kind=REPORTED_INDICATOR")
    status, body, _ = call(f["base"], "POST", route, f["tok"]["cti"], json.dumps({"objects": [stix]}).encode(), MEDIA)
    assert status == 200, body[:300]
    return json.loads(body)["data"]["items"][0]["key"]


def _get(f, who, route):
    status, body, _ = call(f["base"], "GET", route, f["tok"][who])
    return status, (json.loads(body) if body else {}), body.decode()


def test_prb_cl_28_collection_listing_versions_and_observable_search(lab_env, http_app):
    f = _setup(lab_env, http_app, "TLP:AMBER")
    first = f["key"]
    stix_id = first.split("|")[1]
    second = _receive(f, stix_id, "2026-12-02T00:00:00.000Z", f["ip"])
    listing = f"/api/v1/cti/collections/{f['collection']}/objects?limit=50"
    status, data, _ = _get(f, "cti", listing)
    assert status == 200, data
    assert {i["key"] for i in data["data"]["items"]} == {first, second}
    status, data, _ = _get(f, "cti", f"/api/v1/cti/collections/{f['collection']}/objects/{quote(stix_id)}/versions")
    assert status == 200 and [v["version"] for v in data["data"]["items"]] == ["2026-12-01T00:00:00.000Z",
                                                                               "2026-12-02T00:00:00.000Z"]
    search = f"/api/v1/cti/observables?type=ipv4-addr&value={f['ip']}"
    status, data, _ = _get(f, "cti", search)
    assert status == 200 and {i["key"] for i in data["data"]["items"]} == {first, second}
    # Outside the audience: the collection, its versions and the observable hits are invisible.
    assert _get(f, "analyst", listing)[0] == 404
    status, data, raw = _get(f, "analyst", search)
    assert status == 200 and data["data"]["items"] == [] and f["collection"] not in raw
    # An independently approved grant opens exactly this collection to this analyst.
    status, body, _ = call(f["base"], "POST", _grants(f), f["tok"]["cti"], {"audience_id": f["pid"]["analyst"]})
    assert status == 201
    assert _decide(f, "custodian2", json.loads(body)["data"]["grant_id"], "approve", 1)[0] == 200
    status, data, _ = _get(f, "analyst", search)
    assert {i["key"] for i in data["data"]["items"]} == {first, second}
    assert _get(f, "analyst2", search)[1]["data"]["items"] == []


def test_prb_cl_28_search_input_is_validated_and_bounded(lab_env, http_app):
    f = _setup(lab_env, http_app, "TLP:CLEAR")
    assert _get(f, "analyst", "/api/v1/cti/observables?type=ipv4-addr&value=not-an-ip")[0] == 400
    assert _get(f, "analyst", "/api/v1/cti/observables?type=unknown&value=x")[0] == 400
    assert _get(f, "analyst", f"/api/v1/cti/collections/{f['collection']}/objects?state=BOGUS")[0] == 400
    missing = f"/api/v1/cti/collections/{f['collection']}/objects/{quote('indicator--' + str(uuid.uuid4()))}/versions"
    assert _get(f, "analyst", missing)[0] == 404
