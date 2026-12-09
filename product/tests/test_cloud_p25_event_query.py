"""P25 / M13 event query (US-M13-001, DASH-06; PRB-CL-27).

1. The product's event list cursor was resolved against the *current* revision of the cursor event. When that
   event received a new revision between two pages, the next page silently skipped the remaining events.
2. The M13 query (bounded window, field filters, per-source coverage, an empty result labelled as a clean
   negative only under complete coverage) existed in the library (EventService.query) but had no product route.
"""

from __future__ import annotations

import base64
import json
import uuid

from test_http import PW, call, token
from veritrace import cli
from veritrace_soc.events import SourceProfile


def _setup(lab_env, http_app):
    base, owner = http_app["base"], lab_env["owner"]
    tenant = lab_env["creds"]["t-alpha"]["tenant_id"]
    sfx = uuid.uuid4().hex[:10]
    tok = {}
    for key, role in (("manager", "ACT-SOC-MANAGER"), ("worker", "ACT-WORKER"), ("analyst", "ACT-ANALYST")):
        name = f"p25q-{key}-{sfx}"
        cli.create_principal(owner, tenant, name, name, [role], PW.format(t="t-alpha", u=name))
        tok[key] = token(base, "t-alpha", name)
    source = f"p25q-src-{sfx}"
    f = {"base": base, "tok": tok, "source": source, "sfx": sfx, "tenant": tenant}
    _profile(f, "1")
    return f


def _profile(f, version):
    p = SourceProfile(f["tenant"], f["source"], "p25q", version,
                      {"event.action": "evt.action", "source.ip": "evt.src"}, None, "rfc3339", "RECEIPT_ONLY", 0
                      ).to_dict()
    p.pop("tenant_id")
    assert call(f["base"], "POST", "/api/v1/soc/profiles", f["tok"]["manager"], p)[0] == 200


def _ingest(f, n, when, ip="203.0.113.7"):
    payload = json.dumps({"evt": {"action": f"act-{n}", "src": ip}}).encode()
    body = {"source_id": f["source"], "observation_id": f"p25q-{f['sfx']}-{n}", "receipt_time": when,
            "payload_b64": base64.b64encode(payload).decode()}
    status, resp, _ = call(f["base"], "POST", "/api/v1/soc/events:ingest", f["tok"]["worker"], body)
    assert status == 201, resp
    return json.loads(resp)["data"]["event"]["event_id"]


def _page(f, cursor=None):
    route = f"/api/v1/soc/events?source_id={f['source']}&limit=1" + (f"&cursor={cursor}" if cursor else "")
    status, body, _ = call(f["base"], "GET", route, f["tok"]["analyst"])
    assert status == 200, body[:300]
    data = json.loads(body)
    return [i["event_id"] for i in data["data"]["items"]], data.get("next_cursor")


def test_prb_cl_27_list_cursor_survives_a_new_revision_of_the_cursor_event(lab_env, http_app):
    f = _setup(lab_env, http_app)
    e1 = _ingest(f, 1, "2026-12-08T10:00:00Z")
    e2 = _ingest(f, 2, "2026-12-08T10:01:00Z")
    e3 = _ingest(f, 3, "2026-12-08T10:02:00Z")
    first, cursor = _page(f)
    assert first == [e1] and cursor
    _profile(f, "2")                                   # new profile version, then a re-normalised revision of e1
    assert _ingest(f, 1, "2026-12-08T11:00:00Z") == e1
    second, cursor = _page(f, cursor)
    assert second == [e2], "the page after the cursor skipped events once the cursor event was revised"
    third, _ = _page(f, cursor)
    assert third == [e3]


def test_prb_cl_27_query_states_window_filters_and_coverage(lab_env, http_app):
    f = _setup(lab_env, http_app)
    hit = _ingest(f, 1, "2026-12-08T10:00:00Z", ip="203.0.113.99")
    _ingest(f, 2, "2026-12-08T10:01:00Z", ip="203.0.113.98")
    _ingest(f, 3, "2026-12-09T10:00:00Z", ip="203.0.113.99")          # outside the window
    q = {"start": "2026-12-08T00:00:00Z", "end": "2026-12-09T00:00:00Z", "source_ids": [f["source"]],
         "filters": {"source.ip": "203.0.113.99"}, "limit": 50}
    status, body, _ = call(f["base"], "POST", "/api/v1/soc/events:query", f["tok"]["analyst"], q)
    assert status == 200, (status, body[:300])
    out = json.loads(body)
    assert [i["event_id"] for i in out["data"]["items"]] == [hit]
    assert out["data"]["searched"]["source_ids"] == [f["source"]]
    assert out["data"]["searched"]["profile_versions"] == {f["source"]: "1"}
    # No Engine H stream contract for this source: the result is partial and an empty answer is not a negative.
    assert out["data"]["coverage"]["sources"][f["source"]]["status"] == "NOT_OBSERVABLE"
    assert out["data"]["empty_result_meaning"] == "NOT_A_CLEAN_NEGATIVE_COVERAGE_INCOMPLETE"
    empty = {**q, "filters": {"source.ip": "198.51.100.200"}}
    status, body, _ = call(f["base"], "POST", "/api/v1/soc/events:query", f["tok"]["analyst"], empty)
    data = json.loads(body)
    assert status == 200 and data["data"]["items"] == [] and data["status"] == "partial"
    bad = {**q, "start": q["end"]}
    assert call(f["base"], "POST", "/api/v1/soc/events:query", f["tok"]["analyst"], bad)[0] == 400
    other = token(f["base"], "t-bravo", "auditor")
    status, body, _ = call(f["base"], "POST", "/api/v1/soc/events:query", other, q)
    assert status in (403, 404) or json.loads(body)["data"]["items"] == []
