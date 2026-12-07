"""C01-CTI-ENV: error wire behaviour of the same BCBCTI image under the running ASPNETCORE environment.

Non-writing probes only (each case fails before ingestion). Usage: c01_cti_envmode.py <label>
"""
import json
import sys
import uuid

sys.path.insert(0, "/work/scripts")
import vtlab  # noqa: E402

label = sys.argv[1]
rec = vtlab.Recorder(f"C01_CTI_ENV_{label}_HTTP.jsonl")
H = {"Accept": "application/taxii+json;version=2.1", "Content-Type": "application/taxii+json;version=2.1"}
C = "/api/collections/1e9a75e0-0a6b-412f-a445-fb050f3523b7"
bad_ts = json.dumps({"objects": [{"type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.uuid4()}",
                                  "created": "2026-12-07T00:00:00.000Z", "modified": "invalid-timestamp",
                                  "pattern": "[ipv4-addr:value = '192.0.2.10']", "pattern_type": "stix",
                                  "valid_from": "2026-12-07T00:00:00.000Z"}]})
cases = [("status-absent-uuid", "GET", f"/api/status/{uuid.uuid4()}", None),
         ("absent-collection-read", "GET", f"/api/collections/{uuid.uuid4()}/objects/", None),
         ("unsupported-match-filter", "GET", f"{C}/objects/?match[id]=indicator--{uuid.uuid4()}", None),
         ("object-get-unimplemented", "GET", f"{C}/objects/indicator--{uuid.uuid4()}/", None),
         ("negative-limit", "GET", f"{C}/objects/?limit=-1", None),
         ("invalid-timestamp-submit", "POST", f"{C}/objects/", bad_ts)]
h0 = vtlab.block_number(rec, "env-h0", "C01-CTI-ENV")
rows = []
for name, method, path, body in cases:
    r = vtlab.http(rec, name, "bcbcti", 8080, method, path, body, H, 60, "C01-CTI-ENV")
    rows.append({"case": name, "status": r["status"], "contentType": r["headers"].get("content-type"),
                 "bodyBytes": len(r["body"]), "containsStackTrace": " at Compellio." in r["text"] or "   at " in r["text"],
                 "bodyFirstLine": r["text"].strip().splitlines()[0][:200] if r["text"].strip() else ""})
out = {"experiment": "C01-CTI-ENV", "environment": label, "rows": rows,
       "blocksAdvanced": vtlab.block_number(rec, "env-h1", "C01-CTI-ENV") - h0}
vtlab.write_json(f"C01_CTI_ENV_{label}.json", out)
print(json.dumps(out, indent=1))
