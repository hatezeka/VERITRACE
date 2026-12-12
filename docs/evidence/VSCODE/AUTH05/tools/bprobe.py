"""AUTH-05 read-only BCBCTI contract probe (runs inside the private fixture namespace, loopback only).

    python -B bprobe.py compare REF_OPENAPI LIVE_OPENAPI CONTRACTS_MD   JSON; exit 0 only if CTI01-CTI03 match
    python -B bprobe.py collections COLLECTIONS_JSON                     print the collection IDs, one per line

The comparison covers the three routes VERITRACE's CAP-17-01 path uses (docs/integrations/BCBCTI_API_CONTRACTS.md):
CTI01 POST /api/collections/{collectionId}/objects, CTI02 GET /api/status/{id} and CTI03 GET
/api/collections/{collectionId}/manifest. For each: path and method present, parameters (name, in, required),
request media types and response codes with their media types, against the committed P03.09 capture. Every other
difference is reported as information only. Nothing is written anywhere.
"""

import hashlib
import json
import sys

ROUTES = {"CTI01": ("post", "/api/collections/{collectionId}/objects"),
          "CTI02": ("get", "/api/status/{id}"),
          "CTI03": ("get", "/api/collections/{collectionId}/manifest")}


def shape(doc, method, path):
    op = ((doc.get("paths") or {}).get(path) or {}).get(method)
    if op is None:
        return None
    return {
        "parameters": sorted([p.get("name"), p.get("in"), bool(p.get("required"))] for p in op.get("parameters") or []),
        "requestMediaTypes": sorted(((op.get("requestBody") or {}).get("content") or {}).keys()),
        "responses": {code: sorted((r.get("content") or {}).keys()) for code, r in sorted((op.get("responses") or {}).items())},
    }


def compare(ref_path, live_path, md_path):
    ref_raw, live_raw = open(ref_path, "rb").read(), open(live_path, "rb").read()
    ref, live = json.loads(ref_raw), json.loads(live_raw)
    md = open(md_path, encoding="utf-8").read()
    routes, ok = {}, True
    for cid, (method, path) in ROUTES.items():
        r, l = shape(ref, method, path), shape(live, method, path)
        in_md = f"| {cid} | `{method.upper()} {path}` |" in md
        equal = r is not None and r == l and in_md
        ok &= equal
        routes[cid] = {"method": method.upper(), "path": path, "documentedInContracts": in_md, "equal": equal,
                       "reference": r, "live": l}
    ops = lambda d: {(m, p) for p, v in (d.get("paths") or {}).items() for m in v}
    return ok, {
        "match": ok, "routes": routes,
        "referenceSha256": hashlib.sha256(ref_raw).hexdigest(), "liveSha256": hashlib.sha256(live_raw).hexdigest(),
        "identicalDocument": ref_raw == live_raw,
        "liveOpenapi": live.get("openapi"), "liveInfo": live.get("info"),
        "otherOperationsOnlyInReference": sorted(f"{m.upper()} {p}" for m, p in ops(ref) - ops(live)),
        "otherOperationsOnlyInLive": sorted(f"{m.upper()} {p}" for m, p in ops(live) - ops(ref)),
    }


def main():
    if sys.argv[1] == "compare":
        ok, doc = compare(*sys.argv[2:5])
        print(json.dumps(doc, sort_keys=True))
        return 0 if ok else 1
    if sys.argv[1] == "collections":
        doc = json.load(open(sys.argv[2]))
        for c in doc.get("collections") or []:
            print(c["id"])
        return 0
    return 64


if __name__ == "__main__":
    sys.exit(main())
