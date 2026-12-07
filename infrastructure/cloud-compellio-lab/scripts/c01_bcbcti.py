"""CLAUDE.CORE.COMPELLIO.01 BCBCTI checks on the exact locked image, integrated with the lab Registry.

New experiment identifiers (none replaces a canonical P04 experiment; none is T02 or W01):
  C01-CTI-DISC    TAXII discovery, API root and collection resources
  C01-T01X        fresh synthetic indicator: status, Registry TAR, chain commitment, artifact binding
  C01-CTI-VER     sequential version admission (newer, exact/reordered duplicate, same-version conflict, older)
                  No interruption, no concurrency. This is not the T02 experiment.
  C01-CTI-NEG     N01-N09 negative fixtures (CTI01.1 error envelope, CTI01.2 STIX validation)
  C01-CTI-STATUS  status resource for absent and malformed identifiers (CTI02.1)
  C01-CTI-PAGE    objects/manifest paging, limits, cursors and filters (CTI03.1, CTI04.1)
Synthetic data only (TEST-NET-1 addresses). Lab chain 31337 only.
"""
import json
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone

sys.path.insert(0, "/work/scripts")
import vtlab  # noqa: E402

CTI = ("bcbcti", 8080)
REG = ("registry-api", 8080)
TAXII = "application/taxii+json;version=2.1"
HDR = {"Accept": TAXII, "Content-Type": TAXII}
COLL = "1e9a75e0-0a6b-412f-a445-fb050f3523b7"  # rc.3 appsettings "Default" collection
BASE = f"/api/collections/{COLL}"


def arg(name, default=None):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else default


class Lab:
    def __init__(self):
        self.run = str(uuid.uuid4())
        self.rec = vtlab.Recorder("C01_BCBCTI_HTTP.jsonl", self.run)

    def cti(self, exp, label, method, path, body=None, headers=None):
        return vtlab.http(self.rec, label, *CTI, method, path, body, HDR if headers is None else headers, 120, exp)

    def reg(self, exp, label, method, path, body=None):
        return vtlab.http(self.rec, label, *REG, method, path, body,
                          {"Content-Type": "application/json", "Accept": "application/json"}, 120, exp)

    def height(self, label, exp):
        return vtlab.block_number(self.rec, label, exp)


def ts(base, seconds=0):
    return (base + timedelta(seconds=seconds)).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def indicator(run, label, base, offset=0, **extra):
    obj = {"type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.uuid5(uuid.UUID(run), label)}",
           "created": ts(base), "modified": ts(base, offset),
           "name": f"VERITRACE C01 synthetic indicator {label}",
           "description": "Synthetic laboratory indicator (TEST-NET-1); not threat intelligence.",
           "pattern": "[ipv4-addr:value = '192.0.2.10']", "pattern_type": "stix", "valid_from": ts(base)}
    obj.update(extra)
    return obj


def envelope(*objs):
    return json.dumps({"objects": list(objs)})


def parse(resp):
    try:
        return json.loads(resp["text"])
    except ValueError:
        return None


def wait_status(lab, exp, label, resp, seconds=120):
    body = parse(resp) or {}
    sid = body.get("id")
    if resp["status"] != 202 or not sid:
        return {"submitStatus": resp["status"], "submitBody": resp["text"][:400]}
    deadline, polls, last = time.monotonic() + seconds, 0, body
    while body.get("status") != "complete" and time.monotonic() < deadline:
        time.sleep(2)
        polls += 1
        r = lab.cti(exp, f"{label}-status-{polls}", "GET", f"/api/status/{sid}")
        body = parse(r) or {}
        last = body or {"httpStatus": r["status"], "text": r["text"][:300]}
    return {"submitStatus": 202, "statusId": sid, "polls": polls, "final": last,
            "terminal": last.get("status") == "complete"}


def registry_tars(lab, exp, label, needle):
    r = lab.reg(exp, label, "POST", "/api/v1/TAR/find", json.dumps({"n": needle}))
    return parse(r) if r["status"] == 200 else []


def tar_binding(lab, exp, label, stix_id, signer):
    """Locate the TAR versions whose payload references this STIX object and verify each on chain."""
    tars = registry_tars(lab, exp, label + "-find", stix_id) or []
    out = []
    for t in sorted(tars, key=lambda x: (x["id"], x["version"])):
        art = [o for o in t["data"].get("bundle", {}).get("objects", []) if o.get("type") == "artifact"]
        url = art[0].get("url") if art else None
        sha = (art[0].get("hashes") or {}).get("SHA-256") if art else None
        view = vtlab.chain_view(lab.rec, f"{label}-chain-{t['version']}", t["id"].split(":")[-1], t["version"], exp)
        raw = vtlab.http(lab.rec, f"{label}-raw-{t['version']}", *REG, "GET",
                         f"/api/v1/TAR/version/raw/{t['id']}:{t['version']}", None, {"Accept": "text/plain"}, 60, exp)
        artifact = None
        if url and url.startswith("http://bcbcti:8080/"):
            a = lab.cti(exp, f"{label}-artifact-{t['version']}", "GET", url[len("http://bcbcti:8080"):],
                        headers={"Accept": "*/*"})
            artifact = {"status": a["status"], "sha256": vtlab.sha(a["body"]) if a["status"] == 200 else None,
                        "matchesTarHash": a["status"] == 200 and vtlab.sha(a["body"]) == (sha or "").lower()}
        onchain = view["checksums"][t["version"] - 1]
        out.append({"tarId": t["id"], "version": t["version"], "receipt": t["receipt"],
                    "registryChecksum": t["checksum"].lower(), "onchainChecksum": onchain,
                    "registryEqualsChain": t["checksum"].lower() == (onchain or "").lower(),
                    "rawRouteHashEqualsChain": raw["status"] == 200 and "0x" + vtlab.sha(raw["body"]) == (onchain or "").lower(),
                    "ownerIsLabSigner": (view["owner"] or "").lower() == (signer or "").lower(),
                    "totalVersions": view["totalVersions"], "jsonLdContext": t["data"].get("@context"),
                    "artifactUrl": url, "artifactSha256": sha, "artifactFetch": artifact})
    return out


def disc(lab):
    exp = "C01-CTI-DISC"
    rows = {}
    for name, path in (("discovery", "/taxii2"), ("apiRoot", "/api"), ("collections", "/api/collections"),
                       ("collection", BASE), ("discoveryJsonAccept", "/taxii2")):
        r = lab.cti(exp, "disc-" + name, "GET", path,
                    headers={"Accept": "application/json"} if name == "discoveryJsonAccept" else None)
        rows[name] = {"status": r["status"], "contentType": r["headers"].get("content-type"), "body": parse(r) or r["text"][:300]}
    return {"experiment": exp, "rows": rows}


def t01x(lab, signer, base):
    exp = "C01-T01X"
    obj = indicator(lab.run, "t01x", base)
    h0 = lab.height("t01x-h0", exp)
    st = wait_status(lab, exp, "t01x", lab.cti(exp, "t01x-submit", "POST", BASE + "/objects", envelope(obj)))
    binding = tar_binding(lab, exp, "t01x", obj["id"], signer)
    get = lab.cti(exp, "t01x-get", "GET", f"{BASE}/objects/{obj['id']}/")
    got = parse(get) or {}
    served = (got.get("objects") or [None])[0]
    local_jcs = vtlab.jcs(obj)
    out = {"experiment": exp, "stixId": obj["id"], "submittedSha256": vtlab.sha(envelope(obj)),
           "localRfc8785Sha256": vtlab.sha(local_jcs), "status": st, "tarBindings": binding,
           "objectRead": {"status": get["status"], "equalsSubmitted": served == obj},
           "blocksAdvanced": lab.height("t01x-h1", exp) - h0}
    out["artifactHashEqualsLocalRfc8785"] = bool(binding) and binding[0]["artifactSha256"] == out["localRfc8785Sha256"]
    ok = (st.get("terminal") and st["final"].get("success_count") == 1 and len(binding) == 1
          and binding[0]["registryEqualsChain"] and binding[0]["ownerIsLabSigner"] and out["objectRead"]["equalsSubmitted"])
    out["result"] = "PASS" if ok else "FAIL"
    return out, obj


def ver(lab, signer, base, fresh):
    exp = "C01-CTI-VER"
    reordered = dict(reversed(list(fresh.items())))
    newer = dict(fresh, modified=ts(base, 1), description="Synthetic laboratory indicator, revision 2.")
    conflict = dict(newer, description="Synthetic changed content at the revision-2 timestamp.")
    v3 = dict(fresh, modified=ts(base, 2), description="Synthetic laboratory indicator, revision 3.")
    # Older than the current v3 (+2 s) but newer than v2 (+1 s): an out-of-order revision.
    older = dict(fresh, modified=(base + timedelta(milliseconds=1500)).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                 description="Synthetic older out-of-order content.")
    cases = [("A-exact-duplicate", fresh, "no new commitment"),
             ("B-reordered-duplicate", reordered, "no new commitment"),
             ("E-newer-v2", newer, "new TAR version 2"),
             ("C-same-version-conflict", conflict, "reject or no replacement of existing timestamp"),
             ("E-newer-v3", v3, "new TAR version 3"),
             ("D-older-version", older, "latest remains v3")]
    rows = []
    for name, obj, intended in cases:
        h0 = lab.height(f"ver-{name}-h0", exp)
        st = wait_status(lab, exp, "ver-" + name, lab.cti(exp, "ver-" + name, "POST", BASE + "/objects", envelope(obj)))
        h1 = lab.height(f"ver-{name}-h1", exp)
        latest = parse(lab.cti(exp, f"ver-{name}-latest", "GET", f"{BASE}/objects/{fresh['id']}/")) or {}
        cur = (latest.get("objects") or [{}])[0]
        rows.append({"case": name, "intended": intended, "submitStatus": st.get("submitStatus"),
                     "final": st.get("final"), "blocksAdvanced": h1 - h0,
                     "servedModified": cur.get("modified"), "servedDescription": cur.get("description")})
    versions = lab.cti(exp, "ver-versions", "GET", f"{BASE}/objects/{fresh['id']}/versions/")
    binding = tar_binding(lab, exp, "ver", fresh["id"], signer)
    return {"experiment": exp, "note": "Sequential, single-writer, no interruption; not T02.", "rows": rows,
            "versionsRoute": {"status": versions["status"], "body": parse(versions) or versions["text"][:300]},
            "tarBindings": binding,
            "observations": {
                "duplicatesCommitted": sum(r["blocksAdvanced"] for r in rows if r["case"].startswith(("A-", "B-"))),
                "conflictCommitted": next(r["blocksAdvanced"] for r in rows if r["case"].startswith("C-")),
                "olderCommitted": next(r["blocksAdvanced"] for r in rows if r["case"].startswith("D-")),
                "servedAfterOlder": rows[-1]["servedModified"], "expectedLatest": v3["modified"]}}


def neg(lab, base):
    exp = "C01-CTI-NEG"
    run = lab.run
    good = indicator(run, "neg-base", base)
    missing = indicator(run, "neg-missing-pattern", base)
    del missing["pattern"]
    absent_coll = uuid.uuid5(uuid.UUID(run), "absent-collection")
    cases = [
        ("N01-malformed-json", BASE + "/objects", '{"objects":[', TAXII),
        ("N02-invalid-envelope", BASE + "/objects", '{"objects":{"type":"indicator"}}', TAXII),
        ("N03-media", BASE + "/objects", envelope(indicator(run, "neg-media", base)), "text/plain"),
        ("N04-required-pattern", BASE + "/objects", envelope(missing), TAXII),
        ("N05-invalid-id", BASE + "/objects", envelope(dict(good, id="indicator--not-a-uuid")), TAXII),
        ("N06-invalid-timestamp", BASE + "/objects", envelope(indicator(run, "neg-ts", base, modified="invalid-timestamp")), TAXII),
        ("N07-type-mismatch", BASE + "/objects", envelope(dict(indicator(run, "neg-type", base),
                                                                id=f"report--{uuid.uuid5(uuid.UUID(run), 'neg-type')}")), TAXII),
        ("N08-unknown-type", BASE + "/objects", envelope(dict(indicator(run, "neg-unknown", base), type="veritrace-unsupported",
                                                               id=f"veritrace-unsupported--{uuid.uuid5(uuid.UUID(run), 'neg-unknown')}")), TAXII),
        ("N09-absent-collection", f"/api/collections/{absent_coll}/objects", envelope(indicator(run, "neg-absent", base)), TAXII),
        ("N10-empty-objects", BASE + "/objects", '{"objects":[]}', TAXII),
        ("N11-over-max-upload-26", BASE + "/objects",
         envelope(*[indicator(run, f"neg-bulk-{i}", base) for i in range(26)]), TAXII),
    ]
    rows = []
    for name, path, body, media in cases:
        h0 = lab.height(f"neg-{name}-h0", exp)
        r = lab.cti(exp, "neg-" + name, "POST", path, body, {"Accept": TAXII, "Content-Type": media})
        st = wait_status(lab, exp, "neg-" + name, r, 60) if r["status"] == 202 else None
        h1 = lab.height(f"neg-{name}-h1", exp)
        rows.append({"case": name, "status": r["status"], "contentType": r["headers"].get("content-type"),
                     "bodyExcerpt": r["text"][:400], "terminalStatus": st and st.get("final"),
                     "blocksAdvanced": h1 - h0})
    return {"experiment": exp, "rows": rows,
            "acceptedNegatives": [r["case"] for r in rows if r["status"] == 202 and not r["case"].startswith("N10")],
            "durableWrites": {r["case"]: r["blocksAdvanced"] for r in rows if r["blocksAdvanced"]}}


def status(lab):
    exp = "C01-CTI-STATUS"
    rows = []
    for name, sid in (("absent-valid-uuid", str(uuid.uuid4())), ("malformed", "not-a-guid"),
                      ("absent-uppercase-uuid", str(uuid.uuid4()).upper())):
        r = lab.cti(exp, "status-" + name, "GET", f"/api/status/{sid}")
        rows.append({"case": name, "status": r["status"], "contentType": r["headers"].get("content-type"),
                     "bodyExcerpt": r["text"][:400]})
    return {"experiment": exp, "rows": rows}


def page(lab):
    exp = "C01-CTI-PAGE"
    out = {"experiment": exp}

    def get(label, path):
        r = lab.cti(exp, label, "GET", path)
        b = parse(r) or {}
        items = b.get("objects") or b.get("manifest") or []
        return {"status": r["status"], "count": len(items), "more": b.get("more"), "next": b.get("next"),
                "first": r["headers"].get("x-taxii-date-added-first"), "last": r["headers"].get("x-taxii-date-added-last"),
                "ids": [(i.get("id"), i.get("modified") or i.get("version")) for i in items],
                "bodyExcerpt": None if r["status"] == 200 else r["text"][:300]}

    for res in ("objects", "manifest"):
        full = get(f"page-{res}-all", f"{BASE}/{res}/?limit=50")
        rows = {"all": full}
        for q in ("limit=1", "limit=2", "limit=0", "limit=-1", "limit=abc", "limit=51", "limit=1000",
                  "next=abc", "added_after=2999-01-01T00:00:00Z", "added_after=not-a-date",
                  "match[id]=indicator--00000000-0000-4000-8000-000000000000", "match[version]=all"):
            rows[q] = get(f"page-{res}-{q}", f"{BASE}/{res}/?{q}")
        # Boundary traversal at limit=2 using the returned last date-added as the next cutoff.
        seen, pages, cursor = [], 0, None
        while pages < 40:
            q = "limit=2" + (f"&added_after={cursor}" if cursor else "")
            p = get(f"page-{res}-walk-{pages}", f"{BASE}/{res}/?{q}")
            pages += 1
            seen.extend(p["ids"])
            if not p["more"] or not p["last"] or p["count"] == 0:
                break
            cursor = p["last"]
        rows["walk"] = {"pages": pages, "itemsSeen": len(seen), "unique": len(set(map(tuple, seen))),
                        "repeated": len(seen) - len(set(map(tuple, seen))), "expected": full["count"]}
        out[res] = rows
    return out


def objects(lab, stix_id):
    exp = "C01-CTI-OBJ"
    rows = {}
    for name, path in (("existing", f"{BASE}/objects/{stix_id}/"),
                       ("absent", f"{BASE}/objects/indicator--{uuid.uuid4()}/"),
                       ("malformed", f"{BASE}/objects/not-a-stix-id/"),
                       ("versions-absent", f"{BASE}/objects/indicator--{uuid.uuid4()}/versions/"),
                       ("version-filter", f"{BASE}/objects/{stix_id}/?match[version]=first")):
        r = lab.cti(exp, "obj-" + name, "GET", path)
        rows[name] = {"status": r["status"], "contentType": r["headers"].get("content-type"), "bodyExcerpt": r["text"][:300]}
    return {"experiment": exp, "rows": rows}


def bind(lab, signer):
    """Read-only: resolve every receipt reported in terminal TAXII statuses through the Registry and the chain.

    The main run's tar_binding() searched Registry payloads for the STIX id, which BCBCTI payloads do not
    contain (they carry an artifact URL and digest). That lookup returned no TAR; this phase corrects the
    evaluator lookup without any new submission. The original records are kept unchanged.
    """
    exp = "C01-CTI-BIND"
    res = json.load(open(vtlab.EVIDENCE + "/C01_BCBCTI_RESULTS.json", encoding="utf-8"))
    cases = [("T01X", res["T01X"]["status"]["final"])]
    cases += [("VER/" + r["case"], r["final"]) for r in res["VER"]["rows"]]
    cases += [("NEG/" + r["case"], r["terminalStatus"]) for r in res["NEG"]["rows"] if r["terminalStatus"]]
    rows = []
    for case, final in cases:
        for item in (final or {}).get("successes") or []:
            receipt = item.get("x_bcbcti_registry_receipt_id")
            r = lab.reg(exp, f"bind-{case}-receipt", "GET", f"/api/v1/TAR/tarId/{receipt}")
            tar = parse(r) if r["status"] == 200 else None
            row = {"case": case, "stixId": item.get("id"), "stixVersion": item.get("version"),
                   "receipt": receipt, "registryStatus": r["status"]}
            if tar:
                art = [o for o in tar["data"].get("bundle", {}).get("objects", []) if o.get("type") == "artifact"]
                a = art[0] if art else {}
                view = vtlab.chain_view(lab.rec, f"bind-{case}-chain", tar["id"].split(":")[-1], tar["version"], exp)
                onchain = view["checksums"][tar["version"] - 1]
                raw = vtlab.http(lab.rec, f"bind-{case}-raw", *REG, "GET",
                                 f"/api/v1/TAR/version/raw/{tar['id']}:{tar['version']}", None, {"Accept": "text/plain"}, 60, exp)
                fetch = None
                if (a.get("url") or "").startswith("http://bcbcti:8080/"):
                    f = lab.cti(exp, f"bind-{case}-artifact", "GET", a["url"][len("http://bcbcti:8080"):], headers={"Accept": "*/*"})
                    fetch = {"status": f["status"], "sha256": vtlab.sha(f["body"]) if f["status"] == 200 else None}
                row.update({"tarId": tar["id"], "tarVersion": tar["version"], "registryChecksum": tar["checksum"].lower(),
                            "onchainChecksum": onchain, "registryEqualsChain": tar["checksum"].lower() == (onchain or "").lower(),
                            "rawRouteHashEqualsChain": raw["status"] == 200 and "0x" + vtlab.sha(raw["body"]) == (onchain or "").lower(),
                            "ownerIsLabSigner": (view["owner"] or "").lower() == (signer or "").lower(),
                            "totalVersionsOnChain": view["totalVersions"], "context": tar["data"].get("@context"),
                            "type": tar["data"].get("@type"), "artifactUrl": a.get("url"), "artifactMime": a.get("mime_type"),
                            "artifactSha256": (a.get("hashes") or {}).get("SHA-256"), "artifactFetch": fetch})
            rows.append(row)
    m = lab.cti(exp, "bind-manifest", "GET", f"{BASE}/manifest/?limit=50")
    entries = (parse(m) or {}).get("objects") or []
    added = [e.get("date_added") for e in entries]
    out = {"experiment": exp, "rows": rows, "bindings": len(rows),
           "allRegistryEqualsChain": all(r.get("registryEqualsChain") for r in rows),
           "allOwnedByLabSigner": all(r.get("ownerIsLabSigner") for r in rows),
           "artifactFetchStatuses": sorted({(r.get("artifactFetch") or {}).get("status") for r in rows}, key=str),
           "manifest": {"status": m["status"], "entries": [{k: e.get(k) for k in ("id", "date_added", "version")} for e in entries],
                        "dateAddedAscending": added == sorted(added), "dateAddedDescending": added == sorted(added, reverse=True)}}
    vtlab.write_json("C01_BCBCTI_BIND.json", out)
    return out


def main():
    signer = arg("--signer")
    lab = Lab()
    if len(sys.argv) > 1 and sys.argv[1] == "bind":
        out = bind(lab, signer)
        print(json.dumps({k: v for k, v in out.items() if k != "rows"}, indent=1)[:3000])
        for r in out["rows"]:
            print(r["case"], r.get("tarVersion"), r.get("registryEqualsChain"), r.get("rawRouteHashEqualsChain"),
                  r.get("artifactSha256"), r.get("artifactFetch"), r.get("artifactUrl"))
        return
    base = datetime.now(timezone.utc).replace(microsecond=0)
    res = {"run": lab.run, "startedAt": vtlab.now(),
           "image": "ghcr.io/compellio/bcbcti@sha256:8c486b99d43bd9d27e0ee69d47a02c1eb8b9a6c72e05387f488ae5fb5d00e03d"}
    fresh = None
    steps = [("DISC", lambda: disc(lab)), ("T01X", None), ("VER", None), ("NEG", lambda: neg(lab, base)),
             ("STATUS", lambda: status(lab)), ("PAGE", lambda: page(lab)), ("OBJ", None)]
    for name, fn in steps:
        try:
            if name == "T01X":
                res[name], fresh = t01x(lab, signer, base)
            elif name == "VER":
                res[name] = ver(lab, signer, base, fresh)
            elif name == "OBJ":
                res[name] = objects(lab, fresh["id"])
            else:
                res[name] = fn()
        except Exception as exc:
            res[name] = {"result": "ERROR", "error": f"{type(exc).__name__}: {exc}"}
        vtlab.write_json("C01_BCBCTI_RESULTS.json", res)
        print(name, json.dumps(res[name])[:700], flush=True)
    res["finishedAt"] = vtlab.now()
    vtlab.write_json("C01_BCBCTI_RESULTS.json", res)


if __name__ == "__main__":
    main()
