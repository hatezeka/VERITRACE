"""C01-RST: same-state restart readiness (AC-P03-30 support). Phases: before | after.

Captures chain head, Registry index digest, a historical raw read, the BCBCTI manifest and a
terminal TAXII status, then compares them after `lab.sh down` + `lab.sh up` + `lab.sh integrated`
(containers recreated, named volumes kept). Read-only: no submissions.
"""
import json
import sys

sys.path.insert(0, "/work/scripts")
import vtlab  # noqa: E402

rec = vtlab.Recorder("C01_RESTART_HTTP.jsonl")
exp = "C01-RST"
TAXII = {"Accept": "application/taxii+json;version=2.1"}
reg_res = json.load(open(vtlab.EVIDENCE + "/C01_REGISTRY_RESULTS.json"))
cti_res = json.load(open(vtlab.EVIDENCE + "/C01_BCBCTI_RESULTS.json"))
tar = reg_res["R01"]["v1"]
status_id = cti_res["T01X"]["status"]["statusId"]


def snap():
    h = vtlab.block_number(rec, "rst-height", exp)
    blk = vtlab.rpc(rec, "rst-block", "eth_getBlockByNumber", [hex(h), False], exp)["result"]
    allt = vtlab.http(rec, "rst-registry-all", "registry-api", 8080, "POST", "/api/v1/TAR/find", '{"a":"\\""}',
                      {"Content-Type": "application/json", "Accept": "application/json"}, 120, exp)
    rows = sorted((t["id"], t["version"], t["checksum"].lower(), t["receipt"]) for t in json.loads(allt["text"]))
    raw = vtlab.http(rec, "rst-historical-raw", "registry-api", 8080, "GET",
                     f"/api/v1/TAR/version/raw/{tar['tarId']}:1", None, {"Accept": "text/plain"}, 60, exp)
    man = vtlab.http(rec, "rst-manifest", "bcbcti", 8080, "GET",
                     "/api/collections/1e9a75e0-0a6b-412f-a445-fb050f3523b7/manifest/?limit=50", None, TAXII, 60, exp)
    st = vtlab.http(rec, "rst-status", "bcbcti", 8080, "GET", f"/api/status/{status_id}", None, TAXII, 60, exp)
    entries = sorted((e["id"], e["version"], e["date_added"]) for e in json.loads(man["text"]).get("objects", []))
    return {"height": h, "blockHash": blk["hash"], "stateRoot": blk["stateRoot"],
            "registryTars": len(rows), "registryIndexDigest": vtlab.sha(json.dumps(rows)),
            "historicalRawStatus": raw["status"], "historicalRawSha256": vtlab.sha(raw["body"]),
            "historicalRawMatchesCommitment": "0x" + vtlab.sha(raw["body"]) == tar["onchainChecksum"].lower(),
            "manifestEntries": len(entries), "manifestDigest": vtlab.sha(json.dumps(entries)),
            "statusHttp": st["status"], "statusBodySha256": vtlab.sha(st["body"])}


phase = sys.argv[1]
if phase == "before":
    vtlab.write_json("C01_RESTART_BEFORE.json", snap())
else:
    before = json.load(open(vtlab.EVIDENCE + "/C01_RESTART_BEFORE.json"))
    after = snap()
    same = {k: before[k] == after[k] for k in before}
    out = {"experiment": exp, "before": before, "after": after, "unchanged": same,
           "result": "PASS" if all(same.values()) and after["historicalRawMatchesCommitment"] else "FAIL"}
    vtlab.write_json("C01_RESTART_RESULT.json", out)
    print(json.dumps(out, indent=1))
