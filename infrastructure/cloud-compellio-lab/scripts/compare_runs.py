"""Compare the outcome metrics of two C01 evidence directories (reproducibility check).

Usage: python3 -I compare_runs.py <evidence-run1> <evidence-run2> <output.json>
"""
import json, sys
def L(d, n): return json.load(open(f"{d}/{n}"))
def summ(d):
    R, C = L(d, "C01_REGISTRY_RESULTS.json"), L(d, "C01_BCBCTI_RESULTS.json")
    B, A = L(d, "C01_BCBCTI_BIND.json"), L(d, "C01_CTI_ARTIFACT.json")
    s = {}
    s["R01.result"] = R["R01"]["result"]; s["R01.archive/readAfter"] = (R["R01"]["archiveStatus"], R["R01"]["readAfterArchiveStatus"])
    s["J17.summary"] = R["J17"]["summary"]; s["J17.result"] = R["J17"]["result"]
    s["J17.onchain=native(per fixture)"] = [r["onchainChecksum"] for r in R["J17"]["rows"]]
    s["JCS.accepted-invalid"] = R["JCS"]["acceptedInvalidRfc8785Inputs"]; s["JCS.rejected"] = R["JCS"]["rejectedInputs"]
    s["JCS.validAsJcs"] = (R["JCS"]["validInputsCommittedAsJcs"], R["JCS"]["validInputs"])
    s["R09"] = [(r["case"], r["status"], r["blocksAdvanced"]) for r in R["R09"]["rows"]]
    s["R09.limit"] = L(d, "C01_R09_LIMIT.json")["statusLine"]
    r11 = L(d, "C01_R11_DURING.json"); s["R11"] = (r11["createStatus"], r11["createContentType"], r11["createBodyFirstLine"], r11["indexedAfter"])
    s["R11.after"] = L(d, "C01_R11_AFTER.json")["recoveryCreate"]["registryEqualsChain"]
    s["R04.payload"] = [(p["status"], p["registryEqualsChain"]) for p in R["R04"]["payloads"]]
    s["R04.find"] = [(f["findStatus"], f["findResults"]) for f in R["R04"]["findSeries"]]
    s["T01X.status"] = (C["T01X"]["status"]["final"]["success_count"], C["T01X"]["objectRead"]["status"])
    s["VER"] = [(r["case"], r["submitStatus"], r["blocksAdvanced"], (r["final"] or {}).get("success_count")) for r in C["VER"]["rows"]]
    s["NEG"] = [(r["case"], r["status"], r["blocksAdvanced"]) for r in C["NEG"]["rows"]]
    s["STATUS"] = [(r["case"], r["status"]) for r in C["STATUS"]["rows"]]
    s["PAGE"] = {res: {k: (v["status"], v.get("count"), v.get("more")) if k != "walk" else (v["unique"], v["expected"]) for k, v in C["PAGE"][res].items()} for res in ("objects", "manifest")}
    s["OBJ"] = [(k, v["status"]) for k, v in C["OBJ"]["rows"].items()]
    s["BIND"] = (B["bindings"], B["allRegistryEqualsChain"], B["allOwnedByLabSigner"], B["artifactFetchStatuses"], B["manifest"]["dateAddedAscending"])
    s["ARTIFACT"] = (A["artifacts"], A["storedMatchesTarDigest"], A["storedIsRfc8785"], A["objectKeyIsBase64UrlOfDigest"])
    s["NET"] = (L(d, "C01_NET_ISOLATION.json")["egressBlocked"], L(d, "C01_NET_ISOLATION.json")["servicesReachable"])
    s["TOPO"] = (L(d, "C01_TOPOLOGY.json")["hostPublishedPortCount"], L(d, "C01_TOPOLOGY.json")["network"][0]["internal"])
    s["ENV.Prod"] = [(r["case"], r["status"], r["bodyBytes"]) for r in L(d, "C01_CTI_ENV_Production.json")["rows"]]
    s["ENV.Dev"] = [(r["case"], r["status"], r["containsStackTrace"]) for r in L(d, "C01_CTI_ENV_Development.json")["rows"]]
    s["RST"] = L(d, "C01_RESTART_RESULT.json")["result"]
    s["PORT"] = L(d, "C01_PORT_PUBLICATION.json").get("internalPublicationCreated", "n/a")
    return s
a, b = summ(sys.argv[1]), summ(sys.argv[2])
same = [k for k in a if a[k] == b[k]]; diff = [k for k in a if a[k] != b[k]]
print("identical:", len(same), "of", len(a)); 
for k in diff: print("DIFF", k, "\n  run1:", json.dumps(a[k])[:400], "\n  run2:", json.dumps(b[k])[:400])
json.dump({"metrics": len(a), "identical": same, "different": {k: {"run1": a[k], "run2": b[k]} for k in diff}}, open(sys.argv[3], "w"), indent=1)
