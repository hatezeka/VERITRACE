"""Read the P04.01 TARs in the unchanged Asset Explorer build."""

import json
import os
from pathlib import Path
import sys

from build import budgeted_command
from integrated_build import EXPLORER_PATCHED, NODE, check_executable, native_environment
from lab import is_owned_running
from p0401 import EVIDENCE, GENESIS, HERE, ROOT, TAR, block, http, ready, require, resources, result, save
from prepare import evidence_bytes


def main():
    report = json.loads(evidence_bytes(EVIDENCE / "RESULTS.json"))
    require(report["status"] == "COMPLETE" and report["floorsPreserved"], "TAR experiments did not complete")
    require(all(map(is_owned_running, report["checkpoint"]["processes"].values())), "Native process identity changed")
    require(ready(resources()), "Resource floor below P04.01 threshold")
    expected_height = report["final"]["height"]
    require(block("explorer-before") == expected_height, "Native chain changed since TAR experiments")
    primary = [entry["tar"] for entry in report["writes"] if entry["fixture"].startswith("authentication-v")]
    missing = report["negative"]["missingReceipt"]
    views = []
    for label, tar, screenshot in (
        ("current", primary[-1], "EXPLORER_CURRENT.jpg"),
        ("historical", primary[0], "EXPLORER_HISTORICAL.jpg"),
    ):
        receipt = tar["receipt"]
        views.append({"name": label, "path": "/asset/" + receipt, "expectedStatus": 200,
                      "marker": tar["data"]["dc:description"]["en"], "receipt": receipt,
                      "tarId": tar["id"], "version": tar["version"], "checksum": tar["checksum"],
                      "registryUrl": "http://127.0.0.1:26060" + TAR + "/tarId/" + receipt,
                      "screenshot": screenshot})
    for label, receipt in (("invalid-identifier", "invalid"), ("nonexistent-receipt", missing)):
        views.append({"name": label, "path": "/asset/" + receipt, "expectedStatus": 404,
                      "marker": "Asset Not Found",
                      "registryUrl": "http://127.0.0.1:26060" + TAR + "/tarId/" + receipt})
    views.append({"name": "featured-assets-baseline", "path": "/", "expectedStatus": 404,
                  "marker": "No featured assets available", "registryUrl": "http://127.0.0.1:26060" + TAR + "/find"})
    save("EXPLORER_PLAN.json", {"run": report["run"], "views": views})
    check_executable(NODE, "node")
    candidates = [
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Microsoft/Edge/Application/msedge.exe",
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Google/Chrome/Application/chrome.exe",
    ]
    browser = next((candidate for candidate in candidates if candidate.is_file()), None)
    require(browser is not None, "No project-verified browser executable was found")
    folder = ROOT / ".cache/veritrace-p0309" / ("p0401-browser-" + report["run"])
    folder.mkdir(exist_ok=True)
    job = budgeted_command(
        "p0401-browser", [NODE, HERE / "browser-check.mjs", browser, folder / "profile",
                          "http://127.0.0.1:15100/", EVIDENCE / "EXPLORER_PLAN.json", EVIDENCE],
        native_environment(), 60, cwd=EXPLORER_PATCHED, evidence_dir=folder,
        accepted_exit_codes=(0, 1), pageable=True,
    )
    lines = (folder / "p0401-browser.log").read_text(encoding="utf-8").splitlines()
    payload = next((line for line in reversed(lines) if line.startswith("{")), None)
    require(payload is not None, "Browser did not emit a P04.01 result")
    evidence = json.loads(payload)
    evidence["job"] = {key: value for key, value in job.items() if key != "diagnostics"}
    save("EXPLORER_EVIDENCE.json", evidence)
    require(ready(resources()), "Resource floor below P04.01 threshold after Asset Explorer validation")
    proxies = []
    for label, receipt in (("latest", primary[-1]["receipt"]), ("historical", primary[0]["receipt"]), ("missing", missing)):
        path = TAR + "/receipt/" + receipt
        proxied = http("explorer-proxy-" + label, "GET", "/api/proxy" + path, role="explorer")
        direct = http("explorer-proxy-control-" + label, "GET", path)
        proxy_json, direct_json = (json.loads(entry["responseUtf8"]) for entry in (proxied, direct))
        trace = proxied["headers"]["traceparent"].split("-")[1]
        trace_mapped = trace in proxy_json.get("traceId", "").split("-")
        same = proxy_json == direct_json if label != "missing" else (
            proxy_json.get("title") == direct_json.get("title") and trace_mapped)
        proxies.append({"case": label, "proxyStatus": proxied["status"], "directStatus": direct["status"],
                        "matched": same, "requestTrace": proxied["headers"]["traceparent"],
                        "echoedRegistryTrace": proxy_json.get("traceId"), "traceMatched": trace_mapped})
    final_genesis = result("explorer-final-genesis", "eth_getBlockByNumber", "0x0", False)["hash"]
    last_height = block("explorer-final")
    evidence.update(proxy=proxies, heightBefore=expected_height, heightAfter=last_height,
                    finalGenesis=final_genesis, resourcesAfter=resources())
    save("EXPLORER_EVIDENCE.json", evidence)
    require(final_genesis == GENESIS and last_height == expected_height, "Native chain changed during read-only browser checks")
    print(json.dumps({"browserPassed": evidence["passed"], "views": [
        {"name": view["name"], "passed": view["passed"], "registry": [
            row["status"] for row in view["registryResponses"]
        ], "consoleErrors": len(view["consoleErrors"]), "pageErrors": len(view["pageErrors"])}
        for view in evidence["views"]
    ], "proxy": proxies, "height": last_height}), flush=True)
    return 0 if evidence["passed"] and all(row["matched"] for row in proxies) else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RuntimeError, OSError, ValueError) as error:
        print(error, file=sys.stderr)
        sys.exit(1)
