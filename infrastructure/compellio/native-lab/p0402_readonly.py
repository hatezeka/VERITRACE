"""Reconcile the T01 result and examine its genuine anchor without submission."""

import json
import os
from pathlib import Path
import sys
import uuid

import p0401 as anchor
from build import budgeted_command
from integrated import read_state
from integrated_build import EXPLORER_PATCHED, NODE, native_environment
from lab import active_state, is_owned_running
from p0402 import EVIDENCE, PERSISTENCE_PREFIX, PRIOR, canonicalize, evidence, load, local_http, require, scope_directory
from prepare import ROOT


def tamper_controls(fixture, commitment, observed_genesis, height):
    stix = fixture["object"]
    tar = commitment["tar"]
    address = anchor.addr(tar["id"])
    selectors = load(PRIOR / "RESULTS.json")["abi"]["selectors"]
    tag = hex(height)
    known = anchor.eth_call("tamper-trusted-checksum", address, selectors, "getChecksum(uint256)", "0" * 64, tag)["result"]
    require(known == commitment["tx"]["onchainChecksum"], "T01 anchor changed before read-only controls")
    mutations = {
        "indicator-value": {"pattern": "[domain-name:value = 'alternate.invalid']"},
        "description": {"description": "Altered synthetic description."},
        "confidence": {"confidence": stix["confidence"] + 1},
        "metadata": {"labels": [*stix["labels"], "altered"]},
        "stix-identity": {"id": "indicator--" + str(uuid.uuid5(uuid.NAMESPACE_OID, stix["id"] + "-alternate"))},
        "stix-version": {"modified": stix["modified"].replace("12:00:00.000Z", "12:00:01.000Z")},
    }
    candidates = [stix, *(dict(stix, **changes) for changes in mutations.values())]
    canonical = canonicalize(*(anchor.serialize(item) for item in candidates))
    trusted_artifact = commitment["artifact"]["reportedSha256Hex"]
    controls = []
    for name, value, text in zip(["authentic", *mutations], candidates, canonical, strict=True):
        digest = anchor.sha(text)
        same_reference = (value["id"], value["modified"]) == (stix["id"], stix["modified"])
        outcome = ("INCORRECT_REFERENCE" if not same_reference else
                   "VERIFIED_INTEGRITY" if digest == trusted_artifact else "CONTENT_MISMATCH")
        controls.append({"case": name, "mutatedObject": value, "canonicalSha256": digest,
                         "digestMatchesArtifact": digest == trusted_artifact, "outcome": outcome})
    wrong_address = "0x" + anchor.sha(stix["id"] + "-absent-contract")[-40:]
    wrong_code = anchor.result("tamper-absent-contract", "eth_getCode", wrong_address, tag)
    missing = anchor.eth_call("tamper-unavailable-index", address, selectors, "getChecksum(uint256)",
                              f"{1:064x}", tag, allow_error=True)
    wrong_genesis = "0x" + anchor.sha(b"P04.02 incorrect chain fingerprint")
    wrong_checksum = "0x" + anchor.sha(b"P04.02 incorrect asserted wrapper digest")
    controls.extend([
        {"case": "tar-reference", "referencedTar": f"urn:tar:eip155.31337:{wrong_address}",
         "observedCode": wrong_code, "outcome": "INCORRECT_REFERENCE" if wrong_code == "0x" else "INDETERMINATE"},
        {"case": "referenced-checksum", "assertedChecksum": wrong_checksum, "actualCommitment": known,
         "outcome": "CHECKSUM_MISMATCH" if wrong_checksum != known else "VERIFIED_INTEGRITY"},
        {"case": "genesis-reference", "expected": wrong_genesis, "actual": observed_genesis,
         "outcome": "INCORRECT_REFERENCE" if wrong_genesis != observed_genesis else "VERIFIED_INTEGRITY"},
        {"case": "unavailable-contract-index", "index": 1, "rpc": missing,
         "outcome": "UNAVAILABLE_COMMITMENT" if "error" in missing else "INDETERMINATE"},
        {"case": "incomplete-local-proof", "missing": "trusted chain fingerprint", "outcome": "INDETERMINATE"},
    ])
    return {"verifiedChainCommitment": known, "verifiedArtifact": trusted_artifact, "atBlock": height,
            "controls": controls, "scope": "local canonical artifact and reference controls for the mined T01 TAR"}


def browser_view(tar, run):
    require(anchor.ready(anchor.resources()), "Resource floor does not permit browser validation")
    browser_paths = [
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Microsoft/Edge/Application/msedge.exe",
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Google/Chrome/Application/chrome.exe",
    ]
    browser = next((path for path in browser_paths if path.is_file()), None)
    require(browser is not None, "Previously verified browser was not found")
    receipt = tar["receipt"]
    view = {"name": "cti-receipt", "path": "/asset/" + receipt, "marker": "Untitled Asset",
            "registryUrl": "http://127.0.0.1:26060" + anchor.TAR + "/tarId/" + receipt,
            "expectedStatus": 200, "receipt": receipt, "tarId": tar["id"], "checksum": tar["checksum"],
            "version": tar["version"], "screenshot": "EXPLORER_CTI.jpg"}
    evidence("EXPLORER_PLAN.json", {"run": run, "views": [view]})
    folder = ROOT / ".cache/veritrace-p0309" / ("p0402-browser-" + run)
    folder.mkdir(exist_ok=True)
    command = [NODE, anchor.HERE / "browser-check.mjs", browser, folder / "profile",
               "http://127.0.0.1:15100/", EVIDENCE / "EXPLORER_PLAN.json", EVIDENCE]
    try:
        job = budgeted_command("p0402-browser", command, native_environment(), 30, cwd=EXPLORER_PATCHED,
                               evidence_dir=folder, accepted_exit_codes=(0, 1), pageable=True)
    except RuntimeError:
        runner_record = folder / "p0402-browser.json"
        if runner_record.is_file():
            evidence("EXPLORER_JOB.json", {k: v for k, v in load(runner_record).items() if k != "diagnostics"})
        raise
    lines = (folder / "p0402-browser.log").read_text(encoding="utf-8").splitlines()
    captured = json.loads(next(line for line in reversed(lines) if line.startswith("{")))
    captured["job"] = {k: v for k, v in job.items() if k != "diagnostics"}
    render = captured["views"][0]
    matching = [json.loads(response["body"]) for response in render["registryResponses"]
                if response["status"] == 200 and response["body"]]
    captured["fullExpectedRegistryEnvelope"] = tar in matching
    visible = render["page"]["text"]
    captured["visible"] = {"profileContext": tar["data"]["@context"] in visible,
                           "stixArtifactUrl": tar["data"]["bundle"]["objects"][0]["url"] in visible,
                           "registrationDateMissing": "Unknown date" in visible,
                           "syntheticIndicatorName": "Synthetic reserved domain" in visible}
    evidence("EXPLORER_EVIDENCE.json", captured)
    return "PASS" if captured["passed"] and captured["fullExpectedRegistryEnvelope"] else "PARTIAL"


def main():
    require(sys.argv[1:] == ["--reconcile-t01"], "Explicit --reconcile-t01 is required")
    anchor.EVIDENCE = EVIDENCE
    prior = load(EVIDENCE / "RESULTS.json")
    fixture = load(EVIDENCE / "SYNTHETIC_FIXTURES.json")[0]
    require(prior.get("commitment", {}).get("canonicalArtifactVerified"), "T01 has no independently verified TAR artifact")
    roles = prior["checkpoint"]["processes"]
    require(all(map(is_owned_running, roles.values())), "Native service identity changed after T01")
    initial = anchor.resources()
    require(anchor.ready(initial), "Resource floor failed before read-only T01 reconciliation")
    header = anchor.result("reconcile-genesis", "eth_getBlockByNumber", "0x0", False)
    height = anchor.block("reconcile-before")
    require(header["hash"] == anchor.GENESIS and height == prior["final"]["blockHeight"],
            "Native chain differs from the completed T01 observation")
    absent_id = str(uuid.uuid5(uuid.NAMESPACE_OID, prior["run"] + "-absent-collection"))
    require(absent_id != prior["checkpoint"]["taxiiCollection"], "Absent collection was not distinct")
    absent = "/api/collections/" + absent_id
    negatives = [local_http("bcbcti", "CTI08.1-nonexistent-collection", absent),
                 local_http("bcbcti", "CTI08.1-nonexistent-collection-manifest", absent + "/manifest")]
    evidence("COLLECTION_NEGATIVE.json", {"method": "GET", "expectedStatus": 404, "results": negatives,
                                         "heightBefore": height, "heightAfter": anchor.block("collection-negative-after")})
    evidence("CTI_TAMPER_CONTROLS.json", tamper_controls(fixture, prior["commitment"], header["hash"], height))
    progress = {"command": [sys.executable, "-B", *sys.argv], "beforeResources": initial, "heightBefore": height}
    try:
        progress["explorer"] = browser_view(prior["commitment"]["tar"], prior["run"])
    except (RuntimeError, OSError, ValueError, StopIteration) as error:
        progress.update(explorer="BLOCKED", explorerReason=str(error))
    native = active_state()
    bcbcti = read_state()["bcbcti"]
    storage = scope_directory(bcbcti["dataDirectory"], PERSISTENCE_PREFIX)
    native_dir = scope_directory(native["directory"], ".cache/veritrace-p0307/runs")
    index = (native_dir / "registry/TARReceipts.csv").read_bytes().splitlines()
    prior_prefix = index[:prior["checkpoint"]["registryIndexRows"]]
    progress.update(
        sameProcesses=all(map(is_owned_running, roles.values())), afterResources=anchor.resources(),
        heightAfter=anchor.block("reconcile-final"), priorIndexPreserved=anchor.sha(b"\n".join(prior_prefix)) ==
        prior["checkpoint"]["registryIndexSha256"], registryRows=len(index),
        pendingFixturePresent=(storage / "pending-operations" / (fixture["object"]["id"] + ".json")).is_file(),
        nativeChainStateBytes=(native_dir / "anvil/anvil.json").stat().st_size,
        writeIntents=sum(1 for line in (EVIDENCE / "WRITE_INTENTS.jsonl").read_text(encoding="utf-8").splitlines() if line),
    )
    require(progress["heightAfter"] == height and progress["sameProcesses"] and progress["priorIndexPreserved"] and
            progress["writeIntents"] == 1, "Unexpected mutation or process change during reconciliation")
    progress["exitCode"] = 0
    evidence("RECONCILIATION.json", progress)
    print(json.dumps(progress), flush=True)


if __name__ == "__main__":
    main()
