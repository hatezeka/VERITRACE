"""Recover the verified T01 receipt and run one authorized corrected native regression."""

import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import threading
import uuid
from urllib.parse import quote, urlsplit

import p0401 as anchor
import p0402 as cti
from integrated import STATE, ensure_port, network, read_state
from integrated_build import BCBCTI_PUBLISH, SDK, check_executable
from lab import active_state, is_owned_running, launch, loopback_bindings, runtime_environment, stop_process, wait_for
from p040201_build import CHECKS, EVIDENCE, PUBLICATION, WORK, run
from prepare import ROOT, digest, evidence_bytes, lab_path, save_json


STATE_DIR = WORK / "state"
SNAPSHOT = WORK / "snapshot-live"
BASELINE_DIR = ROOT / "docs/evidence/P04.02"
PRIOR_TAR = ROOT / "docs/evidence/P04.01"
REGISTRY_PREFIX = anchor.TAR


def load(path):
    return json.loads(evidence_bytes(path))


def state_hashes(directory):
    return {file.relative_to(directory).as_posix(): digest(lab_path(file), "sha256")
            for file in directory.rglob("*") if file.is_file()}


def gate(height):
    sample = anchor.resources()
    anchor.require(anchor.ready(sample), "The approved physical RAM or SSD floor was not met")
    original = load(EVIDENCE / "BASELINE.json")
    native = active_state()
    integrated = read_state()
    roles = dict(native["processes"], **{role: row["process"] for role, row in integrated.items()})
    anchor.require(set(roles) == set(anchor.PORTS) and all(map(is_owned_running, roles.values())),
                   "The four native lab processes are not all verified active")
    anchor.require(all(roles[role] == original["processes"][role] for role in ("anvil", "registry", "explorer")),
                   "A protected native process changed")
    bindings = loopback_bindings(native["processes"]) + network(integrated)
    chain = int(anchor.result("gate-chain-id", "eth_chainId"), 16)
    genesis = anchor.result("gate-genesis", "eth_getBlockByNumber", "0x0", False)["hash"]
    current = anchor.block("gate-height")
    pending = anchor.result("gate-pending", "eth_getBlockByNumber", "pending", False)
    anchor.require((chain, genesis, current) == (31337, anchor.GENESIS, height) and not pending["transactions"],
                   "The preserved native chain or pending transaction state differs")
    for label, path in (("registry", "/swagger/v1/swagger.json"), ("explorer", "/")):
        status, _, _ = anchor.exchange(label, "GET", path, {})
        anchor.require(status == 200, f"Protected native {label} is unavailable")
    resource = {"chainId": chain, "genesis": genesis, "height": current, "bindings": bindings,
                "resources": sample, "processes": roles}
    anchor.append("RESOURCE_CHECKPOINTS.jsonl", resource)
    return native, integrated, resource


def checked_inputs():
    tests = load(EVIDENCE / "AUTOMATED_TESTS.json")
    build = load(EVIDENCE / "BUILD.json")
    harness = load(EVIDENCE / "CHECKS_BUILD.json")
    anchor.require(tests["executed"] == tests["passed"] and tests["failed"] == 0,
                   "Isolated automated tests have not passed")
    anchor.require(build["audit"] == "PASS" and build["publishExit"] == 0
                   and digest(CHECKS / "CompatChecks.dll", "sha256") == harness["assemblySha256"]
                   and digest(CHECKS / "BCBCTI.dll", "sha256") == build["assemblySha256"]
                   and state_hashes(PUBLICATION) == build["artifacts"], "Test or publication identity changed")
    check_executable(SDK, "sdk10")
    return build


def verify_anchor(label, expected, height):
    tar = expected["tar"]
    tx = expected["tx"]
    envelope = cti.response_json(cti.local_http("registry", label + "-receipt", REGISTRY_PREFIX + "/receipt/" + tar["receipt"],
                                                accept="application/json"))
    anchor.require(envelope == tar, "Actual Registry envelope differs from the verified TAR")
    raw = cti.local_http("registry", label + "-raw",
                         f"{REGISTRY_PREFIX}/version/raw/{tar['id']}:{tar['version']}", accept="text/plain")
    anchor.require(raw["status"] == 200 and raw["responseUtf8"] == expected["wrapperUtf8"],
                   "Actual Registry historical representation changed")
    block = anchor.result(label + "-block", "eth_getBlockByNumber", hex(tx["height"]), False)
    anchor.require(block["hash"] == tx["blockHash"] and tx["hash"] in block["transactions"]
                   and anchor.block(label + "-height") == height, "Original transaction block fingerprint changed")
    selectors, creation = cti.native_code(load(PRIOR_TAR / "RESULTS.json"))
    verified = anchor.verify_tx(label, [(block["hash"], tx["hash"])], tar,
                                {"pinnedRootSha256": anchor.sha(raw["responseUtf8"])}, selectors, creation)
    anchor.require(verified == tx and verified["onchainChecksum"] == tar["checksum"].lower(),
                   "Independent TAR commitment disagrees with the previous proof")
    return verified


def verified_artifact_path(url):
    parsed = urlsplit(url)
    anchor.require(parsed.scheme == "http" and parsed.netloc == "127.0.0.1:18080" and
                   not (parsed.query or parsed.fragment) and re.fullmatch(r"/objects/[A-Za-z0-9_-]{43}\.json", parsed.path),
                   "The committed artifact is not the authorized local content-addressed URL")
    return parsed.path


def recover(original, original_proof):
    proof = load(EVIDENCE / "SNAPSHOT.json")
    before = {key: row["sha256"] for key, row in proof["files"].items()}
    anchor.require(state_hashes(SNAPSHOT) == before, "Verified BCBCTI snapshot differs")
    STATE_DIR.mkdir(exist_ok=False)
    for key in before:
        dest = lab_path(STATE_DIR / key)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(lab_path(SNAPSHOT / key), dest)
    anchor.require(state_hashes(STATE_DIR) == before, "Staged recovery copy differs from snapshot")
    tar = original_proof["tar"]
    chain = verify_anchor("original-independent", original_proof, 18)
    source = load(BASELINE_DIR / "SYNTHETIC_FIXTURES.json")[0]
    receipt = load(STATE_DIR / f"receipts/{tar['receipt']}.json")
    artifact = verified_artifact_path(original_proof["artifact"]["reference"])[1:]
    data = (STATE_DIR / artifact).read_bytes()
    canonical = cti.canonicalize(source["objectUtf8"])[0]
    anchor.require(data == canonical.encode("utf-8") and anchor.sha(data) ==
                   original_proof["artifact"]["reportedSha256Hex"] and json.loads(data) == source["object"],
                   "Canonical STIX does not match the historical artifact")
    anchor.require(receipt["journal_id"] == original["submission"]["id"] and receipt["receipt_id"] == tar["receipt"]
                   and receipt["object_id"] == source["object"]["id"]
                   and receipt["object_version"] == source["object"]["modified"]
                   and receipt["object_key"] == artifact, "Snapshot application bindings differ from original evidence")
    plan = {"Receipt": tar["receipt"], "Journal": receipt["journal_id"], "TarId": tar["id"],
            "TarVersion": tar["version"], "Checksum": chain["onchainChecksum"], "ObjectId": receipt["object_id"],
            "StixVersion": receipt["object_version"], "CompletedAt": receipt["completed_at"],
            "ObjectKey": artifact, "ArtifactHash": anchor.sha(data)}
    save_json(EVIDENCE / "RECOVERY_PLAN.json", plan)
    attempts = []
    for label, expected in (("recover-existing-receipt", "SuccessResolution"), ("repeat-recovery", "SkipResolution")):
        before_files = state_hashes(STATE_DIR)
        command = [CHECKS / "CompatChecks.dll", "recover", STATE_DIR, EVIDENCE / "RECOVERY_PLAN.json"]
        result = run(label, command, cwd=CHECKS)
        data = json.loads((EVIDENCE / (label + ".log")).read_text(encoding="utf-8").splitlines()[-1])
        after_files = state_hashes(STATE_DIR)
        anchor.require(data["outcome"] == expected and data["Reads"] == 1 and data["ReceiptId"] == tar["receipt"]
                       and data["TarId"] == tar["id"] and data["SuccessCount"] == 1,
                       f"Unexpected recovery result for {label}")
        height = anchor.block(label + "-height")
        anchor.require(height == 18 and (expected != "SkipResolution" or before_files == after_files),
                       f"Recovery changed the chain or repeated mutation: {label}")
        attempts.append({"command": result["command"], "exitCode": result["exitCode"], "result": data,
                         "height": height, "changed": sorted(k for k in before_files.keys() | after_files.keys()
                                                              if before_files.get(k) != after_files.get(k))})
    anchor.require(state_hashes(SNAPSHOT) == before and
                   len([path for path in state_hashes(STATE_DIR) if path.startswith("manifest/")]) == 1,
                   "Rollback snapshot changed or staged manifest is not unique")
    record = {"originalT01": "FAIL", "outcome": "RECOVERED", "plan": plan, "independentChainProof": chain,
              "attempts": attempts, "chainWrites": 0, "snapshotUnchanged": True}
    save_json(EVIDENCE / "RECOVERY.json", record)
    return record


def start_corrected(build):
    ensure_port(18080)
    folder = WORK / ("run-" + uuid.uuid4().hex[:10])
    folder.mkdir()
    environment = runtime_environment(folder)
    settings = {
        "DOTNET_ROOT": str(SDK.parent), "ASPNETCORE_URLS": "http://127.0.0.1:18080",
        "ASPNETCORE_ENVIRONMENT": "Production", "DOTNET_ENVIRONMENT": "Production",
        "RegistryApi__ServiceUrl": "http://127.0.0.1:26060/", "RegistryApi__Mock": "false",
        "BCBCTI__Storage__Provider": "FileSystem", "BCBCTI__Storage__FileSystem__BasePath": str(STATE_DIR),
        "BCBCTI__Storage__FileSystem__PublicBaseUrl": "http://127.0.0.1:18080/",
        "BCBCTI__Storage__FileSystem__ServeLoopbackArtifacts": "true",
        "BCBCTI__Ingestion__MaxConcurrentIngestions": "1", "BCBCTI__Ingestion__ReconciliationFrequency": "00:00:05",
    }
    environment.update(settings)
    process = launch(SDK, [PUBLICATION / build["assembly"]], PUBLICATION, environment, folder / "service.log")
    role = {"process": process, "started": anchor.at(), "runDirectory": str(folder), "dataDirectory": str(STATE_DIR),
            "configuration": settings, "assemblyOrBuildId": build["assemblySha256"],
            "compatibilityPatchSha256": build["patchSha256"]}
    roles = read_state()
    roles["bcbcti"] = role
    save_json(STATE, roles)
    try:
        wait_for(lambda: anchor.exchange("bcbcti", "GET", "/taxii2", {"Accept": cti.TAXII})[0] == 200 or None, process, timeout=24)
        network({"bcbcti": role})
    except BaseException:
        anchor.append("LIFECYCLE.jsonl", {"stage": "corrected-start-failed", "role": role})
        stop_process(process)
        raise
    anchor.append("LIFECYCLE.jsonl", {"stage": "corrected-start", "command": [str(SDK), str(PUBLICATION / build["assembly"])],
                                     "role": role, "startup": "PASS"})
    return role


def current_binding(label, collection, case, proof, expected_rows):
    fixture = case["object"]
    tar = proof["tar"]
    manifest = cti.response_json(cti.local_http("bcbcti", label + "-manifest", collection + "/manifest"))
    objects = cti.response_json(cti.local_http("bcbcti", label + "-objects", collection + "/objects"))
    direct = cti.response_json(cti.local_http("bcbcti", label + "-object",
                                             collection + "/objects/" + quote(fixture["id"], safe="-")))
    matching = [row for row in manifest["objects"] if row["id"] == fixture["id"] and row["version"] == fixture["modified"]]
    anchor.require(len(manifest["objects"]) == expected_rows and len(objects["objects"]) == expected_rows
                   and len(matching) == 1 and fixture in objects["objects"] and direct["objects"] == [fixture],
                   f"Manifest or STIX retrieval did not persist for {label}")
    item = matching[0]
    anchor.require((item[cti.RECEIPT], item[cti.TAR_ID], item[cti.TAR_VERSION]) ==
                   (tar["receipt"], tar["id"], tar["version"]), "Manifest references a different receipt or TAR")
    path = verified_artifact_path(proof["artifact"]["reference"])
    artifact = cti.local_http("bcbcti", label + "-artifact", path, accept="application/stix+json;version=2.1")
    media = artifact["responseHeaders"].get("content-type", "").replace(" ", "")
    anchor.require(artifact["status"] == 200 and media == "application/stix+json;version=2.1" and
                   artifact["responseSha256"] == proof["artifact"]["reportedSha256Hex"] and
                   artifact["responseUtf8"] == proof["artifact"]["storedUtf8"], "HTTP artifact differs from committed bytes")
    return {"manifest": item, "manifestEntries": len(manifest["objects"]), "object": direct["objects"][0],
            "artifactStatus": artifact["status"], "artifactMedia": artifact["responseHeaders"]["content-type"],
            "artifactSha256": artifact["responseSha256"], "artifactUrl": proof["artifact"]["reference"]}


def deploy_and_check():
    build = checked_inputs()
    _, integrated, initial = gate(18)
    original = load(BASELINE_DIR / "RESULTS.json")
    proof = original["commitment"]
    recovery = recover(original, proof)
    before = load(EVIDENCE / "BASELINE.json")
    role = integrated["bcbcti"]
    anchor.require(role["process"] == before["processes"]["bcbcti"], "Original BCBCTI process changed after preflight")
    save_json(EVIDENCE / "ORIGINAL_BCBCTI_ROLE.json", role)
    anchor.append("LIFECYCLE.jsonl", {"stage": "stop-original", "process": role["process"],
                                     "result": stop_process(role["process"])})
    corrected = start_corrected(build)
    collection = original["collectionPath"]
    case = load(BASELINE_DIR / "SYNTHETIC_FIXTURES.json")[0]
    binding = current_binding("recovered-live", collection, case, proof, 1)
    expected_date = recovery["plan"]["CompletedAt"]
    wire_date = re.sub(r"(\.\d{6})\dZ$", r"\1Z", expected_date)
    anchor.require(binding["manifest"]["date_added"] == wire_date,
                   "Recovery changed the expected TAXII date-added timestamp")
    discovery = {}
    for label, path in (("discovery", "/taxii2"), ("root", "/api"), ("collections", "/api/collections")):
        discovery[label] = cti.response_json(cti.local_http("bcbcti", f"corrected-{label}", path))
    status = cti.response_json(cti.local_http("bcbcti", "recovered-status", "/api/status/" + original["submission"]["id"]))
    anchor.require(status["status"] == "complete" and status["success_count"] == 1 and
                   status["successes"][0][cti.RECEIPT] == recovery["plan"]["Receipt"], "Recovered TAXII status is inconsistent")
    unknown = "/api/collections/" + str(uuid.uuid5(uuid.NAMESPACE_OID, original["run"] + "-unknown-recovery-collection"))
    errors = []
    for label, path in (("collection", unknown), ("manifest", unknown + "/manifest")):
        reply = cti.local_http("bcbcti", "corrected-absent-" + label, path)
        error = cti.response_json(reply, 404)
        anchor.require(set(error) == {"title", "http_status"} and error["http_status"] == "404" and
                       reply["responseHeaders"].get("content-type", "").replace(" ", "") == cti.TAXII,
                       "Nonexistent collection did not return a sanitized TAXII error")
        errors.append({"path": path, "httpStatus": 404, "media": reply["responseHeaders"]["content-type"], "body": error})
    anchor.require(anchor.block("recovered-live-height") == 18, "Live recovery changed the chain")
    save_json(EVIDENCE / "DEPLOYMENT.json", {"status": "PASS", "initial": initial, "active": corrected, "discovery": discovery,
              "originalStatus": status, "originalBinding": binding, "negative": errors, "height": 18})
    print(json.dumps({"recovery": "PASS", "height": 18, "artifact": binding["artifactStatus"],
                      "correctedBcbctiPid": corrected["process"]["pid"]}), flush=True)


def fresh_and_restart():
    build = checked_inputs()
    native, integrated, base = gate(18)
    originally = load(BASELINE_DIR / "RESULTS.json")
    recovery = load(EVIDENCE / "RECOVERY.json")
    deployed = load(EVIDENCE / "DEPLOYMENT.json")
    previous = integrated["bcbcti"]
    anchor.require(recovery["outcome"] == "RECOVERED" and deployed["status"] == "PASS" and
                   previous == deployed["active"] and previous["assemblyOrBuildId"] == build["assemblySha256"],
                   "The signed-off corrected native deployment changed")
    anchor.require(not list((STATE_DIR / "pending-operations").glob("*.json")), "BCBCTI has an active pending writer")
    connections = subprocess.check_output(["netstat.exe", "-ano", "-p", "tcp"], text=True, timeout=12)
    for line in connections.splitlines():
        fields = line.split()
        if len(fields) == 5 and fields[0] == "TCP" and fields[3] == "ESTABLISHED" and \
                fields[2].rsplit(":", 1)[-1] in {"26060", "28545"}:
            anchor.require(int(fields[4]) in {base["processes"]["bcbcti"]["pid"], base["processes"]["registry"]["pid"]},
                           "An unexpected local Registry or Anvil client is connected")
    fresh_id = str(uuid.uuid4())
    case = cti.fixture(fresh_id)
    case["executionId"] = "P04.02.01-T01-" + fresh_id
    intent = EVIDENCE / "FRESH_T01_RUN.json"
    anchor.require(not (EVIDENCE / "WRITE_INTENTS.jsonl").exists(), "A fresh Registry write intent already exists")
    with intent.open("x", encoding="utf-8") as item:
        item.write(json.dumps({"fixture": case, "at": anchor.at(), "base": base}, indent=2) + "\n")
    summary = {"id": case["executionId"], "canonicalExperiment": "T01", "status": "INDETERMINATE",
               "socketObservations": [], "before": 18}
    stopped = threading.Event()
    violation = threading.Event()
    samples = []

    def monitor():
        while not stopped.is_set():
            sample = anchor.resources()
            samples.append(sample)
            if not anchor.ready(sample):
                violation.set()
            stopped.wait(0.5)

    observer_stop = threading.Event()
    watchers = [
        threading.Thread(target=anchor.tcp_observation, args=(base["processes"], observer_stop, summary["socketObservations"]),
                         kwargs={"source": source, "destination": destination}, daemon=True)
        for source, destination in (("bcbcti", "registry"), ("registry", "anvil"))
    ]
    worker = threading.Thread(target=monitor, daemon=True)
    worker.start()
    for watcher in watchers:
        watcher.start()
    collection = originally["collectionPath"]
    logs = Path(previous["runDirectory"]) / "service.log"
    offset = logs.stat().st_size
    try:
        anchor.require(anchor.ready(anchor.resources()) and not violation.is_set(), "Resource floor crossed before fresh POST")
        try:
            accepted = cti.local_http("bcbcti", "fresh-T01-submit", collection + "/objects", method="POST",
                                      body=case["envelopeUtf8"])
        finally:
            observer_stop.set()
            for watcher in watchers:
                watcher.join()
            height, transactions = anchor.txs_since("fresh-T01", 18)
            summary.update(after=height, transactions=transactions)
        value = cti.response_json(accepted, 202)
        summary["submission"] = value
        entries = value.get("pendings", []) + value.get("successes", [])
        anchor.require(height == 19 and len(transactions) == len(entries) == 1
                       and entries[0]["id"] == case["object"]["id"], "Fresh T01 is missing its unique genuine transaction")
        profile = load(BASELINE_DIR / "PROFILE.json")
        native_dir = lab_path(Path(native["directory"]))
        commitment = cti.verify_anchor(entries[0], case, STATE_DIR, native_dir, profile, transactions,
                                       load(PRIOR_TAR / "RESULTS.json"))
        summary["commitment"] = commitment
        anchor.require(commitment["tar"]["id"] != recovery["plan"]["TarId"]
                       and commitment["tar"]["version"] == 1 and commitment["canonicalArtifactVerified"]
                       and commitment["artifact"]["httpStatus"] == 200 and commitment["profileActual"]["matchesPinnedSource"],
                       "Fresh T01 artifact, profile or new TAR identity was not verified")
        outcome = cti.poll(collection, value["id"], case, commitment, logs, offset, violation, summary)
        summary["outcome"] = outcome
        anchor.require(outcome == "VERIFIED" and len(summary["socketObservations"]) == 2 and not violation.is_set(),
                       f"Fresh T01 did not complete: {outcome}")
        summary["retrieval"] = current_binding("fresh-before-restart", collection, case, commitment, 2)
        summary["status"] = "PASS"
    finally:
        observer_stop.set()
        stopped.set()
        worker.join()
        summary["resourceFloorsPreserved"] = not violation.is_set()
        if violation.is_set() and summary["status"] == "PASS":
            summary["status"] = "PARTIAL"
        save_json(EVIDENCE / "FRESH_T01.json", summary)
        save_json(EVIDENCE / "FRESH_RESOURCES.json", samples)

    anchor.require(summary["status"] == "PASS", "Fresh T01 did not qualify for the restart check")
    print(json.dumps({"freshT01": summary["status"], "tar": summary["commitment"]["tar"]["id"],
                      "tx": summary["commitment"]["tx"]["hash"], "height": height}), flush=True)
    restart_verified()


def restart_verified(*, control_event=0):
    build = checked_inputs()
    _, active, _ = gate(19)
    previously = load(EVIDENCE / "DEPLOYMENT.json")
    previous = active["bcbcti"]
    summary = load(EVIDENCE / "FRESH_T01.json")
    case = load(EVIDENCE / "FRESH_T01_RUN.json")["fixture"]
    originally = load(BASELINE_DIR / "RESULTS.json")
    collection = originally["collectionPath"]
    anchor.require(summary["status"] == "PASS" and summary["id"] == case["executionId"]
                   and previous == previously["active"], "Restart requires the verified post-T01 BCBCTI instance")
    before_restart = state_hashes(STATE_DIR)
    anchor.require(not list((STATE_DIR / "pending-operations").glob("*.json")), "A live pending operation prevents controlled restart")
    try:
        result = stop_process(previous["process"], control_event=control_event)
    except RuntimeError as error:
        anchor.append("LIFECYCLE.jsonl", {"stage": "stop-corrected-failed", "process": previous["process"],
                                         "controlEvent": control_event, "result": str(error)})
        raise
    anchor.append("LIFECYCLE.jsonl", {"stage": "stop-corrected", "process": previous["process"],
                                     "controlEvent": control_event, "result": result})
    resumed = start_corrected(build)
    original_case = load(BASELINE_DIR / "SYNTHETIC_FIXTURES.json")[0]
    original_proof = originally["commitment"]
    old_binding = current_binding("restart-original", collection, original_case, original_proof, 2)
    new_binding = current_binding("restart-fresh", collection, case, summary["commitment"], 2)
    old_status = cti.response_json(cti.local_http("bcbcti", "restart-original-status", "/api/status/" + originally["submission"]["id"]))
    new_status = cti.response_json(cti.local_http("bcbcti", "restart-fresh-status", "/api/status/" + summary["submission"]["id"]))
    anchor.require(all(p["status"] == "complete" and p["success_count"] == 1 for p in (old_status, new_status)),
                   "TAXII completion did not survive restart")
    old_chain = verify_anchor("restart-original-independent", original_proof, 19)
    new_chain = verify_anchor("restart-fresh-independent", summary["commitment"], 19)
    _, _, after = gate(19)
    anchor.require(before_restart == state_hashes(STATE_DIR) and resumed["process"] != previous["process"]
                   and old_binding == (previously["originalBinding"] | {"manifestEntries": 2}),
                   "The restart changed persistent files or the historical CTI binding")
    save_json(EVIDENCE / "RESTART.json", {"status": "PASS", "before": previous, "after": resumed,
              "directOriginal": old_binding, "directFresh": new_binding, "statuses": [old_status, new_status],
              "chainProofs": [old_chain, new_chain], "resources": after, "stateIdentical": True,
              "chainHeightBefore": 19, "chainHeightAfter": 19, "chainWrites": 0})
    print('{"restart":"PASS","height":19,"manifestEntries":2}', flush=True)


if __name__ == "__main__":
    anchor.EVIDENCE = EVIDENCE
    cti.EVIDENCE = EVIDENCE
    actions = {"recover-deploy": deploy_and_check, "fresh-restart": fresh_and_restart,
               "restart-verify": lambda: restart_verified(control_event=1)}
    actions[sys.argv[1]]()
