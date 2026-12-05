"""Run the first authorized BCBCTI registration against the preserved native laboratory."""

import base64
from datetime import datetime, timedelta, timezone
from http.client import HTTPException
import json
from pathlib import Path
import re
import subprocess
import sys
import threading
import time
from urllib.parse import urlsplit
import uuid

import p0401 as anchor
from integrated import network, read_state
from integrated_build import BCBCTI_PUBLISH, BCBCTI_SOURCE, NODE, check_executable
from lab import active_state, is_owned_running, loopback_bindings
from prepare import ROOT, evidence_bytes


EVIDENCE = ROOT / "docs/evidence/P04.02"
PRIOR = ROOT / "docs/evidence/P04.01"
TAXII = "application/taxii+json;version=2.1"
RECEIPT = "x_bcbcti_registry_receipt_id"
TAR_ID = "x_bcbcti_registry_tar_id"
TAR_VERSION = "x_bcbcti_registry_version_id"
PIN = "0670c345a2ebb01cdeb5ce041bb587f8a0d63871"
CHAIN_HEIGHT = 17
POLL_TIMEOUT = 48
POLL_INTERVAL = 3
PERSISTENCE_PREFIX = ".cache/veritrace-p0309/runs"


def load(path):
    return json.loads(evidence_bytes(path))


def evidence(name, data):
    anchor.save(name, data)


def append(name, data):
    anchor.append(name, data)


def require(condition, message):
    anchor.require(condition, message)


def scope_directory(path, prefix):
    result = Path(path).resolve()
    require(result.is_relative_to((ROOT / prefix).resolve()) and result.is_dir(),
            "Persistence directory is outside the dedicated native lab")
    return result


def local_http(role, label, path, *, method="GET", accept=TAXII, media=TAXII, body=None):
    require(role in {"bcbcti", "registry", "explorer"} and path.startswith("/") and not path.startswith("//"),
            "Unexpected HTTP target")
    require(method == "GET" and body is None or
            method == "POST" and role == "bcbcti" and body is not None and
            re.fullmatch(r"/api/collections/[0-9a-f-]{36}/objects", path),
            "HTTP method is outside P04.02")
    trace = f"00-{uuid.uuid4().hex}-{uuid.uuid4().hex[:16]}-01"
    headers = {"Accept": accept, "traceparent": trace}
    if body is not None:
        headers.update({"Content-Type": media, "Content-Length": str(len(body.encode("utf-8")))})
    event = {"label": label, "startedAt": anchor.at(), "method": method,
             "url": f"http://127.0.0.1:{anchor.PORTS[role]}{path}", "headers": headers, "bodyUtf8": body,
             "bodySha256": anchor.sha(body) if body is not None else None}
    if method == "POST":
        append("WRITE_INTENTS.jsonl", event)
    try:
        status, response_headers, response = anchor.exchange(
            role, method, path, headers, body, timeout=18, extra_headers={
                "x-taxii-date-added-first", "x-taxii-date-added-last",
            },
        )
        event.update(status=status, responseHeaders=response_headers, responseSha256=anchor.sha(response))
        if status >= 500:
            # Development errors can include source, on-disk paths and headers.
            raw_lines = response.splitlines()
            safe_stack = [match[1] for line in raw_lines if
                          (match := re.search(r"\bat (Compellio\.Bcbcti\.[\w.]+)\(", line))]
            event["sanitizedResponse"] = {
                "bytes": len(response.encode("utf-8")), "frames": safe_stack[:18],
                "exceptionTypes": sorted(set(re.findall(
                    r"\b(?:System\.)?(?:[A-Za-z0-9]+Exception)(?=:|\s+--->)", response))),
                "stackPresent": any(line.lstrip().startswith("at ") for line in raw_lines),
                "requestHeaderSectionPresent": any(line.strip() == "HEADERS" for line in raw_lines),
            }
            if response_headers.get("content-type", "").startswith("application/taxii+json"):
                try:
                    safe_error = json.loads(response)
                except ValueError:
                    safe_error = None
                if safe_error == {"title": "Internal error", "http_status": str(status)}:
                    event["sanitizedResponse"]["taxiiError"] = safe_error
        else:
            event["responseUtf8"] = response
    except (OSError, HTTPException) as exc:
        event["transportError"] = type(exc).__name__
        raise
    finally:
        event["finishedAt"] = anchor.at()
        append("HTTP_EVIDENCE.jsonl", event)
    return event


def response_json(event, status=200):
    require(event["status"] == status, f"{event['label']} returned HTTP {event['status']}")
    return json.loads(event["responseUtf8"])


def profile_and_checkpoint(summary, history, integrated, native):
    initial = anchor.resources()
    summary["checkpoint"] = {"resources": initial}
    require(anchor.ready(initial), "Resource floor failed at the consolidated preflight")
    processes = dict(native["processes"], **{name: service["process"] for name, service in integrated.items()})
    require(set(processes) == set(anchor.PORTS) and all(map(is_owned_running, processes.values())),
            "Existing native process identity changed")
    bindings = loopback_bindings(native["processes"]) + network(integrated)
    chain_id = int(anchor.result("preflight-chain-id", "eth_chainId"), 16)
    genesis = anchor.result("preflight-genesis", "eth_getBlockByNumber", "0x0", False)["hash"]
    height = anchor.block("preflight-height")
    prior_head = anchor.result("preflight-previous-proof-block", "eth_getBlockByNumber", hex(CHAIN_HEIGHT), False)
    summary["checkpoint"].update(chainId=chain_id, genesis=genesis, initialBlockHeight=height, bindings=bindings,
                                 processes=processes, previousProofBlockHash=prior_head["hash"] if prior_head else None)
    require(chain_id == anchor.CHAIN_ID and genesis == anchor.GENESIS, "Native chain identity differs")
    require(height == CHAIN_HEIGHT and prior_head["hash"] == history["writes"][-1]["tx"]["blockHash"] and
            history["writes"][-1]["tx"]["hash"] in prior_head["transactions"],
            "Native head differs from the preserved P04.01 checkpoint")
    pending = anchor.result("preflight-pending-block", "eth_getBlockByNumber", "pending", False)
    require(pending is not None and not pending["transactions"], "Native chain has pending transactions")
    service = integrated["bcbcti"]
    conf = service["configuration"]
    require(conf["RegistryApi__Mock"].lower() == "false" and
            conf["RegistryApi__ServiceUrl"] == "http://127.0.0.1:26060/" and
            conf["BCBCTI__Storage__Provider"] == "FileSystem" and
            conf["BCBCTI__Ingestion__MaxConcurrentIngestions"] == "1",
            "Unexpected native BCBCTI launch configuration")
    directory = scope_directory(service["dataDirectory"], PERSISTENCE_PREFIX)
    service_logs = scope_directory(service["runDirectory"], PERSISTENCE_PREFIX) / "service.log"
    require(Path(conf["BCBCTI__Storage__FileSystem__BasePath"]).resolve() == directory,
            "BCBCTI storage directory does not match its launch configuration")
    require(conf["BCBCTI__Storage__FileSystem__PublicBaseUrl"] == "http://127.0.0.1:18080/",
            "Unexpected native artifact URL origin")
    operation_count = len(list((directory / "pending-operations").glob("*.json")))
    require(operation_count == 0, "BCBCTI has pending Registry operations")
    native_dir = scope_directory(native["directory"], ".cache/veritrace-p0307/runs")
    native_state = native_dir / "anvil" / "anvil.json"
    index = native_dir / "registry" / "TARReceipts.csv"
    initial_index = index.read_bytes().splitlines()
    require(native_state.is_file() and native_state.stat().st_size > 0 and len(initial_index) == 17,
            "Existing native persistence differs from P04.01")
    summary["checkpoint"].update(pendingTransactions=len(pending["transactions"]), pendingBcbctiOperations=operation_count,
                                 chainStateBytes=native_state.stat().st_size, registryIndexRows=len(initial_index),
                                 registryIndexSha256=anchor.sha(b"\n".join(initial_index)))
    discovery = response_json(local_http("bcbcti", "profile-discovery", "/taxii2"))
    root = response_json(local_http("bcbcti", "profile-root", "/api"))
    listed = response_json(local_http("bcbcti", "profile-collections", "/api/collections"))["collections"]
    require(len(listed) == 1 and listed[0]["can_read"] and listed[0]["can_write"] and "/api/" in discovery["api_roots"],
            "TAXII discovery or collection permissions differ")
    collection = str(uuid.UUID(listed[0]["id"]))
    collection_path = "/api/collections/" + collection
    require(response_json(local_http("bcbcti", "profile-collection", collection_path))["id"] == collection,
            "Advertised TAXII collection is unavailable")
    manifest = response_json(local_http("bcbcti", "profile-initial-manifest", collection_path + "/manifest"))
    require(not manifest.get("objects"), "The reserved TAXII collection already has manifest entries")
    services = {}
    for role, path, accept, reference in [
        ("bcbcti", "/openapi/v1.json", "application/json", ROOT / "docs/evidence/P03.09/BCBCTI_OPENAPI.json"),
        ("registry", "/swagger/v1/swagger.json", "application/json", ROOT / "docs/evidence/P03.08/NATIVE_OPENAPI.json"),
        ("explorer", "/", "text/html", None),
    ]:
        status, _, response = anchor.exchange(role, "GET", path, {"Accept": accept})
        observed_sha = anchor.sha(response)
        require(status == 200 and (reference is None or observed_sha == anchor.sha(reference.read_bytes())),
                f"Runtime identity changed for {role}")
        services[role] = {"httpStatus": status, "bodySha256": observed_sha}
    tcp = subprocess.check_output(["netstat.exe", "-ano", "-p", "tcp"], text=True, timeout=15)
    established = []
    for line in tcp.splitlines():
        fields = line.split()
        if len(fields) == 5 and fields[0] == "TCP" and fields[3] == "ESTABLISHED":
            port = fields[2].rsplit(":", 1)[-1]
            if port in {str(anchor.PORTS["registry"]), str(anchor.PORTS["anvil"])}:
                require(int(fields[4]) in {item["pid"] for item in processes.values()},
                        "An unapproved native Registry or Anvil client is connected")
                established.append({"peer": fields[2], "pid": int(fields[4])})
    checkpoint = summary["checkpoint"]
    checkpoint.update(services=services, taxiiCollection=collection, establishedApplicationClients=established,
                      beforeWriteResources=anchor.resources())
    evidence("RUNTIME_CHECKPOINT.json", checkpoint)
    require(anchor.ready(checkpoint["beforeWriteResources"]), "Resource floor failed before T01")
    profile_file = BCBCTI_SOURCE / "Services/RegistryApi/Profiles/StixBundleProfileV1.cs"
    profile = profile_file.read_text(encoding="utf-8")
    values = dict(re.findall(r'public const string (ProfileId|Type) = "([^"]+)"', profile))
    require(set(values) == {"ProfileId", "Type"}, "Pinned BCBCTI profile constants are missing")
    assembly = BCBCTI_PUBLISH / "BCBCTI.dll"
    require(anchor.sha(assembly.read_bytes()) == service["assemblyOrBuildId"] ==
            "0e4738751ca9fd89beccecb6a473279572f1c5af394c95c7e3a91806b50a144d",
            "BCBCTI assembly SHA-256 changed")
    def configured_time(settings_file, field):
        text = (BCBCTI_PUBLISH / settings_file).read_text(encoding="utf-8")
        values = re.findall(rf'(?m)^\s*"{field}":\s*"([^"]+)"', text)
        require(len(values) == 1, f"Expected one configured {field} in {settings_file}")
        return values[0]

    profile_evidence = {
        "bcbctiCommit": PIN, "assemblySha256": service["assemblyOrBuildId"],
        "profileSourceSha256": anchor.sha(profile_file.read_bytes()), "profileSource": values,
        "designExampleType": "StixBundle", "discovery": discovery, "root": root, "collection": listed[0],
        "configuration": {"registry": conf["RegistryApi__ServiceUrl"], "mock": False,
                          "provider": "FileSystem", "publicArtifactOrigin": conf["BCBCTI__Storage__FileSystem__PublicBaseUrl"],
                          "maxConcurrentIngestions": 1,
                          "reconciliationFrequency": configured_time("appsettings.Development.json", "ReconciliationFrequency"),
                          "pendingOperationTimeout": configured_time("appsettings.json", "PendingOperationTimeout")},
        "wireSource": "docs/evidence/P03.09/BCBCTI_OPENAPI.json",
    }
    evidence("PROFILE.json", profile_evidence)
    return checkpoint, profile_evidence, collection_path, directory, service_logs, native_dir, initial_index


def fixture(run):
    day = datetime.now(timezone.utc) - timedelta(days=1)
    stamp = day.replace(hour=12, minute=0, second=0, microsecond=0).isoformat().replace("+00:00", ".000Z")
    stix = {"type": "indicator", "spec_version": "2.1", "id": "indicator--" + run,
            "created": stamp, "modified": stamp, "name": "Synthetic reserved domain",
            "description": "Synthetic laboratory indicator for the reserved .invalid namespace.",
            "pattern": "[domain-name:value = 'example.invalid']", "pattern_type": "stix",
            "valid_from": stamp, "confidence": 42, "labels": ["laboratory"]}
    original = json.dumps(stix, ensure_ascii=False, indent=2)
    return {"experiment": "T01", "object": stix, "objectUtf8": original, "objectSha256": anchor.sha(original),
            "envelopeUtf8": '{"objects":[' + original + ']}', "canonicalMethod": "p0401-jcs.mjs"}


def canonicalize(*representations):
    for text in representations:
        anchor.parse_i_json(text)
    command = [str(NODE), str(anchor.HERE / "p0401-jcs.mjs")]
    parsed = subprocess.run(command, input=anchor.serialize(representations).encode(), capture_output=True, timeout=15)
    require(parsed.returncode == 0, "Independent RFC 8785 comparator failed")
    append("COMMANDS.jsonl", {"command": command, "exitCode": parsed.returncode})
    return json.loads(parsed.stdout)["canonical"]


def native_code(history):
    definition = anchor.SOURCE / "Contracts/ContractDefinition/DCAPv2Definition.cs"
    require(anchor.sha(definition.read_bytes()) ==
            history["pinnedSources"]["Contracts/ContractDefinition/DCAPv2Definition.cs"],
            "Registry ABI differs from P04.01")
    creation = re.search(r'BYTECODE = "([0-9a-f]+)"', definition.read_text("utf-8"))[1]
    return history["abi"]["selectors"], creation


def read_logs(path, after, stix_id, receipt):
    with path.open("rb") as source:
        source.seek(after)
        extracted = source.read(96 * 1024).decode("utf-8", errors="replace")
    marker = "Error reconciling pending operation " + "pending-operations/" + stix_id + ".json"
    error = marker in extracted
    stack = {}
    if error:
        for term in ("ManifestRepository.PutManifestEntry", "FileSystemObjectStore.PutObjectAsync",
                     "System.IO.IOException", "System.NotSupportedException", "Illegal characters",
                     "The filename, directory name, or volume label syntax is incorrect", "The given path's format is not supported"):
            if term.lower() in extracted.lower():
                stack[term] = True
    timestamp_key = re.search(r"manifest[\\/]\d{4}[\\/]\d{2}[\\/]\d{2}[\\/]"
                              r"(\d{4}-\d\d-\d\dT[\d:.]+Z--[0-9a-f-]+\.json)", extracted, re.I)
    return {"bytesScanned": len(extracted.encode()), "sawIngest": f"Ingesting object {stix_id}" in extracted,
            "sawReconcileReceipt": bool(receipt and f"Reconciling receipt {receipt}" in extracted),
            "sawReconciliationErrorForFixture": error, "errorSignatures": stack,
            "manifestFilename": timestamp_key[1] if timestamp_key else None}


def verify_anchor(status_item, synthetic, store, native_dir, profile, transactions, history, *, label="T01"):
    receipt = str(uuid.UUID(status_item[RECEIPT]))
    base = anchor.TAR
    tar = response_json(local_http("registry", label + "-Registry-receipt", base + "/receipt/" + receipt,
                                   accept="application/json"))
    tar_id = tar["id"]
    version = tar["version"]
    require(tar["receipt"] == receipt and type(version) is int and version >= 1,
            "Registry TAR identity is inconsistent")
    raw = local_http("registry", label + "-Registry-raw", f"{base}/version/raw/{tar_id}:{version}", accept="text/plain")
    require(raw["status"] == 200, "Registry historical commitment representation is unavailable")
    wrapper_text = raw["responseUtf8"]
    stored = (native_dir / "registry" / (receipt + ".json")).read_bytes()
    require(stored == wrapper_text.encode() and tar["data"] == json.loads(wrapper_text),
            "Registry wrapper representation differs between read paths")
    selectors, creation = native_code(history)
    tx = anchor.verify_tx(label, transactions, tar, {"pinnedRootSha256": anchor.sha(wrapper_text)}, selectors, creation)
    require(tx["eventIndex"] == version - 1 and tar["checksum"].lower() == tx["onchainChecksum"],
            "Registry version or checksum differs from the independently verified commitment")
    data = tar["data"]
    objects = data["bundle"]["objects"]
    require(len(objects) == 1 and data["bundle"]["type"] == "bundle" and objects[0]["type"] == "artifact",
            "Observed wrapper does not contain exactly one STIX artifact")
    artifact = objects[0]
    url = urlsplit(artifact["url"])
    require(url.scheme == "http" and url.netloc == "127.0.0.1:18080" and not (url.query or url.fragment)
            and re.fullmatch(r"/objects/[A-Za-z0-9_-]{43}\.json", url.path), "Artifact reference is outside the local scope")
    filename = (store / url.path[1:]).resolve()
    require(filename.is_relative_to(store) and filename.is_file(), "Local artifact storage could not be resolved")
    bytes_stix = filename.read_bytes()
    artifact_digest = artifact["hashes"]["SHA-256"]
    digits = (bytes.fromhex(artifact_digest) if re.fullmatch(r"[0-9a-fA-F]{64}", artifact_digest)
              else base64.b64decode(artifact_digest, validate=True))
    require(len(digits) == 32, "Artifact SHA-256 is not 32 bytes")
    canonical, wrapper_jcs = canonicalize(synthetic["objectUtf8"], wrapper_text)
    disk_hash, canonical_hash = anchor.sha(bytes_stix), anchor.sha(canonical)
    witness = local_http("bcbcti", label + "-artifact-URL", url.path, accept="application/stix+json;version=2.1")
    object_key_hash = base64.urlsafe_b64decode(filename.stem + "=").hex()
    result = {
        "statusReceipt": receipt, "tar": tar, "tx": tx, "wrapperUtf8": wrapper_text,
        "profileActual": {"context": data["@context"], "type": data["@type"], "version": data["version"],
                          "matchesPinnedSource": data["@context"] == profile["profileSource"]["ProfileId"] and
                          data["@type"] == profile["profileSource"]["Type"] and data["version"] == "2.1"},
        "artifact": {"reference": artifact["url"], "httpStatus": witness["status"], "storedUtf8": bytes_stix.decode(),
                     "httpMedia": witness["responseHeaders"].get("content-type"),
                     "httpSha256": witness.get("responseSha256"),
                     "reportedSha256Encoding": "hex" if len(artifact_digest) == 64 else "base64",
                     "reportedSha256Hex": digits.hex(), "contentAddressSha256Hex": object_key_hash},
        "checksums": {"originalStixInputSha256": synthetic["objectSha256"], "stixJcsSha256": canonical_hash,
                      "stixJcsUtf8": canonical, "storedStixSha256": disk_hash, "tarWrapperJcsSha256": anchor.sha(wrapper_jcs),
                      "registryRootSha256": anchor.sha(wrapper_text), "onchainChecksum": tx["onchainChecksum"]},
    }
    result["canonicalArtifactVerified"] = (digits.hex() == object_key_hash == disk_hash == canonical_hash
                                            and bytes_stix == canonical.encode()
                                            and json.loads(bytes_stix) == synthetic["object"])
    return result


def poll(collection, status_id, synthetic, commitment, service_logs, start_log, stop_resource, summary):
    deadline = time.monotonic() + POLL_TIMEOUT
    identity = synthetic["object"]["id"]
    history = []
    summary["poll"] = {"statusId": status_id, "deadlineSeconds": POLL_TIMEOUT,
                       "intervalSeconds": POLL_INTERVAL, "observations": history}
    for attempt in range(1, 1 + POLL_TIMEOUT // POLL_INTERVAL):
        require(not stop_resource.is_set(), "Resource floor fell during T01 observation")
        row = local_http("bcbcti", f"T01-status-{attempt}", "/api/status/" + status_id)
        value = response_json(row)
        require(value["id"] == status_id and value["total_count"] == 1, "TAXII status identity or total differs")
        history.append(value)
        require(value["success_count"] + value["failure_count"] + value["pending_count"] == 1,
                "TAXII status counts do not reconcile")
        if value["status"] == "complete":
            summary["poll"]["terminal"] = value
            summary["manifest"] = response_json(local_http("bcbcti", f"T01-manifest-terminal-{attempt}", collection + "/manifest"))
            summary["objects"] = response_json(local_http("bcbcti", f"T01-objects-terminal-{attempt}", collection + "/objects"))
            successes = value.get("successes", [])
            if value["failure_count"]:
                return "TERMINAL_PROCESSING_FAILURE"
            require(len(successes) == 1 and successes[0]["id"] == identity and
                    successes[0]["version"] == synthetic["object"]["modified"] and
                    successes[0][RECEIPT] == commitment["statusReceipt"],
                    "Terminal status does not bind the submitted identity, version and receipt")
            matching = [item for item in summary["manifest"].get("objects", []) if
                        item["id"] == identity and item["version"] == synthetic["object"]["modified"]]
            combined = [item for item in summary["objects"].get("objects", []) if item == synthetic["object"]]
            if len(matching) == 1 and len(combined) == 1:
                binding = matching[0]
                if (binding[RECEIPT], binding[TAR_ID], binding[TAR_VERSION]) == (
                        commitment["statusReceipt"], commitment["tar"]["id"], commitment["tar"]["version"]):
                    summary["binding"] = binding
                    return "VERIFIED"
                return "MANIFEST_BINDING_MISMATCH"
            logs = read_logs(service_logs, start_log, identity, commitment["statusReceipt"])
            summary["bcbctiLog"] = logs
            if logs["sawReconciliationErrorForFixture"] and logs["errorSignatures"]:
                return "COMPLETED_STATUS_WITH_RECONCILIATION_ERROR"
        else:
            require(value["status"] == "pending", "Unrecognized TAXII status state")
        if time.monotonic() >= deadline:
            break
        time.sleep(min(POLL_INTERVAL, max(0, deadline - time.monotonic())))
    return "TIMED_OUT_WITHOUT_VERIFIED_MANIFEST"


def main():
    require(sys.argv[1:] == ["--authorized-t01"], "Explicit --authorized-t01 is required")
    anchor.EVIDENCE = EVIDENCE
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    run = str(uuid.uuid4())
    with (EVIDENCE / "RUN.json").open("x", encoding="utf-8") as record:
        record.write(json.dumps({"run": run, "startedAt": anchor.at(), "command": [sys.executable, "-B", *sys.argv],
                                 "scope": "P04.02 T01", "automaticallyRetryWrites": False}, indent=2) + "\n")
    summary = {"run": run, "T01": "NOT_VERIFIED", "socketObservations": []}
    past = load(PRIOR / "RESULTS.json")
    integrated, native = read_state(), active_state()
    checkpoint = None
    stop_monitor = threading.Event()
    floor_violation = threading.Event()
    samples = []
    observers = []
    stop_observation = threading.Event()

    def watch():
        while not stop_monitor.is_set():
            sample = anchor.resources()
            samples.append(sample)
            if not anchor.ready(sample):
                floor_violation.set()
            stop_monitor.wait(0.5)

    monitor = threading.Thread(target=watch, daemon=True)
    try:
        check_executable(NODE, "node")
        checkpoint, profile, collection, store, logs, native_dir, old_index = profile_and_checkpoint(
            summary, past, integrated, native)
        synthetic = fixture(run)
        evidence("SYNTHETIC_FIXTURES.json", [synthetic])
        roles = checkpoint["processes"]
        log_offset = logs.stat().st_size
        summary.update(collectionPath=collection, logStartOffset=log_offset, initialBlockHeight=checkpoint["initialBlockHeight"])
        for from_role, to_role in (("bcbcti", "registry"), ("registry", "anvil")):
            thread = threading.Thread(target=anchor.tcp_observation,
                                      args=(roles, stop_observation, summary["socketObservations"]),
                                      kwargs={"source": from_role, "destination": to_role}, daemon=True)
            observers.append(thread)
            thread.start()
        monitor.start()
        require(anchor.ready(anchor.resources()) and not floor_violation.is_set(), "Resource floor failed before T01 POST")
        print("T01 submitting one synthetic STIX indicator to the native TAXII collection", flush=True)
        summary["T01"] = "SUBMITTING"
        before = checkpoint["initialBlockHeight"]
        try:
            accepted = local_http("bcbcti", "T01-submit", collection + "/objects",
                                  method="POST", body=synthetic["envelopeUtf8"])
        finally:
            stop_observation.set()
            for thread in observers:
                thread.join()
            after, transactions = anchor.txs_since("T01-submit", before)
            summary.update(heightAfterSubmit=after, transactions=transactions)
        summary["submission"] = {"httpStatus": accepted["status"], "traceparent": accepted["headers"]["traceparent"]}
        value = response_json(accepted, status=202)
        status_id = str(uuid.UUID(value["id"]))
        summary["submission"].update(id=status_id, initialStatus=value)
        require(value["total_count"] == 1 and len(transactions) == 1, "T01 has no unique initial Registry commitment")
        entries = value.get("pendings", []) + value.get("successes", [])
        require(len(entries) == 1 and entries[0]["id"] == synthetic["object"]["id"]
                and entries[0]["version"] == synthetic["object"]["modified"] and entries[0].get(RECEIPT),
                "TAXII acceptance has no unambiguous STIX and Registry receipt binding")
        commitment = verify_anchor(entries[0], synthetic, store, native_dir, profile, transactions, past)
        summary["commitment"] = commitment
        evidence("RESULTS.json", summary)
        print(f"T01 HTTP 202, status {status_id}, verified local transaction in block {after}", flush=True)
        outcome = poll(collection, status_id, synthetic, commitment, logs, log_offset, floor_violation, summary)
        summary["T01"] = "PASS" if (outcome == "VERIFIED" and commitment["canonicalArtifactVerified"] and
                                    commitment["profileActual"]["matchesPinnedSource"] and
                                    len(summary["socketObservations"]) == 2) else "FAIL"
        summary["classification"] = outcome
        summary["bcbctiLog"] = read_logs(logs, log_offset, synthetic["object"]["id"], commitment["statusReceipt"])
        new_index = (native_dir / "registry/TARReceipts.csv").read_bytes().splitlines()
        summary["persistence"] = {"priorRegistryIndexRowsUnchanged": new_index[:len(old_index)] == old_index,
                                  "registryIndexRows": len(new_index),
                                  "nativeChainStateFilePresent": (native_dir / "anvil/anvil.json").is_file(),
                                  "pendingBcbctiFixturePresent": (store / "pending-operations" /
                                                                 (synthetic["object"]["id"] + ".json")).is_file()}
    except (RuntimeError, KeyError, OSError, HTTPException, ValueError) as exc:
        summary["reason"] = f"{type(exc).__name__}: {exc}"
        summary["T01"] = "INDETERMINATE" if (EVIDENCE / "WRITE_INTENTS.jsonl").exists() else "BLOCKED"
        print(summary["reason"], file=sys.stderr, flush=True)
    finally:
        stop_observation.set()
        stop_monitor.set()
        if monitor.ident is not None:
            monitor.join()
        if checkpoint:
            summary["final"] = {"blockHeight": anchor.block("T01-final-height"),
                                "genesis": anchor.result("T01-final-genesis", "eth_getBlockByNumber", "0x0", False)["hash"],
                                "sameProcesses": all(map(is_owned_running, checkpoint["processes"].values())),
                                "resources": anchor.resources()}
        summary.update(finishedAt=anchor.at(), floorsPreserved=not floor_violation.is_set())
        evidence("RESOURCE_MONITOR.json", samples)
        evidence("RESULTS.json", summary)
    print(json.dumps({"T01": summary["T01"], "classification": summary.get("classification"),
                      "height": summary.get("final", {}).get("blockHeight")}), flush=True)
    return 0 if summary["T01"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
