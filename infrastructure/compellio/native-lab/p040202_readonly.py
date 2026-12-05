"""Read back the P04.02.02 commitments and check the live read contracts."""

from collections import Counter
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from urllib.parse import urlencode, urlsplit
import uuid

import p0401 as anchor
import p0402 as cti
import p040201_live as prior
from build import budgeted_command
from integrated_build import EXPLORER_PATCHED, NODE, native_environment, open_source
from p040202 import (ARTIFACT_MEDIA, EARLIER, EVIDENCE, checkpoint, document, load,
                     original_records, read, registry_files, require, taxii, use_evidence)
from prepare import ROOT, lab_path


ARTIFACT_CONTROLS = {"malformedDigest": "/objects/invalid-digest.json",
                     "absentDigest": "/objects/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.json"}


def completed_records(run, plans, earlier):
    result = {name: (case, result["commitment"]) for name, (case, result) in earlier.items()}
    for row in run["cases"]:
        for proof in row.get("proofs", []):
            fixture = next(case for case in plans[row["case"]]["fixtures"]
                           if anchor.sha(case["objectUtf8"]) == proof["checksums"]["originalStixInputSha256"])
            result[row["case"]] = fixture, proof
    return result


def verify_history(collection, records, manifest, objects, tag, selectors):
    output = {}
    for label, (fixture, proof) in records.items():
        obj = fixture["object"]
        tar, artifact = proof["tar"], proof["artifact"]
        key = f"{tar['id']}:{tar['version']}"
        tar_envelope = read(label + "-history-envelope", f"{anchor.TAR}/version/{key}", role="registry",
                            accept="application/json")
        raw = read(label + "-history-raw", f"{anchor.TAR}/version/raw/{key}", role="registry", accept="text/plain")
        witness = read(label + "-history-artifact", prior.verified_artifact_path(artifact["reference"]),
                       accept=ARTIFACT_MEDIA)
        address = anchor.addr(tar["id"])
        index = tar["version"] - 1
        index_word = f"{index:064x}"
        actual_commitment = anchor.eth_call(label + "-historical-commitment", address, selectors,
                                            "getChecksum(uint256)", index_word, tag)["result"]
        exists = anchor.eth_call(label + "-historical-exists", address, selectors,
                                 "hasVersion(uint256)", index_word, tag)["result"]
        rows = [item for item in manifest if item[cti.RECEIPT] == tar["receipt"]]
        bindings = len(rows) == 1 and (rows[0]["id"], rows[0]["version"], rows[0][cti.TAR_ID],
                                      rows[0][cti.TAR_VERSION]) == (obj["id"], obj["modified"], tar["id"], tar["version"])
        canonical = proof["checksums"]["stixJcsUtf8"]
        checks = {
            "collectionContent": obj in objects,
            "manifestBinding": bindings,
            "tarEnvelope": tar_envelope["status"] == 200 and json.loads(tar_envelope["responseUtf8"]) == tar,
            "rawRegistryBytes": raw["status"] == 200 and raw["responseUtf8"] == proof["wrapperUtf8"],
            "artifactMedia": witness["status"] == 200 and
            witness["responseHeaders"].get("content-type", "").replace(" ", "") == ARTIFACT_MEDIA,
            "artifactBytesAndIdentity": witness.get("responseUtf8") == canonical and json.loads(canonical) == obj and
            witness.get("responseSha256") == artifact["reportedSha256Hex"] == anchor.sha(canonical),
            "blockchainIndexAndChecksum": int(exists, 16) == 1 and actual_commitment == tar["checksum"].lower()
            == "0x" + raw["responseSha256"] == proof["tx"]["onchainChecksum"],
        }
        output[label] = {"id": obj["id"], "stixVersion": obj["modified"], "tar": tar["id"],
                         "receipt": tar["receipt"], "tarVersion": tar["version"], "contractIndex": index,
                         "indexedCommitment": actual_commitment, "registryRawSha256": raw["responseSha256"],
                         "oldOrNewArtifact": artifact["reference"], "artifactHttpSha256": witness["responseSha256"],
                         "manifest": rows, "checks": checks, "verified": all(checks.values())}
    anchor.save("HISTORICAL_BINDINGS.json", output)
    return output


def manifest_filenames(store, rows, baseline):
    keyed = {}
    for file in store.glob("manifest/*/*/*/~manifest-*.json"):
        logical = bytes.fromhex(file.stem.removeprefix("~manifest-")).decode("utf-8")
        match = re.fullmatch(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{7}Z)--([a-f0-9-]+)\.json", logical)
        require(match is not None, "The physical manifest token did not round-trip")
        internal, receipt = match.groups()
        payload = load(lab_path(file))
        require(payload["receipt_id"] == receipt and payload["completed_at"] == internal,
                "The manifest timestamp or receipt changed during filename mapping")
        relative = file.relative_to(store).as_posix()
        keyed[receipt] = {"logical": logical, "physical": relative, "sha256": anchor.sha(file.read_bytes()),
                          "fullPrecision": internal, "wireExpected": internal[:-2] + "Z",
                          "previouslyPresent": relative in baseline}
    mapped = all(row[cti.RECEIPT] in keyed and
                 keyed[row[cti.RECEIPT]]["wireExpected"] == row["date_added"] for row in rows)
    require(len(keyed) == len(rows) and mapped, "Manifest storage mapping differs from the TAXII wire data")
    return keyed


def page(label, route, **query):
    exchange = read(label, route + ("?" + urlencode(query) if query else ""))
    body = cti.response_json(exchange) if exchange["status"] == 200 else {}
    return {"httpStatus": exchange["status"], "headers": exchange["responseHeaders"],
            "more": body.get("more", False), "next": body.get("next"),
            "objects": body.get("objects", [])}


def listing_identity(item, *, manifest):
    if manifest:
        return item[cti.RECEIPT]
    return anchor.sha(anchor.serialize(item))


def listing_probe(collection, name, full):
    route = collection + "/" + name
    is_manifest = name == "manifest"

    def keys(items):
        return [listing_identity(row, manifest=is_manifest) for row in items]

    first = page(name + "-page1", route, limit=2)
    boundary = first["headers"].get("x-taxii-date-added-last")
    result = {"fullCount": len(full), "first": first,
              "limitedHeadCorrect": len(first["objects"]) == 2 and first["more"] and keys(first["objects"]) == keys(full[:2]),
              "futureEmpty": page(name + "-future-empty", route, added_after="2099-01-01T00:00:00Z"),
              "next": page(name + "-next", route, limit=2, next=first["next"] or "synthetic-unrecognized-cursor")}
    pages = [first]
    for turn in range(2, len(full) + 3):
        if not pages[-1]["more"] or not boundary:
            break
        current = page(f"{name}-page{turn}", route, limit=2, added_after=boundary)
        pages.append(current)
        new_boundary = current["headers"].get("x-taxii-date-added-last")
        if not new_boundary or new_boundary == boundary:
            break
        boundary = new_boundary
    all_items = Counter(key for current in pages for key in keys(current["objects"]))
    expected_items = Counter(keys(full))
    result.update(pages=pages, repeatedRecords=list((all_items - expected_items).elements()),
                  missingRecords=list((expected_items - all_items).elements()),
                  onePassTraversalExact=all_items == expected_items and not pages[-1]["more"],
                  nextRepeatsFirst=keys(result["next"]["objects"]) == keys(first["objects"]))
    return result


def read_contracts(collection, run_id, earlier, last, manifest, objects):
    obj = last[0]["object"]
    known = collection + "/objects/" + obj["id"]
    missing = "indicator--" + str(uuid.uuid5(run_id, "unavailable-stix"))
    unavailable_collection = "/api/collections/" + str(uuid.uuid5(run_id, "absent-collection"))
    checks = {
        "malformedStatusId": "/api/status/not-a-guid",
        "wellFormedMissingStatusId": "/api/status/" + str(uuid.uuid5(run_id, "missing-status")),
        "missingCollection": unavailable_collection,
        "missingCollectionManifest": unavailable_collection + "/manifest",
        "missingCollectionObjects": unavailable_collection + "/objects",
        "listedVersions": known + "/versions",
        "validVersionFilterOld": known + "?" + urlencode({"match[version]": earlier[0]["object"]["modified"]}),
        "invalidVersionQuery": known + "?" + urlencode({"match[version]": "not-a-timestamp"}),
        "validUnavailableVersion": known + "?" + urlencode({"match[version]": "2099-01-01T00:00:00.000Z"}),
        "manifestVersionFilter": collection + "/manifest?" + urlencode({"match[version]": obj["modified"]}),
        "objectsIdFilter": collection + "/objects?" + urlencode({"match[id]": obj["id"]}),
        "malformedLimit": collection + "/manifest?limit=not-an-integer",
        "zeroLimit": collection + "/manifest?limit=0",
        "malformedAddedAfter": collection + "/objects?added_after=not-a-timestamp",
        "validMissingObject": collection + "/objects/" + missing,
        "invalidObjectId": collection + "/objects/synthetic-invalid-object-id",
    }
    observed = {label: read(label, path) for label, path in checks.items()}
    observed.update({label: read(label, path, accept=ARTIFACT_MEDIA) for label, path in ARTIFACT_CONTROLS.items()})
    return {"negativesAndFilters": observed, "listing": {
                "manifest": listing_probe(collection, "manifest", manifest),
                "objects": listing_probe(collection, "objects", objects),
            },
            "artifactContainment": {
                "liveCoverage": "Malformed content-address token and valid absent digest only",
                "deployment": "Loopback-only, opted-in local FileSystem route",
                "priorRegression": "../P04.02.01/AUTOMATED_TESTS.json",
                "controller": "Checks canonical base64url SHA-256, fixed objects prefix and file hash",
                "liveTraversalAttempted": False,
            }}


def tamper_controls(run_id, evidence, tag, genesis, selectors):
    fixture, proof = evidence
    obj, tar = fixture["object"], proof["tar"]
    index = tar["version"] - 1
    address = anchor.addr(tar["id"])
    trusted = anchor.eth_call("tamper-anchor", address, selectors, "getChecksum(uint256)", f"{index:064x}", tag)["result"]
    expected_artifact = proof["artifact"]["reportedSha256Hex"]
    data = proof["artifact"]["storedUtf8"]
    require(trusted == tar["checksum"].lower() and anchor.sha(data) == expected_artifact, "Tamper baseline differs")
    variants = {
        "original": obj,
        "stixContent": dict(obj, description="Locally altered synthetic content."),
        "stixId": dict(obj, id="indicator--" + str(uuid.uuid5(run_id, "local-id"))),
        "stixTimestamp": dict(obj, modified="2099-01-01T00:00:00.000Z"),
    }
    canonical = cti.canonicalize(*(anchor.serialize(value) for value in variants.values()))
    altered = {}
    for (case, value), payload in zip(variants.items(), canonical, strict=True):
        digest = anchor.sha(payload)
        same_reference = (value["id"], value["modified"]) == (obj["id"], obj["modified"])
        finding = ("INVALID_REFERENCE" if not same_reference else "INTEGRITY_MISMATCH"
                   if digest != expected_artifact else "VERIFIED")
        altered[case] = {"sha256": digest, "result": finding}
    wrong_address = "0x" + anchor.sha(str(run_id) + "absent-tar")[-40:]
    wrong_code = anchor.result("tamper-wrong-tar", "eth_getCode", wrong_address, tag)
    wrong_version = max(index - 1, 0)
    wrong_binding = anchor.eth_call("tamper-other-existing-version", address, selectors, "getChecksum(uint256)",
                                    f"{wrong_version:064x}", tag)["result"]
    absent = index + 100
    availability = anchor.eth_call("tamper-missing-version", address, selectors, "hasVersion(uint256)",
                                   f"{absent:064x}", tag)["result"]
    unavailable = anchor.eth_call("tamper-unavailable-checksum", address, selectors, "getChecksum(uint256)",
                                  f"{absent:064x}", tag, allow_error=True)
    altered_bytes = anchor.sha(data + "\n")
    invented_hash = anchor.sha("P04.02.02 incorrect claimed artifact checksum")
    incorrect_genesis = "0x" + anchor.sha("P04.02.02 incorrect local fingerprint")
    incorrect_commitment = "0x" + anchor.sha("P04.02.02 incorrect claimed commitment")
    outside_origin = "https://example.invalid/objects/local-control.json"
    trust = {"artifactOrigin": urlsplit(proof["artifact"]["reference"]).netloc, "chainGenesis": genesis}

    def reference_precondition(reference, trusted_values):
        if not trusted_values.get("chainGenesis"):
            return "MISSING_EVIDENCE"
        parsed = urlsplit(reference)
        if (parsed.scheme, parsed.netloc) != ("http", trusted_values["artifactOrigin"]):
            return "UNTRUSTED_REFERENCE"
        return "REFERENCE_CHECKED"

    altered.update({
        "artifactBytes": {"result": "INTEGRITY_MISMATCH" if altered_bytes != expected_artifact else "FAILED",
                          "sha256": altered_bytes, "expected": expected_artifact},
        "artifactChecksum": {"result": "INTEGRITY_MISMATCH" if invented_hash != anchor.sha(data) else "FAILED",
                             "claimedSha256": invented_hash, "actualSha256": anchor.sha(data)},
        "tarId": {"result": "INVALID_REFERENCE" if wrong_code == "0x" else "FAILED",
                  "asserted": f"urn:tar:eip155.31337:{wrong_address}", "code": wrong_code},
        "tarVersion": {"result": "INVALID_REFERENCE" if wrong_binding != trusted else "FAILED",
                       "assertedContractIndex": wrong_version, "expectedIndex": index, "actual": wrong_binding},
        "expectedCommitment": {"result": "INTEGRITY_MISMATCH" if incorrect_commitment != trusted else "FAILED",
                               "claimed": incorrect_commitment, "actual": trusted},
        "expectedFingerprint": {"result": "INVALID_REFERENCE" if incorrect_genesis != genesis else "FAILED",
                                "claimed": incorrect_genesis, "actual": genesis},
        "unavailableCommitment": {"result": "UNAVAILABLE_COMMITMENT" if int(availability, 16) == 0 else "FAILED",
                                  "index": absent, "hasVersionResult": availability, "getChecksum": unavailable},
        "untrustedReference": {"result": reference_precondition(outside_origin, trust),
                               "claimed": outside_origin, "contacted": False},
        "missingEvidence": {"result": reference_precondition(proof["artifact"]["reference"],
                                                             {"artifactOrigin": trust["artifactOrigin"]}),
                            "requiredFieldAbsent": "trusted chain fingerprint"},
    })
    for test in ("untrustedReference", "missingEvidence"):
        altered[test]["scope"] = "Local verifier precondition control"
    expected = {"original": "VERIFIED", "stixContent": "INTEGRITY_MISMATCH", "stixId": "INVALID_REFERENCE",
                "stixTimestamp": "INVALID_REFERENCE", "artifactBytes": "INTEGRITY_MISMATCH",
                "artifactChecksum": "INTEGRITY_MISMATCH", "tarId": "INVALID_REFERENCE",
                "tarVersion": "INVALID_REFERENCE", "expectedCommitment": "INTEGRITY_MISMATCH",
                "expectedFingerprint": "INVALID_REFERENCE", "unavailableCommitment": "UNAVAILABLE_COMMITMENT",
                "untrustedReference": "UNTRUSTED_REFERENCE", "missingEvidence": "MISSING_EVIDENCE"}
    return {"atBlock": tag, "controls": altered, "allExpected": all(altered[key]["result"] == value
                                                                    for key, value in expected.items())}


def export_observation(records, history, current, verified_height):
    selected = [name for name in ("fresh-v1", "E-newer-v2", "E-newer-v3") if name in records]
    copies = [{"case": name, "manifest": history[name]["manifest"], "stix": records[name][0]["object"],
               "checks": history[name]["checks"]} for name in selected]
    return {"protocolId": "X06", "productionExport": "PENDING_FEATURE_UNAVAILABLE",
            "sourceRouteInventory": ["/taxii2", "/api", "/api/status/{id}", "/api/collections",
                                     "/api/collections/{id}", "/api/collections/{id}/manifest",
                                     "/api/collections/{id}/objects", "/api/collections/{id}/objects/{objectId}",
                                     "/api/collections/{id}/objects/{objectId}/versions", "/objects/{digest}.json"],
            "observedTransport": "TAXII 2.1 JSON collection retrieval with separate manifest and artifact GET",
            "transportSelectedScopeVerified": len(copies) == 3 and all(all(row["checks"].values()) for row in copies),
            "independentlyVerifiedAt": verified_height, "records": copies,
            "currentStixVersion": current.get("objects", [{}])[0].get("modified")}


def source_replay(run_id, build):
    require(anchor.ready(anchor.resources()), "Resource floor precludes isolated patch replay")
    original, names, identity = open_source("bcbcti")
    baseline = load(EARLIER / "P04.02.01/ORIGINAL_SOURCE.json")
    patch = EARLIER / "P04.02.01/BCBCTI_COMPATIBILITY_PATCH.diff"
    lock = anchor.HERE / "bcbcti-packages.lock.json"
    original_hashes = {name: anchor.sha((original / name).read_bytes()) for name in names}
    require(identity["commit"] == build["sourceCommit"] == baseline["commit"] and
            original_hashes == baseline["files"] and anchor.sha(patch.read_bytes()) == build["patchSha256"] and
            anchor.sha(lock.read_bytes()) == build["lockSha256"], "Retained patch, lock or original source changed")
    replay = lab_path(ROOT / ".cache/veritrace-p040202" / f"patch-replay-{run_id.hex[:8]}")
    replay.mkdir(parents=True, exist_ok=False)
    for name in names:
        destination = lab_path(replay / name)
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(lab_path(original / name), destination)
    shutil.copyfile(lock, replay / "packages.lock.json")
    commands = []
    for flags in (["--check"], []):
        command = ["git", "-c", f"safe.directory={ROOT.as_posix()}", "-c", "core.autocrlf=false",
                   "-c", "core.eol=lf", "--no-optional-locks", "apply", *flags,
                   f"--directory={replay.relative_to(ROOT).as_posix()}", str(patch)]
        result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=20)
        commands.append({"command": command, "exitCode": result.returncode, "diagnostics": result.stderr})
        anchor.append("COMMANDS.jsonl", commands[-1])
        require(result.returncode == 0, "Security patch replay failed in the isolated scratch directory")
    hashes = prior.state_hashes(replay)
    require(hashes == build["sourceFiles"], "Reconstructed source inputs differ from the verified live build")
    return {"status": "PASS", "sourceCommit": identity["commit"], "verifiedInputs": len(hashes),
            "patchSha256": build["patchSha256"], "lockSha256": build["lockSha256"], "commands": commands}


def browser_views(run_id, versions):
    require(anchor.ready(anchor.resources()), "Resource floor precludes bounded browser observations")
    paths = [
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Microsoft/Edge/Application/msedge.exe",
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Google/Chrome/Application/chrome.exe",
    ]
    browser = next((path for path in paths if path.is_file()), None)
    require(browser is not None, "Previously verified browser is unavailable")
    views = []
    for label, (_, proof) in versions.items():
        tar = proof["tar"]
        receipt = tar["receipt"]
        views.append({"name": label, "path": "/asset/" + receipt, "marker": "Untitled Asset",
                      "registryUrl": f"http://127.0.0.1:26060{anchor.TAR}/tarId/{receipt}", "expectedStatus": 200,
                      "receipt": receipt, "tarId": tar["id"], "checksum": tar["checksum"], "version": tar["version"],
                      "screenshot": f"EXPLORER_{label.upper()}.jpg"})
    anchor.save("EXPLORER_PLAN.json", {"run": str(run_id), "views": views})
    folder = lab_path(ROOT / ".cache/veritrace-p040202" / f"browser-{run_id.hex[:8]}")
    folder.mkdir(parents=True, exist_ok=False)
    command = [NODE, anchor.HERE / "browser-check.mjs", browser, folder / "profile",
               "http://127.0.0.1:15100/", EVIDENCE / "EXPLORER_PLAN.json", EVIDENCE]
    job = budgeted_command("p040202-browser", command, native_environment(), 45, cwd=EXPLORER_PATCHED,
                           evidence_dir=folder, accepted_exit_codes=(0, 1), pageable=True)
    lines = (folder / "p040202-browser.log").read_text(encoding="utf-8").splitlines()
    captured = json.loads(next(line for line in reversed(lines) if line.startswith("{")))
    captured["job"] = {key: value for key, value in job.items() if key != "diagnostics"}
    anchor.append("COMMANDS.jsonl", {"command": list(map(str, command)), "exitCode": job["exitCode"]})
    for view in captured["views"]:
        obj, proof = versions[view["name"]]
        tar = proof["tar"]
        responses = [json.loads(row["body"]) for row in view["registryResponses"] if row["status"] == 200 and row["body"]]
        text = view["page"]["text"]
        view["verifiedFields"] = {
            "fullRegistryEnvelope": tar in responses, "tarVisible": tar["id"] in text,
            "versionAndChecksumVisible": view["versionVisible"],
            "contextVisible": tar["data"]["@context"] in text,
            "artifactReferenceVisible": proof["artifact"]["reference"] in text,
            "artifactBoundInEnvelope": any(row["data"]["bundle"]["objects"][0]["url"] == proof["artifact"]["reference"]
                                           for row in responses if row == tar),
            "stixNameVisible": obj["object"]["name"] in text, "dateUnknown": "Unknown date" in text,
        }
    return captured


def observe():
    collection, original = original_records()
    preflight = load(EVIDENCE / "PREFLIGHT.json")
    run = load(EVIDENCE / "RESULTS.json")
    require(run["status"] == "WRITES_OBSERVED", "Reconcile any indeterminate write before the normal read-only follow-up")
    fixtures = load(EVIDENCE / "FIXTURES.json")
    run_id = uuid.UUID(fixtures["run"])
    records = completed_records(run, {row["case"]: row for row in fixtures["cases"]}, original)
    selectors = load(EARLIER / "P04.01/RESULTS.json")["abi"]["selectors"]
    height = run["lastReconciledHeight"]
    _, integrated, gate = prior.gate(height)
    require(integrated["bcbcti"] == preflight["active"] and gate["processes"] == preflight["gate"]["processes"],
            "A native service changed during sequential processing")
    actual_head_19 = anchor.result("preservation-block19", "eth_getBlockByNumber", "0x13", False)["hash"]
    require(actual_head_19 == preflight["head"], "Historical block 19 changed")
    native, store = lab_path(Path(preflight["nativeDir"])), lab_path(Path(preflight["stateDir"]))
    before = checkpoint("readonly-before", collection, store, native)
    manifest, objects = before["manifest"], before["objects"]
    history = verify_history(collection, records, manifest, objects, hex(height), selectors)
    patch_manifest = manifest_filenames(store, manifest, preflight["initial"]["files"])
    anchor.save("MANIFEST_FILENAMES.json", patch_manifest)
    current = cti.response_json(document("fresh-latest", collection, records["fresh-v1"][0]["object"]["id"]))
    fresh_retrieved = [taxii(name + "-status-final", "/api/status/" + earlier["submission"]["id"])
                       for name, (_, earlier) in original.items()]
    contracts = read_contracts(collection, run_id, records["fresh-v1"], records["E-newer-v3"], manifest, objects)
    anchor.save("TAXII_READ_CONTRACT.json", contracts)
    tamper = tamper_controls(run_id, records["E-newer-v3"], hex(height), gate["genesis"], selectors)
    anchor.save("TAMPER_CONTROLS.json", tamper)
    export = export_observation(records, history, current, height)
    anchor.save("EXPORT_VERIFICATION.json", export)
    auxiliary = {}
    tasks = {
        "PATCH_REPLAY": lambda: source_replay(run_id, preflight["build"]),
        "EXPLORER_EVIDENCE": lambda: browser_views(run_id, {"current": records["E-newer-v3"],
                                                           "historical": records["fresh-v1"]}),
    }
    for task, action in tasks.items():
        try:
            data = action()
        except (RuntimeError, OSError, ValueError, StopIteration, subprocess.SubprocessError) as error:
            data = {"status": "BLOCKED", "reason": str(error)}
        auxiliary[task] = data.get("status", "PASS" if data.get("passed") else "PARTIAL")
        anchor.save(task + ".json", data)
    after = checkpoint("readonly-after", collection, store, native)
    publication = prior.checked_inputs()
    earlier_index = preflight["initial"]["registry"]
    earlier_files = preflight["initial"]["files"]
    row_index = after["registry"]["rows"]
    registry_hashes = registry_files(native, after["registry"])
    preservation = {
        "sameBlock19Hash": preflight["head"] == actual_head_19,
        "chainHeightBeforeAndAfterReadOnly": [before["height"], after["height"]],
        "protectedNativeProcesses": gate["processes"], "sameRuntimeAndLockedBuild": publication == preflight["build"],
        "oldRegistryRowsPreserved": earlier_index["rows"] == row_index[:len(earlier_index["rows"])],
        "oldRegistryBytesPreserved": all(registry_hashes.get(key) == value
                                         for key, value in preflight["initial"]["registryFiles"].items()),
        "oldCtiFilesChanged": [key for key, value in earlier_files.items() if after["files"].get(key) != value],
        "oldImmutableCtiFilesPreserved": all(after["files"].get(key) == value for key, value in earlier_files.items()
                                             if not key.startswith("registrations/")),
        "knownT01StatusesPreserved": fresh_retrieved == [item["status"] for item in preflight["historicalRecords"].values()],
        "readOnlyLeftStateUnchanged": before["files"] == after["files"] and before["registry"] == after["registry"] and
        before["manifest"] == after["manifest"] and before["objects"] == after["objects"] and before["height"] == after["height"],
        "pendingTransactions": after["pendingTransactions"],
        "pendingOperations": after["fileCounts"].get("pending-operations", 0),
        "finalResourceMeasurement": after["resources"], "finalRegistryRows": len(row_index),
        "manifestAndCollectionObjects": [len(manifest), len(objects)],
        "allGenuineHistoryVerified": all(row["verified"] for row in history.values()),
        "primaryCurrentStix": current["objects"], "auxiliary": auxiliary,
    }
    anchor.save("PRESERVATION.json", preservation)
    require(all(preservation[name] for name in ("sameBlock19Hash", "sameRuntimeAndLockedBuild", "oldRegistryRowsPreserved",
                "oldRegistryBytesPreserved", "oldImmutableCtiFilesPreserved", "knownT01StatusesPreserved",
                "readOnlyLeftStateUnchanged", "allGenuineHistoryVerified")) and
            not (preservation["pendingTransactions"] or preservation["pendingOperations"]), "Preservation check failed")
    print(json.dumps({"historicalProofs": len(history), "head": height,
                      "readOnlyPreserved": True, "auxiliary": auxiliary}), flush=True)


def confirm_read_negatives():
    """Resolve HTTP negotiation on benign digest misses and exercise local trust preconditions."""
    collection, original = original_records()
    preflight = load(EVIDENCE / "PREFLIGHT.json")
    run = load(EVIDENCE / "RESULTS.json")
    fixtures = load(EVIDENCE / "FIXTURES.json")
    height = run["lastReconciledHeight"]
    records = completed_records(run, {row["case"]: row for row in fixtures["cases"]}, original)
    native, store = lab_path(Path(preflight["nativeDir"])), lab_path(Path(preflight["stateDir"]))
    before = checkpoint("negotiation-before", collection, store, native)
    require(before["height"] == height, "Unexpected blockchain height before the read-only controls")
    recovered = prior.verified_artifact_path(records["E-newer-v3"][1]["artifact"]["reference"])
    accept = ARTIFACT_MEDIA + ",application/problem+json"
    replies = {label: read(label + "-with-error-media", path, accept=accept)
               for label, path in (ARTIFACT_CONTROLS | {"knownArtifact": recovered}).items()}
    selectors = load(EARLIER / "P04.01/RESULTS.json")["abi"]["selectors"]
    genesis = anchor.result("tamper-negotiation-genesis", "eth_getBlockByNumber", "0x0", False)["hash"]
    require(genesis == anchor.GENESIS, "Chain fingerprint changed")
    tamper = tamper_controls(uuid.UUID(fixtures["run"]), records["E-newer-v3"], hex(height), genesis, selectors)
    after = checkpoint("negotiation-after", collection, store, native)
    unchanged = all(before[key] == after[key] for key in ("height", "files", "registry", "objects", "manifest"))
    anchor.save("ARTIFACT_NEGATIVE_NEGOTIATION.json", {"responses": replies, "stateUnchanged": unchanged,
                                                         "height": after["height"]})
    anchor.save("TAMPER_CONTROLS.json", tamper)
    require(unchanged and tamper["allExpected"], "Side effects or unexpected local tamper-control result")
    print(json.dumps({"statuses": {key: value["status"] for key, value in replies.items()},
                      "tamperControls": len(tamper["controls"]), "stateUnchanged": unchanged}), flush=True)


def confirm_historical_boundaries():
    collection, _ = original_records()
    preflight = load(EVIDENCE / "PREFLIGHT.json")
    results = load(EVIDENCE / "RESULTS.json")
    native, store = lab_path(Path(preflight["nativeDir"])), lab_path(Path(preflight["stateDir"]))
    before = checkpoint("late-status-before", collection, store, native)
    require(before["height"] == results["lastReconciledHeight"], "Unexpected height before historical boundary checks")
    cases = {row["case"]: row for row in results["cases"]}
    status = {}
    for case in ("E-newer-v3", "F-distinct-mixed", "G-completed-repeat"):
        expected = cases[case]["terminal"]
        actual = taxii(case + "-late-status", "/api/status/" + expected["id"])
        status[case] = {"terminal": actual, "matchesEarlierTerminal": actual == expected}
    tar = cases["E-newer-v3"]["proofs"][0]["tar"]
    path = f"{anchor.TAR}/version/{tar['id']}:"
    boundaries = {"wellFormedAbsentTarVersion": read("absent-tar-version", path + str(tar["version"] + 1),
                                                   role="registry", accept="application/json"),
                  "nonNumericTarVersion": read("invalid-tar-version", path + "not-an-integer",
                                               role="registry", accept="application/json")}
    after = checkpoint("late-status-after", collection, store, native)
    unchanged = all(before[key] == after[key] for key in ("height", "files", "registry", "objects", "manifest"))
    anchor.save("HISTORICAL_BOUNDARIES.json", {"statuses": status, "registry": boundaries,
                                               "stateUnchanged": unchanged, "height": after["height"]})
    require(unchanged and all(row["matchesEarlierTerminal"] for row in status.values()),
            "Late status changed or a read-only request produced a side effect")
    print(json.dumps({"lateStatuses": len(status), "registryStatuses": {key: row["status"]
                      for key, row in boundaries.items()}, "height": after["height"]}), flush=True)


if __name__ == "__main__":
    actions = {"observe": observe, "confirm-read-negatives": confirm_read_negatives,
               "confirm-historical-boundaries": confirm_historical_boundaries}
    if len(sys.argv) != 2 or sys.argv[1] not in actions:
        raise SystemExit("Use a named read-only observation command.")
    use_evidence()
    actions[sys.argv[1]]()
