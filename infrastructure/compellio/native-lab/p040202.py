"""Run the authorized sequential P04.02 T02 functional experiments once."""

from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path
import json
import subprocess
import sys
import threading
import time
from urllib.parse import quote
import uuid

import p0401 as anchor
import p0402 as cti
import p040201_live as prior
from prepare import ROOT, lab_path


EVIDENCE = ROOT / "docs/evidence/P04.02.02"
EARLIER = ROOT / "docs/evidence"
ARTIFACT_MEDIA = "application/stix+json;version=2.1"
POLL_SECONDS = 32
require = anchor.require
load = cti.load


def use_evidence():
    EVIDENCE.mkdir(exist_ok=True)
    anchor.EVIDENCE = EVIDENCE
    cti.EVIDENCE = EVIDENCE


def original_records():
    original = load(EARLIER / "P04.02/RESULTS.json")
    fresh = load(EARLIER / "P04.02.01/FRESH_T01.json")
    return original["collectionPath"], {
        "original-T01": (load(EARLIER / "P04.02/SYNTHETIC_FIXTURES.json")[0], original),
        "fresh-v1": (load(EARLIER / "P04.02.01/FRESH_T01_RUN.json")["fixture"], fresh),
    }


def read(label, path, *, role="bcbcti", accept=cti.TAXII):
    return cti.local_http(role, label, path, accept=accept)


def taxii(label, path):
    return cti.response_json(read(label, path))


def document(label, collection, identity):
    return read(label, f"{collection}/objects/{quote(identity, safe='-')}")


def fixture(value):
    payload = anchor.serialize(value)
    return {"object": value, "objectUtf8": payload, "objectSha256": anchor.sha(payload),
            "envelopeUtf8": '{"objects":[' + payload + ']}'}


def build_plan(run, fresh, collection):
    obj = fresh["object"]
    created = datetime.fromisoformat(obj["created"])
    timestamp = lambda seconds: (created + timedelta(seconds=seconds)).isoformat(
        timespec="milliseconds").replace("+00:00", "Z")

    def identity(label, kind="indicator"):
        return f"{kind}--{uuid.uuid5(run, label)}"

    def revision(base, offset, description):
        return dict(base, modified=timestamp(offset), description=description)

    plans = []

    def add(name, intended, *objects, body=None, media=cti.TAXII, path=None, watch=None):
        if body is None:
            body = '{"objects":[' + ",".join(row["objectUtf8"] for row in objects) + ']}'
        plans.append({"case": name, "intended": intended, "fixtures": objects, "bodyUtf8": body,
                      "bodySha256": anchor.sha(body), "contentType": media,
                      "path": path or collection + "/objects",
                      "watch": watch or (objects[0]["object"]["id"] if objects else obj["id"])})

    equivalent = fixture(dict(reversed(list(obj.items()))))
    require(equivalent["objectUtf8"] != fresh["objectUtf8"] and
            len(set(cti.canonicalize(equivalent["objectUtf8"], fresh["objectUtf8"]))) == 1,
            "Reordered duplicate must have the same RFC 8785 bytes")
    newer2 = fixture(revision(obj, 1, "Synthetic laboratory indicator, revision 2."))
    newer3 = fixture(revision(obj, 2, "Synthetic laboratory indicator, revision 3."))
    similar = dict(obj, id=identity("similar"))
    add("A-exact", "No new commitment for the byte-identical submission", fresh, body=fresh["envelopeUtf8"])
    add("B-reordered", "No new commitment for the same canonical STIX content", equivalent)
    add("E-newer-v2", "Same STIX and TAR identity, new timestamp and TAR version 2", newer2)
    add("E-newer-v3", "Same STIX and TAR identity, new timestamp and TAR version 3", newer3)
    add("G-completed-repeat", "A prior terminal success remains durable with no second write", newer3)
    add("F-distinct-mixed", "One new identity plus one duplicate, reported as mixed terminal status",
        fixture(similar), newer3)
    add("F-newer-control", "Create a second version on the separate conflict-control identity",
        fixture(revision(similar, 2, "Synthetic conflict-control indicator, revision 2.")))
    add("C-same-version-conflict", "Do not replace or re-commit a conflicting existing timestamp",
        fixture(revision(similar, 2, "Synthetic changed content at the same version.")))
    add("D-older-version", "Keep the authoritative latest STIX version when an older version is submitted",
        fixture(revision(similar, 1, "Synthetic older out-of-order indicator.")))
    add("N01-malformed-json", "Reject malformed JSON without durable side effects", body='{"objects":[')
    add("N02-invalid-envelope", "Reject a TAXII envelope whose objects member is not an array",
        body='{"objects":{"type":"indicator"}}')
    add("N03-media", "Reject a valid envelope sent with unsupported request media type",
        fixture(dict(obj, id=identity("media"))), media="text/plain")
    missing_pattern = dict(obj, id=identity("missing-pattern"))
    del missing_pattern["pattern"]
    add("N04-required-pattern", "Reject a STIX indicator missing required pattern", fixture(missing_pattern))
    add("N05-invalid-id", "Reject a STIX id without the required UUID",
        fixture(dict(obj, id="indicator--not-a-uuid")), watch=obj["id"])
    add("N06-invalid-timestamp", "Reject a malformed STIX modified timestamp",
        fixture(dict(obj, id=identity("invalid-timestamp"), modified="invalid-timestamp")))
    add("N07-type-mismatch", "Reject an indicator whose id claims report type",
        fixture(dict(obj, id=identity("type-mismatch", "report"))))
    add("N08-unknown-type", "Measure handling of an unregistered STIX type",
        fixture(dict(obj, type="veritrace-unsupported", id=identity("unknown-type", "veritrace-unsupported"))))
    add("N09-absent-collection", "Reject a valid submission to an absent collection",
        fixture(dict(obj, id=identity("absent-collection"))),
        path=f"/api/collections/{uuid.uuid5(run, 'absent-collection')}/objects")
    return plans


def registry_index(native):
    path = lab_path(native / "registry/TARReceipts.csv")
    raw = path.read_bytes()
    return {"sha256": anchor.sha(raw), "rows": raw.decode("utf-8-sig").splitlines()}


def registry_files(native, index):
    receipts = {line.split(";")[1] for line in index["rows"] if ";" in line}
    return {receipt: anchor.sha(lab_path(native / "registry" / (str(uuid.UUID(receipt)) + ".json")).read_bytes())
            for receipt in sorted(receipts)}


def checkpoint(label, collection, store, native, identity=None):
    sample = anchor.resources()
    anchor.require(anchor.ready(sample), f"Resource floor fell at {label}")
    size = anchor.block(label + "-height")
    pending = anchor.result(label + "-pending", "eth_getBlockByNumber", "pending", False)["transactions"]
    state = prior.state_hashes(store)
    manifest = taxii(label + "-manifest", collection + "/manifest")
    objects = taxii(label + "-objects", collection + "/objects")
    require(not manifest.get("more") and not objects.get("more"), "A write checkpoint would omit records")
    focus = document(label + "-focus", collection, identity) if identity else None
    return {"height": size, "pendingTransactions": pending, "resources": sample,
            "files": state, "fileCounts": dict(Counter(key.split("/")[0] for key in state)),
            "manifest": manifest["objects"], "objects": objects["objects"],
            "focus": {"status": focus["status"], "value": json.loads(focus["responseUtf8"])
                      if focus["status"] == 200 else None} if focus else None,
            "registry": registry_index(native)}


def verify_preflight(collection, records, native, active, gate):
    build = prior.checked_inputs()
    previous = load(EARLIER / "P04.02.01/RESTART.json")["after"]
    require(active == (previous | {"compatibilityPatchSha256": build["patchSha256"]}) and
            active["assemblyOrBuildId"] == build["assemblySha256"], "BCBCTI changed after its verified restart")
    settings = active["configuration"]
    require(settings["RegistryApi__Mock"] == "false" and
            settings["RegistryApi__ServiceUrl"] == "http://127.0.0.1:26060/" and
            settings["BCBCTI__Ingestion__MaxConcurrentIngestions"] == "1",
            "BCBCTI is not using the authorized sequential native configuration")
    store = cti.scope_directory(active["dataDirectory"], ".cache/veritrace-p040201")
    native_dir = lab_path(Path(native["directory"]))
    require(not list((store / "pending-operations").glob("*.json")), "A pending BCBCTI writer is present")
    fresh_tx = records["fresh-v1"][1]["commitment"]["tx"]
    head = anchor.result("preflight-prior-head", "eth_getBlockByNumber", "0x13", False)
    require(head["hash"] == fresh_tx["blockHash"] and head["transactions"] == [fresh_tx["hash"]],
            "Block 19 differs from the last verified fresh T01")
    connections = subprocess.run(["netstat.exe", "-ano", "-p", "tcp"], capture_output=True,
                                 text=True, timeout=12, check=True)
    clients = []
    for line in connections.stdout.splitlines():
        fields = line.split()
        if len(fields) == 5 and fields[0] == "TCP" and fields[3] == "ESTABLISHED" and \
                fields[2].rsplit(":", 1)[-1] in {"26060", "28545", "18080"}:
            clients.append(fields[1:])
            require(int(fields[4]) in {gate["processes"]["bcbcti"]["pid"], gate["processes"]["registry"]["pid"],
                                       gate["processes"]["explorer"]["pid"]},
                    "An unrecognized client is connected to a native write path")
    cti.append("COMMANDS.jsonl", {"command": connections.args, "exitCode": connections.returncode})
    initial = checkpoint("preflight", collection, store, native_dir)
    original_chain = {}
    for name, (case, earlier) in records.items():
        proof = earlier["commitment"]
        original_chain[name] = {
            "binding": prior.current_binding("preflight-" + name, collection, case, proof, 2),
            "status": taxii("preflight-" + name + "-status", "/api/status/" + earlier["submission"]["id"]),
            "blockchain": prior.verify_anchor("preflight-" + name, proof, 19),
        }
        status = original_chain[name]["status"]
        require(status["status"] == "complete" and status["success_count"] == 1 and
                status["successes"][0][cti.RECEIPT] == proof["tar"]["receipt"], "A T01 state binding changed")
    initial["registryFiles"] = registry_files(native_dir, initial["registry"])
    require(initial["height"] == 19 and not initial["pendingTransactions"] and
            len(initial["registry"]["rows"]) == len(initial["registryFiles"]) == 19, "Baseline is not quiescent")
    evidence = {"initial": initial, "active": active, "gate": gate, "head": head["hash"], "build": build,
                "existingConnections": clients, "historicalRecords": original_chain, "nativeDir": str(native_dir),
                "stateDir": str(store)}
    anchor.save("PREFLIGHT.json", evidence)
    return store, native_dir, evidence


def terminal_status(label, accepted, count, observe_issue):
    request = cti.response_json(accepted, 202)
    status_id = str(uuid.UUID(request["id"]))
    location = accepted["responseHeaders"].get("location")
    anchor.require(location is None or location in {"/api/status/" + status_id,
                   f"http://127.0.0.1:18080/api/status/{status_id}"}, "Unexpected TAXII status URL")
    deadline = time.monotonic() + POLL_SECONDS
    observed = [request]
    while time.monotonic() < deadline:
        state = taxii(f"{label}-status-{len(observed)}", "/api/status/" + status_id)
        observed.append(state)
        observe_issue["statusObservations"] = observed
        keys = ("success_count", "failure_count", "pending_count")
        require(state["id"] == status_id and state["total_count"] == count and
                sum(state[key] for key in keys) == count, "TAXII status does not reconcile")
        if state["status"] == "complete":
            require(state["pending_count"] == 0 and state["success_count"] == len(state.get("successes", []))
                    and state["failure_count"] == len(state.get("failures", [])),
                    "Terminal TAXII counts do not match item lists")
            return state
        time.sleep(0.8)
    raise RuntimeError(f"{label} is indeterminate after {POLL_SECONDS}s of observation")


def changes(before, after):
    a, b = before["files"], after["files"]
    prior_rows, later_rows = before["registry"]["rows"], after["registry"]["rows"]
    return {"filesAdded": sorted(b.keys() - a.keys()), "filesRemoved": sorted(a.keys() - b.keys()),
            "filesModified": sorted(key for key in a.keys() & b.keys() if a[key] != b[key]),
            "registryPrefixIntact": later_rows[:len(prior_rows)] == prior_rows,
            "registryIndexRowsAdded": later_rows[len(prior_rows):],
            "manifestBefore": len(before["manifest"]), "manifestAfter": len(after["manifest"]),
            "objectsBefore": len(before["objects"]), "objectsAfter": len(after["objects"]),
            "focusChanged": before["focus"] != after["focus"]}


def execute_case(plan, row, collection, store, native, expected_height, violation, profile, history):
    label = plan["case"]
    before = checkpoint(label + "-before", collection, store, native, plan["watch"])
    row["before"] = before
    require(not violation.is_set() and before["height"] == expected_height and not before["pendingTransactions"]
            and not before["fileCounts"].get("pending-operations"), "Before-write state is not quiescent")
    try:
        reply = cti.local_http("bcbcti", label + "-submit", plan["path"], method="POST",
                              body=plan["bodyUtf8"], media=plan["contentType"])
        row["http"] = reply
        if reply["status"] == 202:
            row["terminal"] = terminal_status(label, reply, len(plan["fixtures"]), row)
    finally:
        after = checkpoint(label + "-after", collection, store, native, plan["watch"])
        height, transactions = anchor.txs_since(label, expected_height)
        row.update(after=after, transactions=transactions, changes=changes(before, after))
    successes = row.get("terminal", {}).get("successes", [])
    delta = row["changes"]
    require(after["height"] == height and not after["pendingTransactions"] and
            not after["fileCounts"].get("pending-operations") and
            len(transactions) == len(successes) == len(delta["registryIndexRowsAdded"]) and
            delta["registryPrefixIntact"] and not delta["filesRemoved"],
            f"{label} left a pending, unaccounted or unreported durable operation")
    row["proofs"] = []
    for success, tx in zip(successes, transactions, strict=True):
        matching = [case for case in plan["fixtures"] if case["object"]["id"] == success["id"] and
                    case["object"]["modified"] == success["version"]]
        require(len(matching) == 1, f"Cannot identify the STIX input for {label}")
        proof = cti.verify_anchor(success, matching[0], store, native, profile, [tx], history, label=label)
        row["proofs"].append(proof)
        tar, artifact = proof["tar"], proof["artifact"]
        persisted = [item for item in after["manifest"] if item[cti.RECEIPT] == tar["receipt"]]
        require(len(persisted) == 1 and persisted[0]["id"] == success["id"] and
                persisted[0]["version"] == success["version"] and persisted[0][cti.TAR_ID] == tar["id"] and
                persisted[0][cti.TAR_VERSION] == tar["version"] and matching[0]["object"] in after["objects"],
                f"{label} reports success without matching persisted TAXII data")
        require(proof["canonicalArtifactVerified"] and proof["profileActual"]["matchesPinnedSource"] and
                artifact["httpStatus"] == 200 and artifact["httpMedia"].replace(" ", "") == ARTIFACT_MEDIA and
                artifact["httpSha256"] == artifact["reportedSha256Hex"] and
                len([line for line in delta["registryIndexRowsAdded"] if tar["receipt"] in line]) == 1,
                f"{label} committed a TAR but its independent artifact or index identity differs")
        proof["manifest"] = persisted[0]
    row["durableEffect"] = bool(transactions or any(not name.startswith("journal/") for name in
                                delta["filesAdded"] + delta["filesModified"] + delta["filesRemoved"]) or
                                before["manifest"] != after["manifest"] or before["objects"] != after["objects"] or
                                delta["focusChanged"] or not delta["registryPrefixIntact"])
    require(not violation.is_set(), f"The resource floor fell while processing {label}")
    row["observation"] = "COMPLETE"
    return height


def execute():
    result = {"canonicalExperiment": "T02", "status": "IN_PROGRESS", "cases": [], "initialHeight": 19}
    require(not (EVIDENCE / "WRITE_INTENTS.jsonl").exists(), "A prior experiment write intent exists. Reconcile it without retrying.")
    collection, records = original_records()
    native, integrated, gate = prior.gate(19)
    store, native_dir, preflight = verify_preflight(collection, records, native, integrated["bcbcti"], gate)
    run = uuid.uuid4()
    plan = build_plan(run, records["fresh-v1"][0], collection)
    anchor.save("FIXTURES.json", {"run": str(run), "cases": plan})
    anchor.save("RESULTS.json", result)
    profile = load(EARLIER / "P04.02/PROFILE.json")
    history = load(EARLIER / "P04.01/RESULTS.json")
    stopped, violation = threading.Event(), threading.Event()
    samples = []

    def monitor():
        while not stopped.is_set():
            sample = anchor.resources()
            samples.append(sample)
            if not anchor.ready(sample):
                violation.set()
            stopped.wait(0.5)

    worker = threading.Thread(target=monitor, daemon=True)
    worker.start()
    height = 19
    print(f"Preflight PASS, native block {height}, pinned build {preflight['active']['assemblyOrBuildId']}", flush=True)
    try:
        for case in plan:
            row = {"case": case["case"], "observation": "INDETERMINATE"}
            result["cases"].append(row)
            try:
                height = execute_case(case, row, collection, store, native_dir, height, violation, profile, history)
            finally:
                anchor.save("RESULTS.json", result)
            print(json.dumps({"case": row["case"], "http": row["http"]["status"],
                              "terminal": [row.get("terminal", {}).get(key) for key in ("success_count", "failure_count")],
                              "height": height, "transactions": len(row["transactions"])}), flush=True)
        result["status"] = "WRITES_OBSERVED"
    except (RuntimeError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        result["status"] = "STOPPED"
        result["error"] = str(error)
        raise
    finally:
        stopped.set()
        worker.join()
        result["lastReconciledHeight"] = height
        result["confirmedTransactions"] = sum(len(row.get("proofs", ())) for row in result["cases"])
        result["resourceFloorsPreserved"] = not violation.is_set()
        anchor.save("RESOURCE_MONITOR.json", samples)
        anchor.save("RESULTS.json", result)


if __name__ == "__main__":
    if sys.argv[1:] != ["execute"]:
        raise SystemExit("Use the authorized one-time execute command.")
    use_evidence()
    execute()
