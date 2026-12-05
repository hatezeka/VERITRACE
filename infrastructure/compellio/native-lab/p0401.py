"""Single-use synthetic TAR write experiment on the preserved Windows native lab."""

from datetime import datetime, timezone
import ctypes
import hashlib
from http.client import HTTPConnection, HTTPException
import json
import math
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
from urllib.parse import quote
import uuid

from build import available_memory
from integrated import network, read_state
from integrated_build import NODE, check_executable
from lab import active_state, is_owned_running, loopback_bindings
from prepare import ROOT


HERE = Path(__file__).resolve().parent
EVIDENCE = ROOT / "docs/evidence/P04.01"
LAB = ROOT / ".cache/veritrace-p0307"
SOURCE = LAB / "source/registry"
PORTS = {"registry": 26060, "anvil": 28545, "bcbcti": 18080, "explorer": 15100}
TAR = "/api/v1/TAR"
GENESIS = "0x6cac8f61e9b78bb752d58170ff4c3c264d32bfd0921790a2556069c4446302b3"
CHAIN_ID = 31337
GIB = 1024**3
WHITE = " \t\r\n"
HEADERS = {"content-type", "location", "api-supported-versions", "traceparent", "date", "server"}
READ_RPC = {
    "eth_chainId", "eth_blockNumber", "eth_getBlockByNumber", "eth_getCode", "eth_call",
    "eth_getTransactionReceipt", "eth_getTransactionByHash", "web3_clientVersion", "web3_sha3",
}
ABI = (
    "getChecksum(uint256)", "totalVersions()", "hasVersion(uint256)", "getVersion(bytes32)",
    "hasChecksum(bytes32)", "dataUri(uint256)", "owner()", "push(bytes32)", "Updated(uint256,string)",
)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def at():
    return datetime.now(timezone.utc).isoformat()


def serialize(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def sha(value):
    return hashlib.sha256(value.encode("utf-8") if isinstance(value, str) else value).hexdigest()


def save(name, value):
    (EVIDENCE / name).write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def append(name, value):
    with (EVIDENCE / name).open("a", encoding="utf-8") as target:
        target.write(serialize(value) + "\n")


def parse_i_json(payload):
    def unique(members):
        obj = dict(members)
        if len(obj) != len(members):
            raise ValueError("duplicate names")
        return obj

    def finite(number):
        value = float(number)
        if not math.isfinite(value):
            raise ValueError("invalid or non-finite number")
        return value

    return json.loads(payload, object_pairs_hook=unique, parse_float=finite,
                      parse_int=finite, parse_constant=finite)


def fixtures(run):
    title = f"P04.01 {run[:8]} synthetic authentication failure"
    authentication = {"experiment": run, "dc:title": {"en": title},
                      "dc:description": {"en": "Synthetic denied authentication event, revision 1."},
                      "event": {"outcome": "denied", "actor": "synthetic-service", "attempts": 1},
                      "metadata": {"classification": "synthetic", "source": "fixture"}}
    rows = []
    for version in (1, 2, 3):
        authentication["dc:description"]["en"] = f"Synthetic denied authentication event, revision {version}."
        rows.append({"fixture": f"authentication-v{version}", "inputUtf8": serialize(authentication)})
    config = {"experiment": run, "event": "administrative-configuration-change",
              "change": {"setting": "synthetic-retention-days", "from": 13, "to": 14}}
    manifest = {"experiment": run, "event": "incident-evidence-manifest",
                "evidence": [{"file": "synthetic-event.json", "sha256": sha(rows[0]["inputUtf8"])}]}
    rows.extend([
        {"fixture": "configuration-change", "inputUtf8": "\r\n " + json.dumps(config, indent=2) + " \t\n"},
        {"fixture": "incident-manifest", "inputUtf8": serialize(manifest)},
    ])
    vectors = ROOT / "docs/integrations/runtime/P04_JCS_VECTORS.json"
    rejected = []
    for vector in json.loads(vectors.read_bytes())["vectors"]:
        for index, payload in enumerate(vector["inputs_utf8"], 1):
            row = {"fixture": f"{vector['id']}-{index}", "protocolId": vector["id"],
                   "inputUtf8": payload, "expectedJcsUtf8": vector["expected_jcs_utf8"],
                   "expectedJcsSha256": vector["expected_sha256"]}
            try:
                parse_i_json(payload)
            except ValueError as exc:
                require(row["expectedJcsUtf8"] is None, f"Unexpected JCS rejection for {row['fixture']}")
                rejected.append(dict(row, inputSha256=sha(payload), rejection=str(exc), transmitted=False))
            else:
                require(row["expectedJcsUtf8"] is not None, f"Missing rejection for {row['fixture']}")
                rows.append(row)
    check_executable(NODE, "node")
    command = [str(NODE), str(HERE / "p0401-jcs.mjs")]
    parsed = subprocess.run(command, input=serialize([row["inputUtf8"] for row in rows]).encode("utf-8"),
                            capture_output=True, timeout=15)
    require(parsed.returncode == 0, "Independent JCS checks failed")
    jcs = json.loads(parsed.stdout)
    for row, canonical in zip(rows, jcs.pop("canonical"), strict=True):
        transport = row["inputUtf8"]
        # JsonElement.ToString() uses the raw lexical root span for JSON objects.
        # Only the JSON whitespace outside that span is absent from the checksum input.
        require(isinstance(parse_i_json(transport), dict), "Fixture root must be an object")
        root = transport.strip(WHITE)
        row.update(inputSha256=sha(transport), pinnedRootUtf8=root, pinnedRootSha256=sha(root),
                   jcsUtf8=canonical, jcsSha256=sha(canonical))
        if row.get("protocolId"):
            require(canonical == row["expectedJcsUtf8"] and sha(canonical) == row["expectedJcsSha256"],
                    f"Repository JCS vector differs for {row['fixture']}")
    return {"run": run, "title": title, "vectorsSha256": sha(vectors.read_bytes()),
            "jcsChecks": jcs, "jcsCommand": command, "jcsExitCode": parsed.returncode,
            "valid": rows, "rejectedLocally": rejected}


def exchange(role, method, path, headers, body=None, timeout=12, *, extra_headers=()):
    require(role in PORTS and path.startswith("/"), "Unexpected HTTP target")
    conn = HTTPConnection("127.0.0.1", PORTS[role], timeout=timeout)
    try:
        conn.request(method, path, body=body.encode("utf-8") if body is not None else None, headers=headers)
        response = conn.getresponse()
        raw = response.read(512 * 1024 + 1)
        require(len(raw) <= 512 * 1024, "Evidence response exceeds limit")
        allowlist = HEADERS.union(extra_headers)
        allowed = {k.lower(): v for k, v in response.getheaders() if k.lower() in allowlist}
        return response.status, allowed, raw.decode("utf-8", errors="strict")
    finally:
        conn.close()


def http(label, method, path, body=None, *, role="registry", accept="application/json"):
    require(method == "GET" or role == "registry" and
            ((method == "POST" and path == TAR) or
             (method == "PUT" and re.fullmatch(TAR + r"/urn:tar:eip155\.31337:(?:0x)?[0-9a-fA-F]{40}", path))),
            "Registry operation outside P04.01 scope")
    trace = f"00-{uuid.uuid4().hex}-{uuid.uuid4().hex[:16]}-01"
    headers = {"Accept": accept, "traceparent": trace}
    if body is not None:
        headers.update({"Content-Type": "application/json; charset=utf-8",
                        "Content-Length": str(len(body.encode("utf-8")))})
    entry = {"label": label, "startedAt": at(), "method": method,
             "url": f"http://127.0.0.1:{PORTS[role]}{path}", "headers": headers,
             "bodyUtf8": body, "bodySha256": sha(body) if body is not None else None}
    if method != "GET":
        append("WRITE_INTENTS.jsonl", entry)
    try:
        status, response_headers, response = exchange(role, method, path, headers, body)
        entry.update(status=status, responseHeaders=response_headers,
                     responseUtf8=response, responseSha256=sha(response))
    except (OSError, HTTPException) as exc:
        entry["transportError"] = type(exc).__name__
        raise
    finally:
        entry["finishedAt"] = at()
        append("HTTP_EVIDENCE.jsonl", entry)
    return entry


def rpc(label, method, *params):
    require(method in READ_RPC, "RPC method is outside the read-only allowlist")
    request = {"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)}
    status, _, content = exchange("anvil", "POST", "/", {"Content-Type": "application/json"}, serialize(request))
    data = json.loads(content)
    append("RPC_EVIDENCE.jsonl", {"label": label, "at": at(), "httpStatus": status,
                                  "request": request, "response": data})
    require(status == 200 and data.get("id") == 1 and ("error" in data or "result" in data),
            f"Invalid RPC envelope: {label}")
    return data


def result(label, method, *params):
    data = rpc(label, method, *params)
    require("result" in data, f"RPC did not return a result: {label}")
    return data["result"]


def block(label):
    return int(result(label, "eth_blockNumber"), 16)


def resources():
    return {"at": at(), "availablePhysicalBytes": available_memory(), "freeDiskBytes": shutil.disk_usage(ROOT).free}


def ready(sample):
    return sample["availablePhysicalBytes"] >= 5 * GIB and sample["freeDiskBytes"] >= 30 * GIB


def checkpoint(state, services, summary):
    sample = resources()
    summary["checkpoint"] = {"resources": sample}
    require(ready(sample), "Physical RAM or SSD floor failed at the P04.01 checkpoint")
    require(set(services) == set(PORTS) and all(map(is_owned_running, services.values())),
            "Native service identities are no longer active")
    # Use the existing process-owned network check for the integrated pair and the parent pair.
    bindings = loopback_bindings(state["processes"]) + network(
        {role: {"process": services[role]} for role in ("bcbcti", "explorer")})
    genesis = result("checkpoint-genesis", "eth_getBlockByNumber", "0x0", False)
    chain = int(result("checkpoint-chain-id", "eth_chainId"), 16)
    client = result("checkpoint-client", "web3_clientVersion")
    height = block("checkpoint-height")
    summary["checkpoint"].update(
        processes=services, bindings=bindings, client=client, chainId=chain,
        genesisHash=genesis["hash"], height=height, rpc="http://127.0.0.1:28545/")
    require(genesis["hash"] == GENESIS and chain == CHAIN_ID and client.startswith("anvil/") and height == 0,
            "Native chain differs from the authorized fresh P03.08 identity")
    for role, path in (("registry", "/swagger/v1/swagger.json"), ("bcbcti", "/taxii2"), ("explorer", "/")):
        status, headers, text = exchange(role, "GET", path, {})
        summary["checkpoint"][role] = {"status": status, "headers": headers, "sha256": sha(text)}
        require(status == 200, f"Checkpoint service unavailable: {role}")
        if role == "registry":
            prior = ROOT / "docs/evidence/P03.08/NATIVE_OPENAPI.json"
            require(sha(text) == sha(prior.read_bytes()), "Live Registry OpenAPI differs from P03.08 evidence")
    summary["checkpoint"]["beforeFirstWriteResources"] = resources()
    require(ready(summary["checkpoint"]["beforeFirstWriteResources"]), "Resource floor failed before first write")
    save("RUNTIME_CHECKPOINT.json", summary["checkpoint"])


def tcp_observation(roles, stop, evidence, *, source="registry", destination="anvil"):
    # GetExtendedTcpTable with TCP_TABLE_OWNER_PID_ALL and AF_INET.
    table = ctypes.WinDLL("iphlpapi").GetExtendedTcpTable
    table.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong), ctypes.c_int,
                      ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
    buffer = ctypes.create_string_buffer(128 * 1024)
    while not stop.is_set():
        size = ctypes.c_ulong(len(buffer))
        if table(buffer, ctypes.byref(size), 0, socket.AF_INET, 5, 0) == 0:
            counts = struct.unpack_from("<I", buffer)[0]
            for index in range(counts):
                state, local, lp, remote, rp, pid = struct.unpack_from("<IIIIII", buffer, 4 + index * 24)
                if pid == roles[source]["pid"] and state == 5 and local == remote == 0x0100007F:
                    if socket.ntohs(rp & 0xffff) == PORTS[destination]:
                        evidence.append({"at": at(), "fromPid": pid, "from": f"127.0.0.1:{socket.ntohs(lp & 0xffff)}",
                                         "toPid": roles[destination]["pid"], "to": f"127.0.0.1:{PORTS[destination]}",
                                         "state": "ESTABLISHED"})
                        return
        stop.wait(0.04)


def read_data_member(envelope):
    decoder = json.JSONDecoder()
    match = re.compile(r'[ \t\r\n]*')
    start = match.match(envelope).end() + 1
    while start < len(envelope):
        start = match.match(envelope, start).end()
        key, end = decoder.raw_decode(envelope, start)
        start = match.match(envelope, match.match(envelope, end).end() + 1).end()
        _, end = decoder.raw_decode(envelope, start)
        if key == "data":
            return envelope[start:end]
        start = match.match(envelope, end).end() + 1
    raise RuntimeError("TAR envelope has no data member")


def addr(tar_id):
    match = re.fullmatch(r"urn:tar:eip155\.31337:(?:0x)?([0-9a-fA-F]{40})", tar_id)
    require(match is not None, "TAR ID does not bind the authorized native chain and address")
    return "0x" + match[1].lower()


def eth_call(label, address, selectors, signature, argument="", tag="latest", allow_error=False):
    data = rpc(label, "eth_call", {"to": address, "data": selectors[signature] + argument}, tag)
    require(allow_error or "result" in data, f"Read-only contract call failed: {label}")
    return data


def txs_since(label, before):
    after = block(label + "-after")
    # Every intended operation is sequential. Avoid an unbounded scan if a conflicting writer appears.
    require(before <= after <= before + 8, f"Unexpected block drift while observing {label}: {before} to {after}")
    hashes = []
    for height in range(before + 1, after + 1):
        item = result(f"{label}-block-{height}", "eth_getBlockByNumber", hex(height), False)
        hashes.extend((item["hash"], tx) for tx in item["transactions"])
    return after, hashes


def verify_tx(label, hashes, tar, row, selectors, creation):
    require(len(hashes) == 1, f"Expected exactly one local transaction for {label}, saw {len(hashes)}")
    block_hash, tx_hash = hashes[0]
    tx = result(label + "-transaction", "eth_getTransactionByHash", tx_hash)
    receipt = result(label + "-receipt", "eth_getTransactionReceipt", tx_hash)
    address = addr(tar["id"])
    digest = row["pinnedRootSha256"]
    require(tx["hash"] == receipt["transactionHash"] == tx_hash and
            tx["blockHash"] == receipt["blockHash"] == block_hash and
            tx["blockNumber"] == receipt["blockNumber"] and receipt["status"] == "0x1",
            f"Receipt, success or block inclusion mismatch: {label}")
    v = int(tx["v"], 16)
    chain_id = int(tx["chainId"], 16) if tx.get("chainId") else (v - 35) // 2
    require(chain_id == CHAIN_ID, f"Unexpected transaction chain ID: {label}")
    code = result(label + "-code", "eth_getCode", address, tx["blockNumber"])
    require(code != "0x" and creation.endswith(code[2:]), f"Deployed code differs from pinned creation bytecode: {label}")
    if tx["to"] is None:
        require(tx["input"].startswith("0x" + creation) and receipt["contractAddress"].lower() == address,
                f"Creation transaction does not deploy the TAR contract: {label}")
        args = tx["input"][2 + len(creation):]
        require(args[64:128] == digest, f"Deployment constructor checksum differs: {label}")
    else:
        require(tx["to"].lower() == address and receipt["contractAddress"] is None and
                tx["input"] == selectors["push(bytes32)"] + digest,
                f"Update does not target the TAR contract and checksum: {label}")
    owner = eth_call(label + "-owner", address, selectors, "owner()", tag=tx["blockNumber"])["result"]
    require("0x" + owner[-40:] == tx["from"].lower(), f"Signer and contract owner differ: {label}")
    events = [event for event in receipt["logs"] if event["address"].lower() == address and
              event["topics"][0] == selectors["Updated(uint256,string)"]]
    require(len(events) == 1, f"Expected one pinned Updated event: {label}")
    event = events[0]
    event_index = int(event["topics"][1], 16)
    event_data = bytes.fromhex(event["data"][2:])
    offset = int.from_bytes(event_data[:32], "big")
    length = int.from_bytes(event_data[offset:offset + 32], "big")
    require(event_data[offset + 32:offset + 32 + length].decode("ascii") == "0x" + digest,
            f"Updated event checksum differs: {label}")
    onchain = eth_call(label + "-commitment", address, selectors, "getChecksum(uint256)",
                       f"{event_index:064x}", tx["blockNumber"])["result"]
    total = int(eth_call(label + "-total", address, selectors, "totalVersions()",
                         tag=tx["blockNumber"])["result"], 16)
    require(onchain == "0x" + digest and total == event_index + 1, f"Independent commitment mismatch: {label}")
    return {"hash": tx_hash, "blockHash": block_hash, "height": int(tx["blockNumber"], 16),
            "contract": address, "from": tx["from"], "transactionChainId": chain_id, "receiptStatus": receipt["status"],
            "eventIndex": event_index, "totalVersionsAtBlock": total,
            "codeBytes": (len(code) - 2) // 2, "codeSha256": sha(bytes.fromhex(code[2:])),
            "onchainChecksum": onchain}


def verify_reads(row, tar, directory, data_member):
    identifier = tar["id"]
    key = identifier + ":" + str(tar["version"])
    receipt = str(uuid.UUID(tar["receipt"]))
    label = row["fixture"]
    envelope_paths = {"latest": f"{TAR}/{identifier}", "history": f"{TAR}/version/{key}",
                      "gatewayReceipt": f"{TAR}/tarId/{receipt}", "receipt": f"{TAR}/receipt/{receipt}"}
    envelopes = {}
    for name, path in envelope_paths.items():
        reply = http(f"{label}-{name}", "GET", path)
        require(reply["status"] == 200 and json.loads(reply["responseUtf8"]) == tar,
                f"Read did not reproduce the recorded TAR envelope: {label}-{name}")
        envelopes[name] = {"status": reply["status"], "responseSha256": reply["responseSha256"]}
    text_paths = {"historicalRaw": f"{TAR}/version/raw/{key}",
                  "historicalCanonicalized": f"{TAR}/version/canonicalized/{key}",
                  "receiptRaw": f"{TAR}/receipt/raw/{receipt}",
                  "receiptCanonicalized": f"{TAR}/receipt/canonicalized/{receipt}"}
    reps = {"transport": row["inputUtf8"], "responseData": data_member,
            "jcs": row["jcsUtf8"], "independentPinnedRoot": row["pinnedRootUtf8"],
            "storedFile": (directory / f"{receipt}.json").read_bytes().decode("utf-8")}
    wire = {}
    for name, path in text_paths.items():
        reply = http(f"{label}-{name}", "GET", path, accept="text/plain")
        require(reply["status"] == 200, f"Raw text representation unavailable: {label}-{name}")
        wire[name] = {"status": reply["status"], "contentType": reply["responseHeaders"].get("content-type")}
        reps[name] = reply["responseUtf8"]
    return envelopes, wire, reps


def write_one(row, summary, state, selectors, creation, target=None):
    label = row["fixture"]
    sample = resources()
    append("RESOURCES.jsonl", dict(sample, stage=label + "-before"))
    require(ready(sample), "Resource floor failed before a Registry write")
    require(is_owned_running(state["processes"]["registry"]) and is_owned_running(state["processes"]["anvil"]),
            "Native service process identity changed before write")
    before = block(label + "-before")
    require(before == summary["lastVerifiedHeight"], "Unplanned chain height change before write")
    registry_log = Path(state["directory"]) / "registry.log"
    log_bytes = registry_log.stat().st_size
    try:
        entry = http(label, "PUT" if target else "POST", f"{TAR}/{target}" if target else TAR, row["inputUtf8"])
    except (OSError, HTTPException):
        after, hashes = txs_since(label + "-ambiguous", before)
        summary["ambiguous"] = {"fixture": label, "before": before, "after": after, "transactions": hashes}
        for _, tx_hash in hashes:
            rpc(label + "-ambiguous-receipt", "eth_getTransactionReceipt", tx_hash)
        raise
    after, hashes = txs_since(label, before)
    after_sample = resources()
    append("RESOURCES.jsonl", dict(after_sample, stage=label + "-after"))
    log = {"bytesBefore": log_bytes, "bytesAfter": registry_log.stat().st_size}
    if log["bytesAfter"] > log_bytes:
        with registry_log.open("rb") as source:
            source.seek(log_bytes)
            excerpt = source.read(64 * 1024)
        log["containsRequestTrace"] = entry["headers"]["traceparent"].split("-")[1].encode() in excerpt
        log["levelHeaders"] = [line.decode("ascii") for line in re.findall(rb"(?m)^(?:info|warn|fail|dbug): [A-Za-z0-9.\[\]]+", excerpt)]
    summary["lastAttempt"] = {"fixture": label, "httpStatus": entry["status"], "before": before,
                              "after": after, "transactions": hashes, "registryLog": log}
    require(200 <= entry["status"] < 300, f"Registry write {label} returned HTTP {entry['status']}")
    tar = json.loads(entry["responseUtf8"])
    require(isinstance(tar["version"], int) and tar["data"] == json.loads(row["inputUtf8"]),
            f"Unexpected TAR payload or version: {label}")
    require(not target or tar["id"] == target, f"Update changed TAR identity: {label}")
    tx = verify_tx(label, hashes, tar, row, selectors, creation)
    summary["lastVerifiedHeight"] = after
    envelopes, wire, reps = verify_reads(row, tar, Path(state["directory"]) / "registry",
                                         read_data_member(entry["responseUtf8"]))
    commitment = tx["onchainChecksum"]
    candidates = {name: {"utf8": value, "sha256": sha(value), "onchainMatch": "0x" + sha(value) == commitment}
                  for name, value in reps.items()}
    summary["writes"].append({"fixture": label, "protocolId": row.get("protocolId"), "tar": tar,
                              "before": before, "after": after, "responseStatus": entry["status"],
                              "traceparent": entry["headers"]["traceparent"], "registryLog": log,
                              "tx": tx, "envelopes": envelopes, "textRoutes": wire, "candidates": candidates,
                              "registryMatchesChain": tar["checksum"].lower() == commitment})
    save("RESULTS.json", summary)
    print(f"{label} HTTP {entry['status']} block {after} version {tar['version']} tx {tx['hash']}", flush=True)
    require(ready(after_sample), "Resource floor dropped during the last completed Registry write")
    return tar


def history_and_controls(summary, selectors, fixture_set, main_id):
    primary = [row for row in summary["writes"] if row["tar"]["id"] == main_id]
    address = addr(main_id)
    pinned_tag = hex(summary["lastVerifiedHeight"])
    total = int(eth_call("V01-final-total", address, selectors, "totalVersions()", tag=pinned_tag)["result"], 16)
    summary["history"] = {"atBlock": pinned_tag, "totalVersions": total, "versions": [], "indexes": {}}
    for row in primary:
        tar, tx = row["tar"], row["tx"]
        version = tar["version"]
        reply = http(f"R06-final-history-{version}", "GET", f"{TAR}/version/{main_id}:{version}")
        encoded = http(f"R06-percent-encoded-history-{version}", "GET",
                       f"{TAR}/version/{quote(main_id + ':' + str(version), safe='')}")
        current = http(f"R04-final-latest-{version}", "GET", f"{TAR}/{main_id}") if row is primary[-1] else None
        reverse = eth_call(f"V01-getVersion-{version}", address, selectors, "getVersion(bytes32)",
                           tx["onchainChecksum"][2:], pinned_tag)["result"]
        exists = eth_call(f"V01-hasChecksum-{version}", address, selectors, "hasChecksum(bytes32)",
                          tx["onchainChecksum"][2:], pinned_tag)["result"]
        uri = eth_call(f"V01-dataUri-{version}", address, selectors, "dataUri(uint256)",
                       f"{tx['eventIndex']:064x}", pinned_tag)["result"]
        summary["history"]["versions"].append({
            "apiVersion": version, "receipt": tar["receipt"], "httpStatus": reply["status"],
            "originalEnvelopeMatched": reply["status"] == 200 and json.loads(reply["responseUtf8"]) == tar,
            "encodedMatched": encoded["status"] == 200 and json.loads(encoded["responseUtf8"]) == tar,
            "currentMatched": current is not None and current["status"] == 200 and json.loads(current["responseUtf8"]) == tar,
            "eventIndex": tx["eventIndex"], "reverseIndex": int(reverse, 16), "digestExists": bool(int(exists, 16)),
            "commitment": tx["onchainChecksum"], "dataUriAbiHex": uri,
        })
    for index in [0, 1, 2, total, 2**256 - 1]:
        sublabel = f"V01-index-{index}"
        valid = eth_call(sublabel + "-exists", address, selectors, "hasVersion(uint256)", f"{index:064x}", pinned_tag)
        checksum = eth_call(sublabel, address, selectors, "getChecksum(uint256)", f"{index:064x}", pinned_tag, True)
        summary["history"]["indexes"][str(index)] = {"exists": bool(int(valid["result"], 16)),
                                                     "checksumOrError": checksum.get("result", checksum.get("error"))}
    missing_address = "0x" + sha(summary["run"] + "-absent")[-40:]
    require(result("R09-absent-address-code", "eth_getCode", missing_address, pinned_tag) == "0x",
            "Independent nonexistent address already exists")
    missing_id = "urn:tar:eip155.31337:" + missing_address.removeprefix("0x")
    missing_receipt = str(uuid.uuid5(uuid.NAMESPACE_OID, summary["run"] + "-absent"))
    summary["negative"] = {"missingId": missing_id, "missingReceipt": missing_receipt, "results": {}}
    tests = {
        "nonexistent-tar": f"{TAR}/{missing_id}", "invalid-tar": f"{TAR}/invalid-tar-id",
        "encoded-tar": f"{TAR}/{quote(main_id, safe='')}",
        "nonexistent-receipt": f"{TAR}/receipt/{missing_receipt}", "invalid-receipt": f"{TAR}/receipt/invalid",
        "nonexistent-gateway-receipt": f"{TAR}/tarId/{missing_receipt}", "invalid-gateway-receipt": f"{TAR}/tarId/invalid",
        "no-delimiter": f"{TAR}/version/invalid", "nonnumeric-version": f"{TAR}/version/{main_id}:invalid",
        "nonexistent-version": f"{TAR}/version/{main_id}:{total + 1}",
        "version-zero": f"{TAR}/version/{main_id}:0", "version-negative-one": f"{TAR}/version/{main_id}:-1",
        "version-int32-min": f"{TAR}/version/{main_id}:-2147483648",
        "version-int32-max": f"{TAR}/version/{main_id}:2147483647",
        "version-int32-overflow": f"{TAR}/version/{main_id}:2147483648",
        "wrong-separator": f"{TAR}/version/{main_id}%3B1",
    }
    for label, path in tests.items():
        reply = http("R09-" + label, "GET", path)
        summary["negative"]["results"][label] = {"status": reply["status"], "contentType": reply["responseHeaders"].get("content-type")}
    base = primary[0]
    baseline = fixture_set["valid"][0]["pinnedRootUtf8"]
    trusted = summary["checkpoint"]
    mutated = {
        "modified-content": baseline.replace('"denied"', '"allowed"'),
        "modified-metadata": baseline.replace('"source":"fixture"', '"source":"other-fixture"'),
        "modified-nested-value": baseline.replace('"attempts":1', '"attempts":2'),
    }
    checks = []
    for name, value in {"authentic": baseline, **mutated}.items():
        digest = "0x" + sha(value)
        commitment = summary["history"]["indexes"]["0"]["checksumOrError"]
        checks.append({"case": name, "bytesUtf8": value, "computed": digest, "commitment": commitment,
                       "outcome": "VERIFIED_INTEGRITY" if digest == commitment else "CONTENT_MISMATCH"})
    false_digest = "0x" + sha(b"incorrect expected checksum")
    unavailable = summary["history"]["indexes"][str(total)]
    wrong_genesis = "0x" + sha(b"alternate synthetic genesis")
    checks.extend([
        {"case": "incorrect-checksum", "claimed": false_digest, "authentic": base["tx"]["onchainChecksum"],
         "outcome": "CHECKSUM_MISMATCH" if false_digest != base["tx"]["onchainChecksum"] else "VERIFIED_INTEGRITY"},
        {"case": "incorrect-tar-id", "selected": missing_id, "runtimeCode": "0x", "outcome": "INCORRECT_REFERENCE"},
        {"case": "incorrect-existing-version", "selected": 2, "commitment": summary["history"]["indexes"]["1"]["checksumOrError"],
         "outcome": "INCORRECT_REFERENCE" if summary["history"]["indexes"]["1"]["checksumOrError"] != base["tx"]["onchainChecksum"] else "INDETERMINATE"},
        {"case": "unavailable-onchain-version", "selectedIndex": total, "rpc": unavailable,
         "outcome": "UNAVAILABLE_COMMITMENT" if not unavailable["exists"] and
         isinstance(unavailable["checksumOrError"], dict) else "INDETERMINATE"},
        {"case": "incorrect-genesis", "expectedGenesis": wrong_genesis, "actualGenesis": trusted["genesisHash"],
         "outcome": "INCORRECT_REFERENCE" if wrong_genesis != trusted["genesisHash"] else "INDETERMINATE"},
        {"case": "incomplete-local-proof", "missing": ["trusted checkpoint"], "outcome": "INDETERMINATE",
         "scope": "Partial X06. No full packaged verifier exercised."},
    ])
    summary["tamper"] = checks
    require(block("R09-malformed-before") == summary["lastVerifiedHeight"], "Unexpected height before the malformed input control")
    require(ready(resources()), "Resource floor failed before malformed JSON control")
    malformed = http("R09-malformed-json", "POST", TAR, '{"synthetic":')
    after, hashes = txs_since("R09-malformed-json", summary["lastVerifiedHeight"])
    summary["negative"]["malformedJson"] = {"status": malformed["status"], "heightAfter": after, "transactions": hashes}


def main():
    args = sys.argv[1:]
    require(args in (["--authorized-p0401"], ["--authorized-p0401", "--resume-before-write"]),
            "Explicit --authorized-p0401 is required")
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    # Reserve evidence before any write. A partial run requires manual reconciliation.
    run_file = EVIDENCE / "RUN.json"
    command = [sys.executable, "-B", *sys.argv]
    if "--resume-before-write" in args:
        require(not (EVIDENCE / "WRITE_INTENTS.jsonl").exists(), "A Registry write intent already exists")
        previous = json.loads((EVIDENCE / "RESULTS.json").read_bytes())
        manifest = json.loads(run_file.read_bytes())
        require(previous["status"] == "STOPPED" and not previous["writes"] and previous["run"] == manifest["run"],
                "The previous run is not eligible for a pre-write resume")
        append("PREWRITE_ATTEMPTS.jsonl", {"priorResults": previous, "nextCommand": command, "resumedAt": at()})
        run = manifest["run"]
    else:
        run = str(uuid.uuid4())
        with run_file.open("x", encoding="utf-8") as record:
            record.write(json.dumps({"run": run, "startedAt": at(), "command": command, "nativePorts": PORTS,
                                     "expectedGenesis": GENESIS, "automaticRetry": False,
                                     "scope": "P04.01 synthetic TAR only"}, indent=2) + "\n")
    summary = {"run": run, "writes": [], "socketObservation": [], "status": "IN_PROGRESS"}
    samples = []
    stopped = threading.Event()
    monitor = None
    observed = threading.Event()
    observer = None
    try:
        require(ready(resources()), "Insufficient resources before fixture verification")
        fixture_set = fixtures(run)
        save("SYNTHETIC_FIXTURES.json", fixture_set)
        state, integrated = active_state(), read_state()
        services = dict(state["processes"], **{role: item["process"] for role, item in integrated.items()})
        checkpoint(state, services, summary)
        source_files = ["Contracts/TARContract.cs", "Contracts/ContractDefinition/DCAPv2Definition.cs",
                        "RestApi/Models/V1/TAR.cs", "RestApi/Controllers/V1/TARController.cs"]
        summary["pinnedSources"] = {name: sha((SOURCE / name).read_bytes()) for name in source_files}
        for name, digest in {
            source_files[0]: "b24046804859be1e975386b09916cba3dc295b88ce721f22611a0fc8b88c146d",
            source_files[1]: "edc30def36f26f24cfef1efbbbfc955b18497d3331fc5ca6ee6c1a5dc5904cdd",
            source_files[2]: "5abc1c9c3e9e7b84afc437fc1d3bb8288590c1eb46c8f297def8498eb26dcda3",
        }.items():
            require(summary["pinnedSources"][name] == digest, f"Source fingerprint changed: {name}")
        creation = re.search(r'BYTECODE = "([0-9a-f]+)"', (SOURCE / source_files[1]).read_text("utf-8"))[1]
        selectors = {}
        for signature in ABI:
            signature_hash = result("pinned-abi-" + signature, "web3_sha3", "0x" + signature.encode("ascii").hex())
            selectors[signature] = signature_hash if signature.startswith("Updated") else signature_hash[:10]
        summary["abi"] = {"selectors": selectors, "pinnedCreationSha256": sha(bytes.fromhex(creation))}
        summary["lastVerifiedHeight"] = summary["checkpoint"]["height"]
        starting = state["processes"]
        observer = threading.Thread(target=tcp_observation, args=(starting, observed, summary["socketObservation"]), daemon=True)
        observer.start()

        def watch():
            while not stopped.is_set():
                samples.append(resources())
                stopped.wait(0.5)

        monitor = threading.Thread(target=watch, daemon=True)
        monitor.start()
        primary_id = None
        for index, row in enumerate(fixture_set["valid"]):
            require(all(map(ready, samples)), "Resource monitor observed a floor violation. No further write was sent.")
            tar = write_one(row, summary, state, selectors, creation, primary_id if index in (1, 2) else None)
            if index == 0:
                primary_id = tar["id"]
                observed.set()
                observer.join()
        require(all(map(ready, samples)), "Resource monitor observed a floor violation before history checks")
        history_and_controls(summary, selectors, fixture_set, primary_id)
        summary["final"] = {"height": block("final-height"), "resources": resources(),
                            "sameProcesses": all(map(is_owned_running, services.values())),
                            "genesis": result("final-genesis", "eth_getBlockByNumber", "0x0", False)["hash"]}
        summary["status"] = "COMPLETE"
    except Exception as exc:
        summary.update(status="STOPPED", reason=f"{type(exc).__name__}: {exc}")
        print(summary["reason"], file=sys.stderr, flush=True)
    finally:
        stopped.set()
        observed.set()
        if monitor:
            monitor.join()
        if observer:
            observer.join()
        summary.update(finishedAt=at(), resourceMonitoringSamples=len(samples),
                       floorsPreserved=all(map(ready, samples)) if samples else None)
        save("RESOURCE_MONITOR.json", samples)
        save("RESULTS.json", summary)
    return 0 if summary["status"] == "COMPLETE" and summary["floorsPreserved"] else 1


if __name__ == "__main__":
    sys.exit(main())
