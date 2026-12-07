"""CLAUDE.CORE.COMPELLIO.01 Registry checks on the exact locked DCAP.Web image.

New experiment identifiers (they do not replace any canonical P04 experiment):
  C01-R01  create/read/update/archive round trip with independent chain reads
  C01-J17  exact replay of the 17 P04.01 native checksum fixtures (selected image)
  C01-JCS  P04_JCS_VECTORS inputs, including the invalid J10/J11 inputs
  C01-R09  wire error and request-limit matrix with side-effect accounting
  C01-R04  bounded payload and result-size characterization (no overload)
  C01-R11  chain-unavailable mapping (phase "r11": run only while the lab chain is stopped)

Usage (through scripts/lab.sh evaluate):
  c01_registry.py main --signer 0x...      all phases except r11
  c01_registry.py r11                      while the lab chain container is stopped
  c01_registry.py r11-after --signer 0x... after the chain is started again
Synthetic data only. Writes go to the lab's own chain 31337 and Registry volume.
"""
import json
import sys
import uuid

sys.path.insert(0, "/work/scripts")
import vtlab  # noqa: E402

REG = ("registry-api", 8080)
B = "/api/v1/TAR"
JSON = {"Content-Type": "application/json", "Accept": "application/json"}
TEXT = {"Accept": "text/plain"}
WS = " \t\r\n"


def arg(name, default=None):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else default


class Lab:
    def __init__(self, phase):
        self.run = str(uuid.uuid4())
        self.rec = vtlab.Recorder("C01_REGISTRY_HTTP.jsonl", self.run)
        self.phase = phase

    def h(self, exp, label, method, path, body=None, headers=None, timeout=180):
        return vtlab.http(self.rec, label, *REG, method, path, body, headers, timeout, exp)

    def post(self, exp, label, body, headers=JSON):
        return self.h(exp, label, "POST", B, body, headers)

    def put(self, exp, label, tar_id, body):
        return self.h(exp, label, "PUT", f"{B}/{tar_id}", body, JSON)

    def height(self, label, exp):
        return vtlab.block_number(self.rec, label, exp)

    def count(self, exp, label, marker):
        r = self.h(exp, label, "POST", B + "/find", json.dumps({"m": marker}), JSON)
        return len(json.loads(r["text"])) if r["status"] == 200 else 0 if r["status"] == 404 else None


def tar_of(resp):
    if resp["status"] != 201:
        return None
    try:
        return json.loads(resp["text"])
    except ValueError:
        return None


def candidates(transport, raw_route):
    trimmed = transport.strip(WS)
    try:
        jcs = vtlab.jcs_text(transport)
    except (vtlab.JcsError, ValueError) as exc:
        jcs = None
        jcs_error = str(exc)
    else:
        jcs_error = None
    return {"transport": vtlab.sha(transport), "trimmedTransport": vtlab.sha(trimmed),
            "rawRoute": vtlab.sha(raw_route) if raw_route is not None else None,
            "rfc8785": vtlab.sha(jcs) if jcs is not None else None, "rfc8785Error": jcs_error,
            "transportIsTrimmed": trimmed == transport, "transportIsJcs": jcs == transport}


def match(checksum_hex, cands):
    c = (checksum_hex or "").lower().removeprefix("0x")
    return sorted(k for k, v in cands.items() if isinstance(v, str) and v == c)


def commit_record(lab, exp, label, transport, tar, signer, version_index):
    address = tar["id"].split(":")[-1]
    raw = lab.h(exp, label + "-raw", "GET", f"{B}/version/raw/{tar['id']}:{tar['version']}", headers=TEXT)
    canon = lab.h(exp, label + "-canonicalized", "GET",
                  f"{B}/version/canonicalized/{tar['id']}:{tar['version']}", headers=TEXT)
    view = vtlab.chain_view(lab.rec, label + "-chain", address, version_index + 1, exp)
    onchain = view["checksums"][version_index]
    cands = candidates(transport, raw["text"] if raw["status"] == 200 else None)
    return {"label": label, "tarId": tar["id"], "receipt": tar["receipt"], "version": tar["version"],
            "registryChecksum": tar["checksum"].lower(), "onchainChecksum": onchain,
            "registryEqualsChain": tar["checksum"].lower() == (onchain or "").lower(),
            "ownerIsLabSigner": (view["owner"] or "").lower() == (signer or "").lower(),
            "totalVersions": view["totalVersions"], "contractCodeSha256": view["codeSha256"],
            "rawRouteStatus": raw["status"], "rawRouteContentType": raw["headers"].get("content-type"),
            "canonicalizedEqualsRaw": canon["body"] == raw["body"],
            "candidates": cands, "onchainMatches": match(onchain, cands)}


def r01(lab, signer):
    exp, marker = "C01-R01", lab.run
    v1 = json.dumps({"m": marker, "z-last": "synthetic", "a-first": {"n": 1, "e": 1.50},
                     "dc:title": {"en": "C01 synthetic round trip"}}, indent=2)
    out = {"experiment": exp, "intent": "Create, read, update and archive one synthetic TAR; verify chain binding"}
    h0 = lab.height("r01-h0", exp)
    created = lab.post(exp, "r01-create", v1)
    tar = tar_of(created)
    out["createStatus"] = created["status"]
    out["createLocation"] = created["headers"].get("location")
    if not tar:
        out["result"] = "FAIL"
        return out
    out["v1"] = commit_record(lab, exp, "r01-v1", v1, tar, signer, 0)
    tid = tar["id"]
    reads = {"byId": f"{B}/{tid}", "byReceipt": f"{B}/tarId/{tar['receipt']}",
             "receiptRoute": f"{B}/receipt/{tar['receipt']}", "version1": f"{B}/version/{tid}:1"}
    out["reads"] = {k: lab.h(exp, "r01-read-" + k, "GET", p, headers=JSON)["status"] for k, p in reads.items()}
    out["receiptRaw"] = lab.h(exp, "r01-receipt-raw", "GET", f"{B}/receipt/raw/{tar['receipt']}", headers=TEXT)["status"]
    v2 = json.dumps({"m": marker, "revision": 2, "a-first": {"n": 2}}, indent=1)
    upd = lab.put(exp, "r01-update", tid, v2)
    out["updateStatus"] = upd["status"]
    t2 = tar_of(upd)
    if t2:
        out["v2"] = commit_record(lab, exp, "r01-v2", v2, t2, signer, 1)
        latest = json.loads(lab.h(exp, "r01-latest", "GET", f"{B}/{tid}", headers=JSON)["text"])
        out["latestVersionAfterUpdate"] = latest.get("version")
        out["version1StillServed"] = json.loads(
            lab.h(exp, "r01-v1-after", "GET", f"{B}/version/{tid}:1", headers=JSON)["text"]).get("checksum", "").lower() \
            == out["v1"]["registryChecksum"]
    arch = lab.h(exp, "r01-archive", "DELETE", f"{B}/{tid}", headers=JSON)
    out["archiveStatus"] = arch["status"]
    out["readAfterArchiveStatus"] = lab.h(exp, "r01-after-archive", "GET", f"{B}/{tid}", headers=JSON)["status"]
    out["blocksAdvanced"] = lab.height("r01-h1", exp) - h0
    ok = (created["status"] == 201 and out["v1"]["registryEqualsChain"] and out["v1"]["ownerIsLabSigner"]
          and all(s == 200 for s in out["reads"].values()) and t2 and out["v2"]["registryEqualsChain"]
          and out["v2"]["totalVersions"] == 2 and out["latestVersionAfterUpdate"] == 2 and out["version1StillServed"])
    out["result"] = "PASS" if ok else "FAIL"
    return out


def j17(lab, signer):
    exp = "C01-J17"
    fx = json.load(open("/work/fixtures/P04_01_CHECKSUM_REPLAY.json", encoding="utf-8"))
    rows, family = [], {}
    for f in fx["fixtures"]:
        body = f["transportUtf8"]
        base = f["fixture"].rsplit("-v", 1)[0]
        if f["isUpdate"]:
            prior = family[base]
            resp = lab.put(exp, "j17-" + f["fixture"], prior["id"], body)
        else:
            resp = lab.post(exp, "j17-" + f["fixture"], body)
        tar = tar_of(resp)
        row = {"fixture": f["fixture"], "status": resp["status"]}
        if tar:
            family[base] = tar
            rec = commit_record(lab, exp, "j17-" + f["fixture"], body, tar, signer, tar["version"] - 1)
            row.update(rec)
            row["equalsNativeStoredSha256"] = rec["onchainChecksum"].lower().removeprefix("0x") == f["nativeStoredSha256"]
            row["nativeOnchainMatchingCandidates"] = f["nativeOnchainMatchingCandidates"]
        rows.append(row)
    ok = [r for r in rows if r.get("registryEqualsChain")]
    summary = {
        "fixtures": len(rows), "created": sum(1 for r in rows if r["status"] == 201),
        "registryEqualsChain": len(ok),
        "onchainEqualsNativeStoredSha256": sum(1 for r in rows if r.get("equalsNativeStoredSha256")),
        "onchainEqualsTrimmedTransport": sum(1 for r in rows if "trimmedTransport" in r.get("onchainMatches", [])),
        "onchainEqualsExactTransport": sum(1 for r in rows if "transport" in r.get("onchainMatches", [])),
        "onchainEqualsRawRoute": sum(1 for r in rows if "rawRoute" in r.get("onchainMatches", [])),
        "onchainEqualsRfc8785": sum(1 for r in rows if "rfc8785" in r.get("onchainMatches", [])),
        "canonicalizedRouteEqualsRaw": sum(1 for r in rows if r.get("canonicalizedEqualsRaw")),
        "fixturesWhoseInputIsAlreadyJcs": sorted(r["fixture"] for r in rows if r.get("candidates", {}).get("transportIsJcs")),
    }
    return {"experiment": exp, "intent": "Replay exact P04.01 native fixture bytes on the selected image",
            "fixtureSource": fx["source"], "fixtureSourceSha256": fx["sourceSha256"], "summary": summary,
            "result": "PASS" if summary["onchainEqualsNativeStoredSha256"] == len(rows) == summary["created"] else "FAIL",
            "rows": rows}


def jcs_vectors(lab, signer):
    exp = "C01-JCS"
    vec = json.load(open("/work/fixtures/P04_JCS_VECTORS.json", encoding="utf-8"))
    rows = []
    for v in vec["vectors"]:
        for i, body in enumerate(v["inputs_utf8"], 1):
            label = f"jcs-{v['id']}-{i}"
            try:
                local = vtlab.jcs_text(body)
                local_ok = local == v["expected_jcs_utf8"] and vtlab.sha(local) == v["expected_sha256"]
            except (vtlab.JcsError, ValueError) as exc:
                local, local_ok = None, v["expected_jcs_utf8"] is None
            h0 = lab.height(label + "-h0", exp)
            resp = lab.post(exp, label, body)
            tar = tar_of(resp)
            row = {"vector": v["id"], "input": i, "inputUtf8": body, "rfc8785Valid": v["expected_jcs_utf8"] is not None,
                   "localJcsAgreesWithVector": local_ok, "status": resp["status"],
                   "responseExcerpt": None if tar else resp["text"][:300]}
            if tar:
                rec = commit_record(lab, exp, label, body, tar, signer, 0)
                row.update({k: rec[k] for k in ("tarId", "registryChecksum", "onchainChecksum", "registryEqualsChain",
                                                "onchainMatches", "candidates", "canonicalizedEqualsRaw")})
                row["onchainEqualsExpectedJcs"] = (v["expected_sha256"] or "") == rec["onchainChecksum"].lower().removeprefix("0x")
            row["blocksAdvanced"] = lab.height(label + "-h1", exp) - h0
            rows.append(row)
    return {"experiment": exp, "intent": "Characterize the committed representation for every vector input",
            "vectorFileSha256": vtlab.sha(open("/work/fixtures/P04_JCS_VECTORS.json", "rb").read()),
            "localJcsSelfTest": all(r["localJcsAgreesWithVector"] for r in rows),
            "acceptedInvalidRfc8785Inputs": [f"{r['vector']}-{r['input']}" for r in rows if not r["rfc8785Valid"] and r["status"] == 201],
            "rejectedInputs": [f"{r['vector']}-{r['input']}:{r['status']}" for r in rows if r["status"] != 201],
            "validInputsCommittedAsJcs": sum(1 for r in rows if r["rfc8785Valid"] and r.get("onchainEqualsExpectedJcs")),
            "validInputs": sum(1 for r in rows if r["rfc8785Valid"]),
            "rows": rows}


def r09(lab):
    exp, marker = "C01-R09", lab.run
    absent_addr = "0x" + "0" * 39 + "1"
    absent_id = f"urn:tar:eip155.31337:{absent_addr}"
    cases = [
        ("malformed-json", "POST", B, '{"m":', JSON),
        ("empty-body", "POST", B, "", JSON),
        ("text-plain", "POST", B, json.dumps({"m": marker}), {"Content-Type": "text/plain"}),
        ("no-content-type", "POST", B, json.dumps({"m": marker}), {}),
        ("nan-literal", "POST", B, '{"x":NaN}', JSON),
        ("depth-65", "POST", B, "[" * 65 + "]" * 65, JSON),
        ("trailing-garbage", "POST", B, '{"m":"x"} {}', JSON),
        ("body-over-30MB", "POST", B, '{"m":"' + "a" * 30_000_000 + '"}', JSON),
        ("find-array-body", "POST", B + "/find", "[]", JSON),
        ("find-non-string", "POST", B + "/find", '{"a":1}', JSON),
        ("find-empty-object", "POST", B + "/find", "{}", JSON),
        ("find-no-match", "POST", B + "/find", json.dumps({"m": str(uuid.uuid4())}), JSON),
        ("get-absent-tar", "GET", f"{B}/{absent_id}", None, JSON),
        ("get-absent-receipt", "GET", f"{B}/tarId/{uuid.uuid4()}", None, JSON),
        ("get-receipt-wrong-length", "GET", f"{B}/tarId/abc", None, JSON),
        ("version-no-colon", "GET", f"{B}/version/abc", None, JSON),
        ("version-not-number", "GET", f"{B}/version/{absent_id}:x", None, JSON),
        ("version-absent", "GET", f"{B}/version/{absent_id}:99", None, JSON),
        ("put-absent", "PUT", f"{B}/{absent_id}", json.dumps({"m": marker}), JSON),
        ("put-malformed", "PUT", f"{B}/{absent_id}", '{"m":', JSON),
        ("patch-method", "PATCH", f"{B}/{absent_id}", "{}", JSON),
        ("unknown-api-version", "GET", f"/api/v9/TAR/{absent_id}", None, JSON),
    ]
    rows = []
    for name, method, path, body, headers in cases:
        h0 = lab.height(f"r09-{name}-h0", exp)
        r = lab.h(exp, "r09-" + name, method, path, body, headers)
        h1 = lab.height(f"r09-{name}-h1", exp)
        rows.append({"case": name, "method": method, "path": path if len(path) < 120 else path[:120] + "...",
                     "requestBytes": None if body is None else len(body.encode()), "status": r["status"],
                     "contentType": r["headers"].get("content-type"), "transportError": r["error"],
                     "bodyExcerpt": r["text"][:300], "blocksAdvanced": None if h1 is None or h0 is None else h1 - h0})
    return {"experiment": exp, "intent": "Record exact wire status, media type and side effects for invalid input",
            "sideEffectsObserved": [r["case"] for r in rows if r["blocksAdvanced"]], "rows": rows}


def r04(lab, signer):
    exp = "C01-R04"
    marker = "r04-" + lab.run
    out = {"experiment": exp, "intent": "Bounded payload and result-size characterization; no concurrency, no overload"}
    sizes = []
    for kib in (1, 64, 1024):
        body = json.dumps({"m": marker, "pad": "s" * (kib * 1024 - 80)})
        resp = lab.post(exp, f"r04-payload-{kib}k", body)
        tar = tar_of(resp)
        row = {"payloadBytes": len(body), "status": resp["status"], "createMs": resp["ms"]}
        if tar:
            rec = commit_record(lab, exp, f"r04-payload-{kib}k", body, tar, signer, 0)
            row.update({"registryEqualsChain": rec["registryEqualsChain"], "onchainMatches": rec["onchainMatches"]})
            g = lab.h(exp, f"r04-get-{kib}k", "GET", f"{B}/{tar['id']}", headers=JSON)
            row.update({"getStatus": g["status"], "getBytes": len(g["body"]), "getMs": g["ms"]})
        sizes.append(row)
    out["payloads"] = sizes
    series = []
    created = 0
    for target in (5, 15, 30):
        while created < target:
            lab.post(exp, f"r04-fill-{created}", json.dumps({"m": marker, "n": created}))
            created += 1
        f = lab.h(exp, f"r04-find-{target}", "POST", B + "/find", json.dumps({"m": marker}), JSON)
        everything = lab.h(exp, f"r04-find-all-{target}", "POST", B + "/find", json.dumps({"m": "\""}), JSON)
        series.append({"markerRecords": target, "findStatus": f["status"], "findResults": len(json.loads(f["text"])) if f["status"] == 200 else 0,
                       "findBytes": len(f["body"]), "findMs": f["ms"],
                       "findAllStatus": everything["status"], "findAllResults": len(json.loads(everything["text"])) if everything["status"] == 200 else 0,
                       "findAllBytes": len(everything["body"]), "findAllMs": everything["ms"]})
    out["findSeries"] = series
    out["findHasLimitOrPaging"] = False if series and series[-1]["findResults"] >= 30 else None
    out["note"] = ("find is a substring match over each stored root text; a one-character filter returns every "
                   "TAR including the 1 MiB payload. No server-side limit or paging parameter exists in the pinned source.")
    return out


def limits(lab):
    """Declared-length probe: send headers announcing 30,000,001 bytes plus 1 KiB, then read."""
    import socket
    exp = "C01-R09"
    declared = 30_000_001
    head = (f"POST {B} HTTP/1.1\r\nHost: registry-api:8080\r\nContent-Type: application/json\r\n"
            f"Content-Length: {declared}\r\nConnection: close\r\n\r\n").encode()
    h0 = lab.height("r09-limit-h0", exp)
    s = socket.create_connection(REG, timeout=30)
    s.sendall(head + b'{"m":"' + b"a" * 1024)
    data = b""
    try:
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    except OSError as exc:
        data += f"\n<recv error {exc}>".encode()
    s.close()
    status_line = data.split(b"\r\n", 1)[0].decode("latin-1")
    out = {"case": "declared-length-over-30MB", "declaredContentLength": declared, "bytesActuallySent": len(head) + 1030,
           "statusLine": status_line, "responseExcerpt": data[:400].decode("utf-8", "replace"),
           "blocksAdvanced": lab.height("r09-limit-h1", exp) - h0}
    lab.rec.write({"kind": "raw-socket", "experiment": exp, "label": "r09-declared-length-over-30MB", **out})
    return out


def r11(lab):
    exp = "C01-R11"
    body = json.dumps({"m": "r11-" + lab.run, "note": "submitted while the lab chain container is stopped"})
    before = lab.count(exp, "r11-count-before", "r11-" + lab.run)
    resp = lab.post(exp, "r11-create-chain-down", body)
    t2 = lab.put(exp, "r11-update-absent-chain-down", "urn:tar:eip155.31337:0x" + "0" * 39 + "1", body)
    after = lab.count(exp, "r11-count-after", "r11-" + lab.run)
    out = {"experiment": exp, "intent": "Map a pre-request chain outage to the Registry wire response",
           "chainReachable": lab.height("r11-chain-probe", exp) is not None,
           "createStatus": resp["status"], "createContentType": resp["headers"].get("content-type"),
           "createMs": resp["ms"], "createBodySha256": vtlab.sha(resp["body"]),
           "createBodyFirstLine": resp["text"].splitlines()[0][:300] if resp["text"] else "",
           "updateAbsentStatus": t2["status"], "indexedBefore": before, "indexedAfter": after,
           "marker": "r11-" + lab.run}
    vtlab.write_json("C01_R11_DURING.json", out)
    return out


def main():
    phase = sys.argv[1] if len(sys.argv) > 1 else "main"
    signer = arg("--signer")
    lab = Lab(phase)
    if phase == "r11":
        print(json.dumps(r11(lab), indent=2))
        return
    if phase == "limits":
        out = limits(lab)
        vtlab.write_json("C01_R09_LIMIT.json", out)
        print(json.dumps(out, indent=2))
        return
    if phase == "r11-after":
        during = json.load(open(vtlab.EVIDENCE + "/C01_R11_DURING.json"))
        out = {"experiment": "C01-R11-after", "height": lab.height("r11a-height", "C01-R11"),
               "indexedAfterRestart": lab.count("C01-R11", "r11a-count", during["marker"])}
        probe = tar_of(lab.post("C01-R11", "r11a-recovery-create", json.dumps({"m": "r11-recovery-" + lab.run})))
        out["recoveryCreate"] = commit_record(lab, "C01-R11", "r11a-recovery", json.dumps({"m": "r11-recovery-" + lab.run}),
                                              probe, signer, 0) if probe else None
        vtlab.write_json("C01_R11_AFTER.json", out)
        print(json.dumps(out, indent=2))
        return
    results = {"run": lab.run, "startedAt": vtlab.now(), "image": "ghcr.io/compellio/dcap-web@sha256:3784b77cf3e416f0d289b357ecd01be08916c66d6479be13a7e87927ed2569b7",
               "chainId": int(vtlab.rpc(lab.rec, "chain-id", "eth_chainId", [])["result"], 16)}
    for name, fn in (("R01", lambda: r01(lab, signer)), ("J17", lambda: j17(lab, signer)),
                     ("JCS", lambda: jcs_vectors(lab, signer)), ("R09", lambda: r09(lab)),
                     ("R04", lambda: r04(lab, signer))):
        try:
            results[name] = fn()
        except Exception as exc:  # keep partial evidence, never invent a result
            results[name] = {"result": "ERROR", "error": f"{type(exc).__name__}: {exc}"}
        vtlab.write_json("C01_REGISTRY_RESULTS.json", results)
        print(name, json.dumps({k: v for k, v in results[name].items() if k not in ("rows", "payloads", "findSeries", "v1", "v2")})[:900], flush=True)
    results["finishedAt"] = vtlab.now()
    vtlab.write_json("C01_REGISTRY_RESULTS.json", results)


if __name__ == "__main__":
    main()
