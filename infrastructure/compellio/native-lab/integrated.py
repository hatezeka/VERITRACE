"""Manage only the P03.09 children of the existing, independently owned native lab."""

import argparse
import ctypes
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
from urllib.parse import quote
import uuid

from build import budgeted_command
from integrated_build import (
    BCBCTI_PUBLISH, EVIDENCE, EXPLORER_PATCHED, HOME_LAB, MANIFEST, NODE, SDK,
    check_executable, floor_checkpoint, native_environment,
)
from lab import (
    HOST, KERNEL, active_state, health as standalone_health, is_owned_running,
    launch, process_memory, runtime_environment, stop_process, timestamp, wait_for,
)
from prepare import ROOT, digest, lab_path, save_json


STATE = HOME_LAB / "active-integrated.json"
MEDIA_TYPE = "application/taxii+json;version=2.1"


def read_state():
    path = lab_path(STATE)
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}


def get(port, path, accept=None, trace=None):
    connection = http.client.HTTPConnection(HOST, port, timeout=5)
    try:
        headers = {"Accept": accept} if accept else {}
        if trace:
            headers["traceparent"] = trace
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        body = response.read(4 * 1024 * 1024 + 1)
        if len(body) > 4 * 1024 * 1024:
            raise RuntimeError(f"Read-only response is too large: {path}")
        return {"path":path,"status":response.status,"contentType":response.getheader("Content-Type",""),
                "bytes":len(body)}, body
    finally:
        connection.close()


def check_bcbcti(state):
    port = MANIFEST["bcbcti"]["port"]
    checks = []
    documents = {}
    for path in ("/taxii2", "/api", "/api/collections"):
        check, body = get(port, path, MEDIA_TYPE)
        if check["status"] != 200 or not check["contentType"].lower().startswith("application/taxii+json"):
            raise RuntimeError(f"TAXII readiness check failed: {check}")
        documents[path] = json.loads(body)
        check["responseKeys"] = sorted(documents[path])
        checks.append(check)
    collections = documents["/api/collections"].get("collections", [])
    if not collections or not isinstance(collections[0].get("id"), str):
        raise RuntimeError("TAXII did not advertise a collection for the manifest check")
    path = "/api/collections/" + quote(collections[0]["id"], safe="") + "/manifest"
    manifest, body = get(port, path, MEDIA_TYPE)
    if manifest["status"] != 200 or not manifest["contentType"].lower().startswith("application/taxii+json"):
        raise RuntimeError(f"TAXII manifest readiness check failed: {manifest}")
    result = json.loads(body)
    manifest.update({"responseKeys":sorted(result),"objectCount":len(result.get("objects",[]))})
    missing, _ = get(port, "/api/collections/p0309-absent-collection/manifest", MEDIA_TYPE)
    alternate, _ = get(port, "/taxii2", "application/taxii+json")
    openapi, raw = get(port, "/openapi/v1.json", "application/json")
    if openapi["status"] == 200:
        document = json.loads(raw)
        openapi.update({"version":document["openapi"],"pathCount":len(document["paths"]),
                        "sha256":hashlib.sha256(raw).hexdigest()})
        lab_path(EVIDENCE/"BCBCTI_OPENAPI.json").write_bytes(raw)
    report = {
        "at":timestamp(),"process":state["process"],"baseUrl":f"http://{HOST}:{port}",
        "readOnlyChecks":checks+[manifest],"discovery":documents["/taxii2"],
        "collectionIds":[collection["id"] for collection in collections],"absentManifest":missing,
        "unversionedAccept":alternate,"openApi":openapi,"registryConfiguration":state["configuration"],
        "registryConnectivity":"Configured real client. Empty COLLECTIONS and manifest do not require an outbound Registry request.",
        "workingSet":process_memory(state["process"]),"dataDirectory":state["dataDirectory"],
    }
    save_json(EVIDENCE/"bcbcti-health.json",report)
    return report


def check_explorer(state):
    port = MANIFEST["explorer"]["port"]
    index, body = get(port, "/", "text/html")
    if index["status"] != 200 or not index["contentType"].startswith("text/html") or b"/_next/" not in body:
        raise RuntimeError(f"Asset Explorer did not serve its production page: {index}")
    receipt = str(uuid.uuid4())
    trace_id = uuid.uuid4().hex
    trace = f"00-{trace_id}-{uuid.uuid4().hex[:16]}-01"
    registry_path = "/api/v1/TAR/receipt/" + receipt
    proxy, proxy_body = get(port, "/api/proxy" + registry_path, "application/json", trace)
    direct, direct_body = get(26060, registry_path, "application/json")
    verified = False
    trace_matched = False
    if proxy["status"] == direct["status"]:
        try:
            proxy_json = json.loads(proxy_body)
            direct_json = json.loads(direct_body)
            verified = (isinstance(proxy_json,dict) and isinstance(direct_json,dict)
                        and all(key in proxy_json and proxy_json[key]==direct_json.get(key)
                                for key in ("status","title")))
            trace_matched = trace_id in proxy_json.get("traceId","").split("-") if verified else False
        except ValueError:
            verified = False
    evidence = {"at":timestamp(),"process":state["process"],"baseUrl":f"http://{HOST}:{port}",
                "index":index,"indexSha256":hashlib.sha256(body).hexdigest(),"proxy":proxy,
                "directRegistry":direct,"structuredProblemMatches":verified,"forwardedTraceProven":trace_matched,
                "registryConfiguration":state["configuration"],"workingSet":process_memory(state["process"])}
    save_json(EVIDENCE/"explorer-health.json",evidence)
    return evidence


def native_dependencies():
    established = standalone_health(active_state())
    prior = json.loads((ROOT / "docs/evidence/P03.08/NATIVE_RUNTIME_EVIDENCE.json").read_text(encoding="utf-8"))
    original = prior["runtime"]["final"]["chain"]["genesisHash"]
    if established["chain"]["genesisHash"] != original:
        raise RuntimeError("The native Anvil genesis differs from the preserved P03.08 chain")
    return established


def network(roles):
    expected = {record["process"]["pid"]:MANIFEST[name]["port"] for name,record in roles.items()}
    found = {}
    lines = subprocess.check_output(["netstat.exe","-ano"],text=True,timeout=12).splitlines()
    for line in lines:
        columns = line.split()
        if not columns or columns[0] not in {"TCP","UDP"} or not columns[-1].isdigit():
            continue
        pid = int(columns[-1])
        if pid not in expected:
            continue
        if columns[0]=="UDP":
            raise RuntimeError(f"Unexpected UDP bind for integrated PID {pid}: {columns[1]}")
        if columns[3]=="LISTENING":
            if columns[1]!=f"{HOST}:{expected[pid]}":
                raise RuntimeError(f"Unexpected listener for integrated PID {pid}: {columns[1]}")
            found[pid]=columns[1]
        elif columns[2] not in {"0.0.0.0:0","[::]:0"} and not columns[2].startswith((HOST+":","[::1]:")):
            raise RuntimeError(f"Unexpected external peer for integrated PID {pid}: {columns[2]}")
    if set(found)!=set(expected):
        raise RuntimeError("The expected process-owned loopback listeners were not observed")
    return [{"pid":pid,"localAddress":address} for pid,address in sorted(found.items())]


def health():
    established = native_dependencies()
    roles = read_state()
    report = {"at":timestamp(),"native":established,"resources":floor_checkpoint(),"services":{}}
    for role,state in roles.items():
        if not is_owned_running(state["process"]):
            continue
        report["services"][role]=(check_bcbcti if role=="bcbcti" else check_explorer)(state)
    report["bindings"]=network({name:state for name,state in roles.items() if name in report["services"]})
    save_json(EVIDENCE/"integrated-health.json",report)
    return report


def ensure_port(port):
    for line in subprocess.check_output(["netstat.exe","-ano"],text=True,timeout=12).splitlines():
        cols = line.split()
        if cols and cols[0]=="TCP" and cols[3]=="LISTENING" and cols[1].rsplit(":",1)[-1]==str(port):
            raise RuntimeError(f"Integrated TCP port is already occupied: {cols[1]}")
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as probe:
        probe.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
        probe.bind((HOST,port))


def start(name):
    before = native_dependencies()
    roles = read_state()
    if name in roles and is_owned_running(roles[name]["process"]):
        raise RuntimeError(f"The recorded {name} process is already running")
    floor_checkpoint()
    port = MANIFEST[name]["port"]
    ensure_port(port)
    folder = lab_path(HOME_LAB/"runs"/f"{name}-{uuid.uuid4().hex[:10]}")
    folder.mkdir(parents=True)
    environment = runtime_environment(folder)
    local_url = f"http://{HOST}:{port}/"
    if name=="bcbcti":
        check_executable(SDK,"sdk10")
        publication = json.loads(lab_path(EVIDENCE/"bcbcti-publication.json").read_text(encoding="utf-8"))
        if publication["sourceCommit"] != MANIFEST[name]["commit"]:
            raise RuntimeError("BCBCTI publication does not match the pinned source")
        for file,expected in publication["files"].items():
            if digest(lab_path(BCBCTI_PUBLISH/file),"sha256")!=expected:
                raise RuntimeError(f"BCBCTI publication changed: {file}")
        data = folder/"taxii-state"
        data.mkdir()
        environment.update(
            DOTNET_ROOT=str(SDK.parent), ASPNETCORE_URLS=local_url.rstrip("/"),
            ASPNETCORE_ENVIRONMENT="Development", DOTNET_ENVIRONMENT="Development",
            RegistryApi__ServiceUrl=MANIFEST["registry"]+"/", RegistryApi__Mock="false",
            BCBCTI__Storage__Provider="FileSystem", BCBCTI__Storage__FileSystem__BasePath=str(data),
            BCBCTI__Storage__FileSystem__PublicBaseUrl=local_url,
            BCBCTI__Ingestion__MaxConcurrentIngestions="1",
        )
        effective = {key:environment[key] for key in ("ASPNETCORE_URLS","RegistryApi__ServiceUrl","RegistryApi__Mock",
                     "BCBCTI__Storage__Provider","BCBCTI__Storage__FileSystem__BasePath",
                     "BCBCTI__Storage__FileSystem__PublicBaseUrl","BCBCTI__Ingestion__MaxConcurrentIngestions")}
        executable, args, cwd = SDK, [str(BCBCTI_PUBLISH/publication["assembly"])], BCBCTI_PUBLISH
        route, ready = "/taxii2", check_bcbcti
    else:
        check_executable(NODE,"node")
        publication = json.loads(lab_path(EVIDENCE/"explorer-publication.json").read_text(encoding="utf-8"))
        for file,expected in publication["files"].items():
            if digest(lab_path(EXPLORER_PATCHED/file),"sha256")!=expected:
                raise RuntimeError(f"Asset Explorer publication changed: {file}")
        if not publication["fullAuditClean"] or not publication["productionAuditClean"]:
            raise RuntimeError("Asset Explorer does not have a passing full and production audit")
        configuration = publication["configuration"]
        environment.update(configuration, NODE_ENV="production", NEXT_TELEMETRY_DISABLED="1")
        executable = NODE
        args = [str(EXPLORER_PATCHED/"node_modules/next/dist/bin/next"),"start","--hostname",HOST,"--port",str(port)]
        cwd, data, effective, route, ready = EXPLORER_PATCHED, folder, configuration, "/", check_explorer
    process = launch(executable,args,cwd,environment,folder/"service.log")
    state = {"process":process,"started":timestamp(),"dataDirectory":str(data),"runDirectory":str(folder),
             "configuration":effective,"assemblyOrBuildId":publication.get("sha256",publication.get("buildId"))}
    roles[name]=state
    save_json(STATE,roles)
    try:
        def ready_status():
            return True if get(port,route,MEDIA_TYPE if name=="bcbcti" else None)[0]["status"]==200 else None
        wait_for(ready_status,process,timeout=25)
        result=ready(state)
        network({name:state})
        after=native_dependencies()
        if before["chain"]!=after["chain"] or before["processes"]!=after["processes"]:
            raise RuntimeError("The existing native dependency chain or process identities changed")
        print(json.dumps(result),flush=True)
    except BaseException:
        stop_process(process)
        raise


def browser_check():
    state = read_state().get("explorer")
    if not state or not is_owned_running(state["process"]):
        raise RuntimeError("The audited Explorer must be serving before the browser check")
    check_executable(NODE,"node")
    candidates = [
        Path(os.environ.get("ProgramFiles(x86)",r"C:\Program Files (x86)"))/"Microsoft/Edge/Application/msedge.exe",
        Path(os.environ.get("ProgramFiles",r"C:\Program Files"))/"Google/Chrome/Application/chrome.exe",
    ]
    browser = next((path for path in candidates if path.is_file()),None)
    if browser is None:
        raise RuntimeError("No installed Edge or Chrome executable was found")
    driver = Path(__file__).with_name("browser-check.mjs")
    report = budgeted_command("explorer-browser",[NODE,driver,browser,HOME_LAB/"browser-profile",
                 f"http://{HOST}:{MANIFEST['explorer']['port']}/"],native_environment(),65,
                 cwd=EXPLORER_PATCHED,evidence_dir=EVIDENCE,pageable=True)
    lines = (EVIDENCE/"explorer-browser.log").read_text(encoding="utf-8").splitlines()
    data = json.loads(next(line for line in reversed(lines) if line.startswith("{")))
    data.update({"browser":str(browser),"exitCode":report["exitCode"]})
    save_json(EVIDENCE/"explorer-browser-evidence.json",data)
    return data


def stop(names=("explorer","bcbcti")):
    roles = read_state()
    results = {}
    for name in names:
        if name in roles:
            results[name]=stop_process(roles[name]["process"])
    return results


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("start-bcbcti","start-explorer","health","browser","stop","stop-explorer","resources"))
    action=parser.parse_args().action
    mutex=KERNEL.CreateMutexW(None,True,"Local\\VERITRACE-P0309-"+hashlib.sha256(str(HOME_LAB).encode()).hexdigest()[:20])
    if not mutex:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        if ctypes.get_last_error()==183:
            raise RuntimeError("Another operation is managing the integrated lab")
        if action.startswith("start-"):
            start(action.split("-",1)[1])
        elif action == "stop-explorer":
            print(json.dumps(stop(("explorer",))),flush=True)
        else:
            print(json.dumps({"health":health,"browser":browser_check,"stop":stop,"resources":floor_checkpoint}[action]()),flush=True)
    except (OSError,RuntimeError,ValueError,KeyError,subprocess.SubprocessError) as error:
        print(f"Integrated laboratory action stopped: {error}",file=sys.stderr,flush=True)
        raise SystemExit(1)
    finally:
        KERNEL.ReleaseMutex(mutex)
        KERNEL.CloseHandle(mutex)


if __name__=="__main__":
    main()
