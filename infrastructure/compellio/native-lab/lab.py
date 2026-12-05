"""Control the isolated native Registry and Anvil processes owned by this lab."""

import argparse
import ctypes
from ctypes import wintypes
from datetime import datetime
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time
import uuid

from build import ANVIL, EVIDENCE, KERNEL, MEMORY_FLOOR, OUTPUT, TOOLS, measure_resources, verified_tools
from prepare import MANIFEST, ROOT, WORK, digest, lab_path, save_json


RPC_PORT = MANIFEST["chain"]["port"]
API_PORT = MANIFEST["registry"]["port"]
PROCESS_FILE = WORK / "active-lab.json"
HOST = "127.0.0.1"


class ProcessMemory(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("pageFaults", wintypes.DWORD)] + [
        (key, ctypes.c_size_t) for key in (
            "peakWorkingSet", "workingSet", "peakPagedPool", "pagedPool",
            "peakNonPagedPool", "nonPagedPool", "pageFile", "peakPageFile", "privateUsage"
        )
    ]


KERNEL.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
KERNEL.OpenProcess.restype = wintypes.HANDLE
KERNEL.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
                                             ctypes.POINTER(wintypes.DWORD)]
KERNEL.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
KERNEL.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
KERNEL.GetConsoleProcessList.argtypes = [ctypes.POINTER(wintypes.DWORD), wintypes.DWORD]
KERNEL.GetConsoleProcessList.restype = wintypes.DWORD
KERNEL.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
KERNEL.CreateMutexW.restype = wintypes.HANDLE
KERNEL.ReleaseMutex.argtypes = [wintypes.HANDLE]
PSAPI = ctypes.WinDLL("psapi", use_last_error=True)
PSAPI.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(ProcessMemory), wintypes.DWORD]


def timestamp():
    return datetime.now().astimezone().isoformat()


def process_identity(pid):
    handle = KERNEL.OpenProcess(0x1000 | 0x0010, False, pid)
    if not handle:
        if ctypes.get_last_error() == 87:
            return None
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        code = wintypes.DWORD()
        if not KERNEL.GetExitCodeProcess(handle, ctypes.byref(code)):
            raise ctypes.WinError(ctypes.get_last_error())
        if code.value != 259:
            return None
        name = ctypes.create_unicode_buffer(32768)
        length = wintypes.DWORD(len(name))
        created, exited, kernel, user = (wintypes.FILETIME() for _ in range(4))
        if not KERNEL.QueryFullProcessImageNameW(handle, 0, name, ctypes.byref(length)):
            raise ctypes.WinError(ctypes.get_last_error())
        if not KERNEL.GetProcessTimes(handle, *(ctypes.byref(stamp) for stamp in (created, exited, kernel, user))):
            raise ctypes.WinError(ctypes.get_last_error())
        return {"pid": pid, "exe": name.value,
                "createdFileTime": (created.dwHighDateTime << 32) | created.dwLowDateTime}
    finally:
        KERNEL.CloseHandle(handle)


def is_owned_running(record):
    return bool(record and process_identity(record["pid"]) == record)


def process_memory(record):
    if not is_owned_running(record):
        raise RuntimeError("The stored process identity is no longer active")
    handle = KERNEL.OpenProcess(0x1000 | 0x0010, False, record["pid"])
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        usage = ProcessMemory()
        usage.size = ctypes.sizeof(usage)
        if not PSAPI.GetProcessMemoryInfo(handle, ctypes.byref(usage), usage.size):
            raise ctypes.WinError(ctypes.get_last_error())
        return {"workingSetBytes": usage.workingSet, "peakWorkingSetBytes": usage.peakWorkingSet,
                "privateCommitBytes": usage.privateUsage}
    finally:
        KERNEL.CloseHandle(handle)


def candidate_ports():
    result = subprocess.check_output(["netstat.exe", "-ano"], text=True, timeout=15)
    candidates = {str(port) for port in (RPC_PORT, API_PORT)}
    for line in result.splitlines():
        fields = line.split()
        if fields and fields[0] == "TCP" and fields[1].rsplit(":", 1)[-1] in candidates:
            if fields[3] != "TIME_WAIT":
                raise RuntimeError(f"Candidate TCP port {fields[1]} is occupied")
    for port in (RPC_PORT, API_PORT):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            probe.bind((HOST, port))


def enforce_resource_floors():
    sample = measure_resources()
    if sample["availablePhysicalBytes"] < MEMORY_FLOOR:
        raise RuntimeError("Available physical memory fell below the approved 5 GiB floor")
    return sample


def active_state():
    path = lab_path(PROCESS_FILE)
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {"processes": {}}


def record_state(state):
    save_json(PROCESS_FILE, state)
    save_json(Path(state["directory"]) / "processes.json", state)


def request(port, method, path, body=None):
    connection = http.client.HTTPConnection(HOST, port, timeout=4)
    try:
        headers = {"Content-Type": "application/json"} if body is not None else {}
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        content = response.read(4 * 1024 * 1024 + 1)
        if len(content) > 4 * 1024 * 1024:
            raise RuntimeError("Local API response exceeded the evidence size limit")
        return response.status, response.headers.get("Content-Type", ""), content
    finally:
        connection.close()


def rpc(method, params=()):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)})
    status, _, content = request(RPC_PORT, "POST", "/", body)
    response = json.loads(content)
    if status != 200 or response.get("id") != 1 or "result" not in response:
        raise RuntimeError(f"Read-only RPC did not return a result for {method}")
    return response["result"]


def wait_for(check, record, timeout=30):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline and is_owned_running(record):
        enforce_resource_floors()
        try:
            value = check()
            if value is not None:
                return value
        except (OSError, ValueError, http.client.HTTPException) as error:
            last_error = error
        time.sleep(0.3)
    raise RuntimeError(f"Readiness check failed for PID {record['pid']}: {last_error or 'no valid response'}")


def chain_identity():
    chain_id = rpc("eth_chainId")
    if int(chain_id, 16) != MANIFEST["chain"]["id"]:
        raise RuntimeError(f"Anvil reported unexpected chain ID {chain_id}")
    genesis = rpc("eth_getBlockByNumber", ("0x0", False))
    genesis_hash = genesis.get("hash", "")
    if not re.fullmatch(r"0x[0-9a-fA-F]{64}", genesis_hash):
        raise RuntimeError("Anvil returned an invalid genesis block hash")
    return {"url": f"http://{HOST}:{RPC_PORT}/", "chainId": int(chain_id, 16), "chainIdRpc": chain_id,
            "genesisHash": genesis_hash, "height": int(rpc("eth_blockNumber"), 16),
            "client": rpc("web3_clientVersion")}


def loopback_bindings(processes):
    expected = {record["pid"]: port for record, port in ((processes["anvil"], RPC_PORT),
                                                         (processes["registry"], API_PORT))}
    found = {}
    lines = subprocess.check_output(["netstat.exe", "-ano"], text=True, timeout=15).splitlines()
    for line in lines:
        fields = line.split()
        if not fields or fields[0] not in ("TCP", "UDP") or not fields[-1].isdigit():
            continue
        pid = int(fields[-1])
        if pid not in expected:
            continue
        if fields[0] == "UDP":
            raise RuntimeError(f"Unexpected UDP binding for PID {pid}: {fields[1]}")
        if fields[3] == "LISTENING":
            if fields[1] != f"{HOST}:{expected[pid]}":
                raise RuntimeError(f"Unexpected listener for PID {pid}: {fields[1]}")
            found[pid] = fields[1]
        elif fields[2] not in ("0.0.0.0:0", "[::]:0") and not fields[2].startswith((HOST + ":", "[::1]:")):
            raise RuntimeError(f"Unexpected non-loopback peer for PID {pid}: {fields[2]}")
    if set(found) != set(expected):
        raise RuntimeError("Process-owned loopback listeners were not both observed")
    return [{"pid": pid, "listener": listener} for pid, listener in found.items()]


def swagger():
    status, media_type, raw = request(API_PORT, "GET", "/swagger/v1/swagger.json")
    if status != 200 or not media_type.lower().startswith("application/json"):
        raise RuntimeError(f"Registry Swagger returned HTTP {status} with {media_type}")
    document = json.loads(raw)
    if "openapi" not in document or not any("/TAR" in path for path in document["paths"]):
        raise RuntimeError("Registry OpenAPI was missing the versioned TAR paths")
    return document, raw


def health(state, persist=False):
    processes = state["processes"]
    if any(not is_owned_running(processes.get(role)) for role in ("anvil", "registry")):
        raise RuntimeError("Both recorded native laboratory processes must be running")
    chain = chain_identity()
    document, raw = swagger()
    status, content_type, _ = request(API_PORT, "GET",
                                      "/api/v1/TAR/receipt/00000000-0000-0000-0000-000000000000")
    if status != 404:
        raise RuntimeError(f"Read-only lookup for an absent receipt returned HTTP {status}, expected 404")
    bindings = loopback_bindings(processes)
    sample = {
        "at": timestamp(), "chain": chain, "processes": processes,
        "bindings": bindings, "resources": enforce_resource_floors(),
        "processMemory": {role: process_memory(record) for role, record in processes.items()},
        "registryApi": {"httpStatus": status, "request": "GET absent TAR receipt", "contentType": content_type},
        "openApi": {"url": f"http://{HOST}:{API_PORT}/swagger/v1/swagger.json", "version": document["openapi"],
                    "pathCount": len(document["paths"]), "sha256": hashlib.sha256(raw).hexdigest()},
    }
    if persist:
        lab_path(EVIDENCE / "runtime-openapi.json").write_bytes(raw)
        save_json(EVIDENCE / "runtime-health.json", sample)
    return sample


def runtime_environment(run_dir):
    keep = ("SystemRoot", "WINDIR", "SystemDrive", "COMSPEC", "USERPROFILE", "LOCALAPPDATA",
            "APPDATA", "PROGRAMDATA", "HOMEDRIVE", "HOMEPATH", "PATHEXT")
    env = {key: os.environ[key] for key in keep if key in os.environ}
    temp = run_dir / "tmp"
    temp.mkdir()
    env.update({"PATH": str(Path(os.environ["SystemRoot"]) / "System32"),
                "TEMP": str(temp), "TMP": str(temp), "DOTNET_ROOT": str(TOOLS.parent),
                "DOTNET_CLI_TELEMETRY_OPTOUT": "1", "NO_PROXY": f"{HOST},localhost"})
    return env


def launch(executable, arguments, cwd, environment, log_path, discard_stdout=False):
    startup = subprocess.STARTUPINFO()
    startup.dwFlags = subprocess.STARTF_USESHOWWINDOW
    startup.wShowWindow = 0
    with log_path.open("ab") as log:
        process = subprocess.Popen(
            [str(executable), *arguments], cwd=cwd, env=environment, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL if discard_stdout else log, stderr=log,
            creationflags=subprocess.CREATE_NEW_CONSOLE, startupinfo=startup
        )
    record = process_identity(process.pid)
    if not record or os.path.normcase(record["exe"]) != os.path.normcase(str(executable)):
        if process.poll() is None:
            process.terminate()
        raise RuntimeError(f"{executable.name} did not start with the expected executable identity")
    return record


def stop_process(record, *, control_event=0):
    if control_event not in (0, 1):
        raise ValueError("Unsupported private-console control event")
    if not is_owned_running(record):
        return "already stopped"
    pid = record["pid"]
    KERNEL.FreeConsole()
    if not KERNEL.AttachConsole(pid):
        raise ctypes.WinError(ctypes.get_last_error())
    handler = None
    handler_address = None
    configured = False
    try:
        attached = (wintypes.DWORD * 8)()
        size = KERNEL.GetConsoleProcessList(attached, len(attached))
        if size != 2 or set(attached[:size]) != {pid, os.getpid()} or not is_owned_running(record):
            raise RuntimeError("The process console is shared or the recorded identity changed")
        if control_event == 1:
            handler_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.DWORD)
            handler = handler_type(lambda event: event == 1)
            handler_address = ctypes.cast(handler, ctypes.c_void_p)
        KERNEL.SetConsoleCtrlHandler.argtypes = [ctypes.c_void_p, wintypes.BOOL]
        KERNEL.SetConsoleCtrlHandler.restype = wintypes.BOOL
        configured = bool(KERNEL.SetConsoleCtrlHandler(handler_address, True))
        if not configured or not KERNEL.GenerateConsoleCtrlEvent(control_event, 0):
            raise ctypes.WinError(ctypes.get_last_error())
        for _ in range(60):
            if not is_owned_running(record):
                return "stopped through its private console" if control_event == 0 else "stopped through its private console with Ctrl+Break"
            time.sleep(0.2)
        raise RuntimeError(f"PID {pid} did not shut down gracefully")
    finally:
        if configured:
            # The Ctrl+C ignore flag otherwise propagates to processes launched next.
            KERNEL.SetConsoleCtrlHandler(handler_address, False)
        KERNEL.FreeConsole()


def stop(state):
    results = {}
    for role in ("registry", "anvil"):
        if role in state["processes"]:
            results[role] = stop_process(state["processes"][role])
    if state["processes"]:
        state["stoppedAt"] = timestamp()
        state["shutdown"] = results
        record_state(state)
    return results


def read_signer(path):
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return None
    keys = data.get("private_keys", [])
    if len(keys) != 1 or not re.fullmatch(r"(?:0x)?[a-fA-F0-9]{64}", keys[0]):
        raise RuntimeError("Anvil did not provide one dedicated local signer")
    return keys[0]


def start():
    old = active_state()
    if any(is_owned_running(record) for record in old["processes"].values()):
        raise RuntimeError("A recorded native lab is active. Use health or stop")
    verified_tools()
    publish = json.loads(lab_path(EVIDENCE / "publish-artifacts.json").read_text(encoding="utf-8"))
    if publish["gitCommit"] != MANIFEST["registry"]["commit"]:
        raise RuntimeError("The published Registry is not from the approved source pin")
    for name, expected_hash in publish["artifacts"].items():
        if digest(lab_path(OUTPUT / name), "sha256") != expected_hash:
            raise RuntimeError(f"Published artifact changed: {name}")
    enforce_resource_floors()
    candidate_ports()
    run = lab_path(WORK / "runs" / (datetime.now().strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:8]))
    chain_dir, registry_dir = run / "anvil", run / "registry"
    chain_dir.mkdir(parents=True)
    registry_dir.mkdir()
    state = {"directory": str(run), "startedAt": timestamp(), "processes": {}}
    env = runtime_environment(run)
    wallet = run / "ephemeral-anvil-config.json"
    registry_log = run / "registry.log"
    anvil_parameters = [
        "--host", HOST, "--port", str(RPC_PORT), "--chain-id", str(MANIFEST["chain"]["id"]),
        "--accounts", "1", "--mnemonic-random", "24", "--state", str(chain_dir / "anvil.json"),
        "--state-interval", "10", "--preserve-historical-states", "--config-out", str(wallet), "--quiet",
    ]
    try:
        enforce_resource_floors()
        state["processes"]["anvil"] = launch(ANVIL, anvil_parameters, chain_dir, env,
                                             run / "anvil-errors.log", discard_stdout=True)
        state["anvilArguments"] = anvil_parameters
        record_state(state)
        signer = wait_for(lambda: read_signer(wallet), state["processes"]["anvil"])
        wallet.unlink()
        state["chain"] = wait_for(chain_identity, state["processes"]["anvil"])
        enforce_resource_floors()
        registry_env = dict(env, ASPNETCORE_ENVIRONMENT="Development", DOTNET_ENVIRONMENT="Development",
                            ASPNETCORE_URLS=f"http://{HOST}:{API_PORT}",
                            DCAP__StoragePath=str(registry_dir) + os.sep,
                            DCAP__BlockchainUrl=f"http://{HOST}:{RPC_PORT}/",
                            DCAP__BlockchainId=str(MANIFEST["chain"]["id"]),
                            DCAP__UriPrefix=f"http://{HOST}:{API_PORT}/")
        registry_env["DCAP__PrivateKey"] = signer
        state["processes"]["registry"] = launch(TOOLS, [str(OUTPUT / publish["assembly"])], OUTPUT,
                                                registry_env, registry_log)
        registry_env.pop("DCAP__PrivateKey")
        record_state(state)
        wait_for(swagger, state["processes"]["registry"])
        if signer.removeprefix("0x").lower() in registry_log.read_text(encoding="utf-8", errors="replace").lower():
            raise RuntimeError("The Registry startup log contained the ephemeral signer")
        return health(state, persist=True)
    except BaseException:
        stop(state)
        raise
    finally:
        if wallet.is_file():
            wallet.unlink()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("start", "health", "resources", "stop"))
    action = parser.parse_args().action
    actions = {"start": start, "health": lambda: health(active_state()), "resources": enforce_resource_floors,
               "stop": lambda: stop(active_state())}
    name = "Local\\VERITRACE-" + hashlib.sha256(os.path.normcase(str(ROOT)).encode()).hexdigest()[:24]
    mutex = KERNEL.CreateMutexW(None, True, name)
    if not mutex:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        if ctypes.get_last_error() == 183:
            raise RuntimeError("Another operation is managing this laboratory")
        print(json.dumps(actions[action]()), flush=True)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"Native laboratory action stopped: {error}", file=sys.stderr, flush=True)
        raise SystemExit(1)
    finally:
        KERNEL.ReleaseMutex(mutex)
        KERNEL.CloseHandle(mutex)


if __name__ == "__main__":
    main()
