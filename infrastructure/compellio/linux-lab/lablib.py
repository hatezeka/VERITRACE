"""Linux cloud laboratory runtime library (P04.03L).

Starts the pinned Compellio Registry, BCBCTI and a source-built Foundry Anvil
on loopback only, captures exact HTTP bytes, and reads chain state through an
independent JSON-RPC client that does not share code with the Registry.

Only synthetic fixtures and Anvil's deterministic development accounts are
used. The signer key is read from Anvil's config output at runtime and is never
written to evidence.
"""
from __future__ import annotations

import hashlib
from http.client import HTTPConnection
import json
import os
import shutil
import signal
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

import keccak

HOST = "127.0.0.1"
RPC_PORT = 28545
REGISTRY_PORT = 26060
BCBCTI_PORT = 18080
CHAIN_ID = 31337

SEL_GET_CHECKSUM = keccak.selector("getChecksum(uint256)")
SEL_TOTAL_VERSIONS = keccak.selector("totalVersions()")
SEL_OWNER = keccak.selector("owner()")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# --------------------------------------------------------------------- HTTP
@dataclass
class Exchange:
    label: str
    method: str
    path: str
    request_headers: dict
    request_sha256: str
    request_bytes_len: int
    status: int | None
    response_headers: dict
    body: bytes
    error: str | None = None
    elapsed_ms: float = 0.0

    def json(self):
        return json.loads(self.body.decode("utf-8"))

    def record(self, include_body_limit: int = 4096) -> dict:
        text = None
        try:
            text = self.body.decode("utf-8")
        except UnicodeDecodeError:
            pass
        rec = {
            "label": self.label, "method": self.method, "path": self.path,
            "request_headers": self.request_headers,
            "request_sha256": self.request_sha256, "request_bytes": self.request_bytes_len,
            "status": self.status,
            "response_content_type": self.response_headers.get("content-type"),
            "response_sha256": sha256_hex(self.body), "response_bytes": len(self.body),
            "elapsed_ms": round(self.elapsed_ms, 2),
        }
        if self.error:
            rec["transport_error"] = self.error
        if text is not None and len(self.body) <= include_body_limit:
            rec["response_text"] = text
        elif text is not None:
            rec["response_text_prefix"] = text[:512]
        return rec


def http(port: int, method: str, path: str, body: bytes | None = None,
         headers: dict | None = None, label: str = "", timeout: float = 60) -> Exchange:
    headers = dict(headers or {})
    conn = HTTPConnection(HOST, port, timeout=timeout)
    t0 = time.perf_counter()
    try:
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        ex = Exchange(label, method, path, headers, sha256_hex(body or b""), len(body or b""),
                      resp.status, {k.lower(): v for k, v in resp.getheaders()}, data)
    except Exception as exc:  # transport failures are evidence, not crashes
        ex = Exchange(label, method, path, headers, sha256_hex(body or b""), len(body or b""),
                      None, {}, b"", error=f"{type(exc).__name__}: {exc}")
    finally:
        conn.close()
    ex.elapsed_ms = (time.perf_counter() - t0) * 1000
    return ex


# ---------------------------------------------------------------------- RPC
class Rpc:
    """Minimal independent JSON-RPC client (no Nethereum, no web3 libraries)."""

    def __init__(self, port: int = RPC_PORT):
        self.port = port
        self._id = 0

    def call(self, method: str, params: list):
        self._id += 1
        payload = json.dumps({"jsonrpc": "2.0", "id": self._id, "method": method, "params": params}).encode()
        ex = http(self.port, "POST", "/", payload, {"Content-Type": "application/json"}, timeout=15)
        if ex.status != 200:
            raise RuntimeError(f"rpc {method} failed: {ex.status} {ex.error}")
        doc = ex.json()
        if "error" in doc:
            raise RuntimeError(f"rpc {method} error: {doc['error']}")
        return doc["result"]

    def block_number(self) -> int:
        return int(self.call("eth_blockNumber", []), 16)

    def eth_call(self, to: str, data: str):
        return self.call("eth_call", [{"to": to, "data": data}, "latest"])

    def total_versions(self, address: str) -> int:
        return int(self.eth_call(address, "0x" + SEL_TOTAL_VERSIONS), 16)

    def checksum(self, address: str, index: int) -> str:
        return self.eth_call(address, "0x" + SEL_GET_CHECKSUM + f"{index:064x}")[2:]

    def owner(self, address: str) -> str:
        return "0x" + self.eth_call(address, "0x" + SEL_OWNER)[-40:]

    def code_size(self, address: str) -> int:
        return (len(self.call("eth_getCode", [address, "latest"])) - 2) // 2

    def txs_in_range(self, start: int, end: int) -> list[dict]:
        out = []
        for n in range(start, end + 1):
            blk = self.call("eth_getBlockByNumber", [hex(n), True])
            for tx in blk["transactions"]:
                rcpt = self.call("eth_getTransactionReceipt", [tx["hash"]])
                out.append({"block": n, "hash": tx["hash"], "from": tx["from"], "to": tx.get("to"),
                            "status": int(rcpt["status"], 16), "contract": rcpt.get("contractAddress"),
                            "input_selector": tx["input"][:10]})
        return out


def address_of(tar_id: str) -> str:
    return tar_id.split(":")[-1]


# ----------------------------------------------------------------- Processes
@dataclass
class Lab:
    root: Path
    bin_anvil: Path
    registry_dll: Path
    bcbcti_dll: Path
    procs: dict = field(default_factory=dict)
    signer_index: int = 0
    registry_image: str | None = None  # digest-pinned OCI reference; None = source build

    def __post_init__(self):
        self.root.mkdir(parents=True, exist_ok=True)
        (self.root / "logs").mkdir(exist_ok=True)

    # Anvil -----------------------------------------------------------
    def start_anvil(self, fresh: bool = False):
        state = self.root / "anvil-state.json"
        if fresh and state.exists():
            state.unlink()
        args = [str(self.bin_anvil), "--host", HOST, "--port", str(RPC_PORT), "--chain-id", str(CHAIN_ID),
                "--config-out", str(self.root / "anvil-config.json"), "--state", str(state),
                "--silent"]
        self._spawn("anvil", args, {})
        self._wait(lambda: Rpc().block_number() is not None, "anvil")

    def accounts(self) -> tuple[list[str], list[str]]:
        cfg = json.loads((self.root / "anvil-config.json").read_text())
        return cfg["available_accounts"], cfg["private_keys"]

    # Registry --------------------------------------------------------
    def start_registry(self, storage: Path, signer_index: int | None = None, rpc_port: int = RPC_PORT):
        if signer_index is not None:
            self.signer_index = signer_index
        storage.mkdir(parents=True, exist_ok=True)
        _, keys = self.accounts()
        env = {
            "ASPNETCORE_ENVIRONMENT": "Production", "DOTNET_ENVIRONMENT": "Production",
            "ASPNETCORE_URLS": f"http://{HOST}:{REGISTRY_PORT}",
            "DCAP__StoragePath": str(storage) + os.sep,
            "DCAP__BlockchainUrl": f"http://{HOST}:{rpc_port}/",
            "DCAP__BlockchainId": str(CHAIN_ID),
            "DCAP__UriPrefix": f"http://{HOST}:{REGISTRY_PORT}/",
            "DCAP__PrivateKey": keys[self.signer_index],
        }
        if self.registry_image:
            storage.chmod(0o777)  # image runs as its non-root APP_UID
            env["DCAP__StoragePath"] = "/data/"
            args = ["docker", "run", "--rm", "--name", "vt-p0403l-registry", "--network", "host",
                    "--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                    "-v", f"{storage}:/data"]
            for k in env:
                args += ["-e", k]  # values pass through the environment, not the command line
            self._spawn("registry", args + [self.registry_image], env)
        else:
            self._spawn("registry", ["dotnet", str(self.registry_dll)], env, cwd=self.registry_dll.parent)
        self._wait(lambda: http(REGISTRY_PORT, "GET", "/swagger/v1/swagger.json", timeout=3).status in (200, 404),
                   "registry")

    # BCBCTI ----------------------------------------------------------
    def start_bcbcti(self, data: Path):
        data.mkdir(parents=True, exist_ok=True)
        env = {
            "ASPNETCORE_ENVIRONMENT": "Production", "DOTNET_ENVIRONMENT": "Production",
            "ASPNETCORE_URLS": f"http://{HOST}:{BCBCTI_PORT}",
            "RegistryApi__ServiceUrl": f"http://{HOST}:{REGISTRY_PORT}/", "RegistryApi__Mock": "false",
            "BCBCTI__Storage__Provider": "FileSystem",
            "BCBCTI__Storage__FileSystem__BasePath": str(data),
            "BCBCTI__Storage__FileSystem__PublicBaseUrl": f"http://{HOST}:{BCBCTI_PORT}/",
            "BCBCTI__Ingestion__MaxConcurrentIngestions": "1",
            "BCBCTI__Ingestion__ReconciliationFrequency": "00:00:05",
        }
        self._spawn("bcbcti", ["dotnet", str(self.bcbcti_dll)], env, cwd=self.bcbcti_dll.parent)
        self._wait(lambda: http(BCBCTI_PORT, "GET", "/taxii2",
                                headers={"Accept": "application/taxii+json;version=2.1"}, timeout=3).status == 200,
                   "bcbcti")

    # Generic ---------------------------------------------------------
    def _spawn(self, name, args, extra_env, cwd=None):
        self.stop(name)
        env = {k: v for k, v in os.environ.items() if not k.startswith(("DCAP__", "BCBCTI__", "RegistryApi__"))}
        env.update(extra_env, DOTNET_CLI_TELEMETRY_OPTOUT="1", DOTNET_NOLOGO="1")
        log = open(self.root / "logs" / f"{name}.log", "ab")
        self.procs[name] = subprocess.Popen(args, env=env, cwd=cwd, stdout=log, stderr=subprocess.STDOUT,
                                            start_new_session=True)

    def _wait(self, probe, name, timeout=90):
        deadline = time.time() + timeout
        while time.time() < deadline:
            proc = self.procs.get(name)
            if proc and proc.poll() is not None:
                raise RuntimeError(f"{name} exited with {proc.returncode}")
            try:
                if probe():
                    return
            except Exception:
                pass
            time.sleep(0.5)
        raise TimeoutError(f"{name} did not become ready")

    def stop(self, name, sig=signal.SIGTERM):
        if name == "registry" and self.registry_image:
            subprocess.run(["docker", "rm", "-f", "vt-p0403l-registry"], capture_output=True)
        proc = self.procs.pop(name, None)
        if proc and proc.poll() is None:
            os.killpg(proc.pid, sig)
            try:
                proc.wait(20)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()

    def stop_all(self):
        for name in list(self.procs):
            self.stop(name)


def reset_dir(path: Path):
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True)
