"""Start the pinned, locally published Compellio Registry against Etherlink Shadownet (owner decision C6 only).

    python infrastructure/compellio/testnet/registry_testnet.py preflight --key-file PATH
    python infrastructure/compellio/testnet/registry_testnet.py start --key-file PATH [--dotnet EXE] [--assembly DLL]

Official basis: BlockJump Getting Started Guide v1.1, p.1 step 6 (``DCAP__BlockchainUrl:
https://node.shadownet.etherlink.com``, ``DCAP__BlockchainId: 127823``) and p.3 (faucet, explorer, "Use a new
wallet ... Keep your private key out of your repository").

What this helper guarantees, and what it does not:

* the key is read from a file OUTSIDE the repository (refused otherwise), passed to the Registry only through its
  process environment, never printed, never written, and the Registry log is checked afterwards for a leak;
* only chain 127823 is accepted: ``preflight`` reads ``eth_chainId`` from the public node and refuses anything else;
* ``preflight`` is read-only: chain ID, head block, and the wallet's balance (``eth_getBalance``); it refuses an
  unfunded wallet. It never signs and never sends a transaction;
* the Registry listens on 127.0.0.1:26060 only (the VERITRACE gateway keeps its loopback Registry rule);
* ``start`` makes no write itself. Every TAR the product creates afterwards is a public, permanent testnet write
  paid from that wallet, and needs the owner's authorization for the exact number of TARs.

The wallet address is derived from the key for the preflight record with the standalone keccak/secp256k1 code in
``veritrace_verify``; only the address and the balance are recorded.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import ssl
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[3]
SHADOWNET_RPC = "https://node.shadownet.etherlink.com"
SHADOWNET_CHAIN_ID = 127823
REGISTRY_HOST, REGISTRY_PORT = "127.0.0.1", 26060
NATIVE_WORK = ROOT / ".cache" / "veritrace-p0307"
DEFAULT_DOTNET = NATIVE_WORK / "sdk8" / ("dotnet.exe" if os.name == "nt" else "dotnet")
DEFAULT_ASSEMBLY = NATIVE_WORK / "publish" / "registry" / "Compellio.DCAP.Web.dll"


class Refused(Exception):
    pass


def read_key(path: Path) -> str:
    path = path.resolve()
    if path == ROOT or ROOT in path.parents:
        raise Refused("the key file is inside the repository; keep the private key out of the repository")
    if not path.is_file():
        raise Refused(f"key file not found: {path}")
    key = path.read_text(encoding="utf-8").strip().lower().removeprefix("0x")
    if len(key) != 64 or any(c not in "0123456789abcdef" for c in key):
        raise Refused("the key file must hold one 32-byte hex private key (no other content)")
    if int(key, 16) == 0:
        raise Refused("invalid private key")
    return "0x" + key


def address_of(key: str) -> str:
    sys.path.insert(0, str(ROOT / "product" / "src"))
    from veritrace_verify import keccak  # standalone; no product code

    n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
    g = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
         0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
    d = int(key, 16)
    if not 0 < d < n:
        raise Refused("invalid private key")

    def add(a, b):
        if a is None:
            return b
        if b is None:
            return a
        if a[0] == b[0] and (a[1] + b[1]) % p == 0:
            return None
        lam = ((3 * a[0] * a[0]) * pow(2 * a[1], -1, p) if a == b else (b[1] - a[1]) * pow(b[0] - a[0], -1, p)) % p
        x = (lam * lam - a[0] - b[0]) % p
        return x, (lam * (a[0] - x) - a[1]) % p

    q, r = None, g
    while d:
        if d & 1:
            q = add(q, r)
        r, d = add(r, r), d >> 1
    raw = q[0].to_bytes(32, "big") + q[1].to_bytes(32, "big")
    return "0x" + keccak.keccak256(raw)[-20:].hex()


def rpc(url: str, method: str, params: list):
    u = urlsplit(url)
    if u.scheme != "https":
        raise Refused("the public testnet node is reached over https only")
    conn = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=15, context=ssl.create_default_context())
    try:
        conn.request("POST", u.path or "/", body=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                                                             "params": params}),
                     headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        doc = json.loads(resp.read(1 << 20))
    finally:
        conn.close()
    if "error" in doc:
        raise Refused(f"{method}: {doc['error']}")
    return doc["result"]


def preflight(key: str, rpc_url: str = SHADOWNET_RPC) -> dict:
    chain_id = int(rpc(rpc_url, "eth_chainId", []), 16)
    if chain_id != SHADOWNET_CHAIN_ID:
        raise Refused(f"the node reports chain {chain_id}, not Etherlink Shadownet {SHADOWNET_CHAIN_ID}")
    address = address_of(key)
    balance = int(rpc(rpc_url, "eth_getBalance", [address, "latest"]), 16)
    head = int(rpc(rpc_url, "eth_blockNumber", []), 16)
    if balance == 0:
        raise Refused(f"wallet {address} has no testnet funds; use the official faucet first")
    return {"network": "Etherlink Shadownet", "chainId": chain_id, "rpcUrl": rpc_url, "head": head,
            "wallet": address, "balanceWei": str(balance),
            "observedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}


def registry_environment(base: dict, key: str, storage: Path, blockchain_url: str | None = None) -> dict:
    """``blockchain_url``: the loopback receipt relay (receipt_relay.py) in front of the Shadownet node, or None for
    the node itself. The chain ID stays 127823 either way; VERITRACE's own reads never use the relay."""
    if blockchain_url is not None and urlsplit(blockchain_url).hostname not in ("127.0.0.1",):
        raise Refused("the Registry's blockchain URL may only be the Shadownet node or a 127.0.0.1 relay")
    env = {k: v for k, v in base.items() if not k.upper().startswith("DCAP__")}
    env.update({"ASPNETCORE_ENVIRONMENT": "Development", "DOTNET_ENVIRONMENT": "Development",
                "ASPNETCORE_URLS": f"http://{REGISTRY_HOST}:{REGISTRY_PORT}",
                "DCAP__StoragePath": str(storage) + os.sep,
                "DCAP__BlockchainUrl": blockchain_url or SHADOWNET_RPC + "/",
                "DCAP__BlockchainId": str(SHADOWNET_CHAIN_ID),
                "DCAP__UriPrefix": f"http://{REGISTRY_HOST}:{REGISTRY_PORT}/", "DCAP__PrivateKey": key,
                "DOTNET_CLI_TELEMETRY_OPTOUT": "1"})
    return env


def log_leaks_key(log: Path, key: str) -> bool:
    return log.is_file() and key.removeprefix("0x") in log.read_text(encoding="utf-8", errors="replace").lower()


def start(key: str, dotnet: Path, assembly: Path, run_dir: Path, blockchain_url: str | None = None) -> dict:
    for f in (dotnet, assembly):
        if not f.is_file():
            raise Refused(f"not found: {f} (build the pinned Registry with the native lab first)")
    storage = run_dir / "registry"
    storage.mkdir(parents=True, exist_ok=False)
    log = run_dir / "registry.log"
    with open(log, "wb") as out:
        proc = subprocess.Popen([str(dotnet), str(assembly)], cwd=str(assembly.parent),
                                env=registry_environment(dict(os.environ), key, storage, blockchain_url), stdout=out,
                                stderr=subprocess.STDOUT)
    for _ in range(60):
        time.sleep(1)
        if proc.poll() is not None:
            raise Refused(f"the Registry exited with {proc.returncode}; see {log}")
        try:
            c = http.client.HTTPConnection(REGISTRY_HOST, REGISTRY_PORT, timeout=2)
            c.request("GET", "/swagger/v1/swagger.json")
            if c.getresponse().status == 200:
                break
        except OSError:
            continue
    else:
        proc.terminate()
        raise Refused("the Registry did not answer within 60 s")
    if log_leaks_key(log, key):
        proc.terminate()
        raise Refused("the Registry log contained the private key; stopped, rotate the key")
    record = {"registry": f"http://{REGISTRY_HOST}:{REGISTRY_PORT}", "pid": proc.pid, "log": str(log),
              "storage": str(storage), "blockchainUrl": blockchain_url or SHADOWNET_RPC,
              "blockchainId": SHADOWNET_CHAIN_ID}
    (run_dir / "registry-testnet.json").write_text(json.dumps(record, indent=2))
    return record


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("action", choices=("preflight", "start"))
    ap.add_argument("--key-file", required=True, type=Path, help="file OUTSIDE the repository holding the key")
    ap.add_argument("--dotnet", type=Path, default=DEFAULT_DOTNET)
    ap.add_argument("--assembly", type=Path, default=DEFAULT_ASSEMBLY)
    ap.add_argument("--via-relay", help="Registry chain URL = this 127.0.0.1 receipt relay (receipt_relay.py)")
    ap.add_argument("--run-dir", type=Path, default=NATIVE_WORK / "testnet-runs" / time.strftime("%Y%m%d-%H%M%S"))
    a = ap.parse_args(argv)
    try:
        key = read_key(a.key_file)
        info = preflight(key)
        print(json.dumps(info, indent=2))
        if a.action == "start":
            print(json.dumps(start(key, a.dotnet, a.assembly, a.run_dir, a.via_relay), indent=2))
    except Refused as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 65
    return 0


if __name__ == "__main__":
    sys.exit(main())
