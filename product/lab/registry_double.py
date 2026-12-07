"""TEST DOUBLE - NOT THE GENUINE COMPELLIO REGISTRY OR A BLOCKCHAIN.

A small in-process emulation of the observed pinned Registry REST surface (REG01, REG06,
REG07) and of the Ethereum JSON-RPC read methods VERITRACE uses, built from the P04.01 and
P04.03L wire observations. It exists only so the gateway and verifier logic can be tested
where the genuine runtime cannot run. Evidence produced against it MUST NOT be used for any
genuine-integration acceptance criterion; every response carries
``X-Test-Double: NOT-GENUINE-COMPELLIO``.

Modelled behaviours (from evidence): commitment = SHA-256(lexical root slice); envelope
fields id/receipt/data/checksum(0x)/version; TAR id urn:tar:eip155.<chain>:<address>;
version-1 create at chain index 0; find = substring match over values (404 when empty).
Fault modes: ``ack_without_commit`` (D-REG-01), ``timeout_after_commit``,
``wrong_reported_checksum``, ``rpc_down``, ``registry_500_after_commit``.
"""

from __future__ import annotations

import hashlib
import json
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from veritrace.registry import keccak  # noqa: E402

RUNTIME_CODE = bytes.fromhex("6080604052" + "00" * 59) + b"VERITRACE-TEST-DOUBLE-TAR"
SEL_TOTAL = keccak.selector("totalVersions()")
SEL_CHECKSUM = keccak.selector("getChecksum(uint256)")
BANNER = ("X-Test-Double", "NOT-GENUINE-COMPELLIO")


class State:
    def __init__(self, chain_id: int):
        self.chain_id = chain_id
        self.lock = threading.Lock()
        self.block = 0
        self.contracts: dict[str, list[str]] = {}       # address -> on-chain checksums by index
        self.tars: dict[str, list[dict]] = {}           # tar id -> versions
        self.fault = "normal"
        self.timeout_seconds = 0.0
        self.counter = 0

    def new_address(self) -> str:
        self.counter += 1
        return "0x" + keccak.keccak256(f"double-{self.counter}-{uuid.uuid4()}".encode())[-20:].hex()


def _registry_handler(st: State):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _send(self, status: int, body: bytes, ctype="application/json"):
            self.send_response(status)
            self.send_header(*BANNER)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path.startswith("/swagger/"):
                return self._send(200, b'{"openapi":"3.0.1","info":{"title":"TEST DOUBLE"}}')
            prefix = "/api/v1/TAR/version/raw/"
            if self.path.startswith(prefix):
                ident = unquote(self.path[len(prefix):])
                tar_id, _, ver = ident.rpartition(":")
                versions = st.tars.get(tar_id)
                if not versions or not ver.isdigit() or not 1 <= int(ver) <= len(versions):
                    return self._send(404, b'{"title":"Not Found","status":404}')
                return self._send(200, versions[int(ver) - 1]["raw"], "text/plain; charset=utf-8")
            return self._send(404, b'{"title":"Not Found","status":404}')

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length)
            if self.path == "/__double/fault":
                cfg = json.loads(body)
                st.fault = cfg.get("mode", "normal")
                st.timeout_seconds = float(cfg.get("sleep", 0))
                return self._send(200, b'{"ok":true}')
            if self.path == "/api/v1/TAR/find":
                try:
                    crit = json.loads(body)
                except ValueError:
                    return self._send(400, b'"invalid"')
                out = []
                for tar_id, versions in st.tars.items():
                    latest = versions[-1]
                    text = json.dumps(latest["data"])
                    if all(str(v) in text for v in crit.values()):
                        out.append(self._envelope(tar_id, len(versions), latest))
                return self._send(200 if out else 404, json.dumps(out).encode() if out else b"[]")
            if self.path != "/api/v1/TAR":
                return self._send(404, b"{}")
            if (self.headers.get("Content-Type") or "").split(";")[0] != "application/json":
                return self._send(415, b"")
            try:
                data = json.loads(body)
            except ValueError:
                return self._send(400, b'"invalid JSON"')
            raw = body.strip(b" \t\r\n")
            checksum = hashlib.sha256(raw).hexdigest()
            with st.lock:
                addr = st.new_address()
                tar_id = f"urn:tar:eip155.{st.chain_id}:{addr}"
                commit = st.fault != "ack_without_commit"
                st.contracts[addr] = [checksum] if commit else []
                st.block += 1
                rec = {"raw": raw, "data": data, "receipt": str(uuid.uuid4()), "checksum": checksum}
                st.tars[tar_id] = [rec]
            env = self._envelope(tar_id, 1, rec)
            if st.fault == "wrong_reported_checksum":
                env["checksum"] = "0x" + "ab" * 32
            if st.fault == "timeout_after_commit":
                time.sleep(st.timeout_seconds)
            if st.fault == "registry_500_after_commit":
                return self._send(500, b"")
            return self._send(201, json.dumps(env).encode())

        @staticmethod
        def _envelope(tar_id, version, rec):
            return {"id": tar_id, "receipt": rec["receipt"], "data": rec["data"], "checksum": "0x" + rec["checksum"],
                    "version": version, "_sdHashes": None}
    return H


def _rpc_handler(st: State):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            if st.fault == "rpc_down":
                out = b"service unavailable"
                self.send_response(503)
            else:
                req = json.loads(body)
                try:
                    result = self._dispatch(req["method"], req.get("params", []))
                    out = json.dumps({"jsonrpc": "2.0", "id": req.get("id"), "result": result}).encode()
                except ValueError as e:
                    out = json.dumps({"jsonrpc": "2.0", "id": req.get("id"),
                                      "error": {"code": 3, "message": str(e)}}).encode()
                self.send_response(200)
            self.send_header(*BANNER)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def _dispatch(self, method, params):
            if method == "eth_chainId":
                return hex(st.chain_id)
            if method == "eth_blockNumber":
                return hex(st.block)
            if method == "eth_getBlockByNumber":
                n = int(params[0], 16)
                return {"number": params[0], "hash": "0x" + keccak.keccak256(f"block-{n}".encode()).hex()}
            if method == "eth_getCode":
                return "0x" + (RUNTIME_CODE.hex() if params[0].lower() in st.contracts else "")
            if method == "eth_call":
                to, data = params[0]["to"].lower(), params[0]["data"][2:]
                checks = st.contracts.get(to)
                if checks is None:
                    return "0x"
                if data.startswith(SEL_TOTAL):
                    return "0x" + f"{len(checks):064x}"
                if data.startswith(SEL_CHECKSUM):
                    i = int(data[8:], 16)
                    if i >= len(checks):
                        raise ValueError("execution reverted: version does not exist")
                    return "0x" + checks[i]
            raise ValueError(f"unsupported {method}")
    return H


class RegistryDouble:
    def __init__(self, chain_id: int = 31337):
        self.state = State(chain_id)
        self.registry = ThreadingHTTPServer(("127.0.0.1", 0), _registry_handler(self.state))
        self.rpc = ThreadingHTTPServer(("127.0.0.1", 0), _rpc_handler(self.state))
        self._threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in (self.registry, self.rpc)]

    @property
    def registry_url(self) -> str:
        return f"http://127.0.0.1:{self.registry.server_address[1]}"

    @property
    def rpc_url(self) -> str:
        return f"http://127.0.0.1:{self.rpc.server_address[1]}"

    @property
    def code_sha256(self) -> str:
        return hashlib.sha256(RUNTIME_CODE).hexdigest()

    def set_fault(self, mode: str, sleep: float = 0.0) -> None:
        self.state.fault, self.state.timeout_seconds = mode, sleep

    def start(self) -> "RegistryDouble":
        for t in self._threads:
            t.start()
        return self

    def stop(self) -> None:
        for s in (self.registry, self.rpc):
            s.shutdown()
            s.server_close()


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="TEST DOUBLE (not genuine Compellio)")
    ap.add_argument("--registry-port", type=int, default=26061)
    ap.add_argument("--rpc-port", type=int, default=28546)
    a = ap.parse_args()
    d = RegistryDouble()
    d.registry.server_close()
    d.rpc.server_close()
    d.registry = ThreadingHTTPServer(("127.0.0.1", a.registry_port), _registry_handler(d.state))
    d.rpc = ThreadingHTTPServer(("127.0.0.1", a.rpc_port), _rpc_handler(d.state))
    d._threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in (d.registry, d.rpc)]
    d.start()
    print(json.dumps({"TEST_DOUBLE": "NOT-GENUINE-COMPELLIO", "registry_url": d.registry_url, "rpc_url": d.rpc_url,
                      "chain_id": d.state.chain_id, "code_sha256": d.code_sha256}), flush=True)
    threading.Event().wait()
