"""Raw HTTP and JSON-RPC transport for the gateway.

The HTTP client distinguishes three outcomes that matter for external-effect safety:
* NOT_SENT  - the TCP connection was refused/unreachable, so no request reached the Registry;
* UNCERTAIN - the request may have been delivered but no complete response arrived;
* RESPONDED - a complete HTTP response, whose exact bytes are retained.
"""

from __future__ import annotations

import http.client
import json
import socket
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

from . import keccak

SEL_GET_CHECKSUM = keccak.selector("getChecksum(uint256)")
SEL_TOTAL_VERSIONS = keccak.selector("totalVersions()")
SEL_OWNER = keccak.selector("owner()")

MAX_RESPONSE_BYTES = 8 * 1024 * 1024


@dataclass
class HttpExchange:
    outcome: str  # NOT_SENT | UNCERTAIN | RESPONDED
    status: int | None = None
    body: bytes = b""
    headers: dict | None = None
    error: str | None = None
    elapsed_ms: float = 0.0

    def json(self):
        return json.loads(self.body)


def http_request(base_url: str, method: str, path: str, body: bytes | None = None, *,
                 content_type: str | None = None, timeout: float = 20.0) -> HttpExchange:
    u = urlsplit(base_url)
    if u.scheme not in ("http", "https"):
        return HttpExchange("NOT_SENT", error="unsupported scheme")
    conn_cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
    conn = conn_cls(u.hostname, u.port or (443 if u.scheme == "https" else 80), timeout=timeout)
    t0 = time.perf_counter()
    try:
        conn.connect()
    except OSError as e:
        conn.close()
        return HttpExchange("NOT_SENT", error=f"{type(e).__name__}: {e}")
    headers = {"Accept": "application/json, text/plain", "User-Agent": "veritrace-gateway/0.3"}
    if content_type:
        headers["Content-Type"] = content_type
    try:
        conn.request(method, (u.path.rstrip("/") + path) or "/", body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read(MAX_RESPONSE_BYTES + 1)
        if len(data) > MAX_RESPONSE_BYTES:
            return HttpExchange("UNCERTAIN", resp.status, b"", error="response exceeded bound")
        return HttpExchange("RESPONDED", resp.status, data, {k.lower(): v for k, v in resp.getheaders()},
                            elapsed_ms=(time.perf_counter() - t0) * 1000)
    except (OSError, http.client.HTTPException, socket.timeout) as e:
        return HttpExchange("UNCERTAIN", error=f"{type(e).__name__}: {e}", elapsed_ms=(time.perf_counter() - t0) * 1000)
    finally:
        conn.close()


class RpcUnavailable(RuntimeError):
    pass


class Rpc:
    """Independent read-only JSON-RPC client (no Nethereum/web3); methods pinned to a block."""

    READ_METHODS = {"eth_chainId", "eth_blockNumber", "eth_getBlockByNumber", "eth_call", "eth_getCode", "eth_getLogs",
                    "eth_getTransactionReceipt", "eth_getTransactionByHash"}

    def __init__(self, url: str, timeout: float = 10.0):
        self.url = url
        self.timeout = timeout
        self._id = 0
        self.test_double_observed = False  # set if any response self-identifies as a TEST DOUBLE

    def call(self, method: str, params: list):
        if method not in self.READ_METHODS:
            raise ValueError("the gateway chain reader is read-only")
        self._id += 1
        payload = json.dumps({"jsonrpc": "2.0", "id": self._id, "method": method, "params": params}).encode()
        ex = http_request(self.url, "POST", "", payload, content_type="application/json", timeout=self.timeout)
        if ex.headers and ex.headers.get("x-test-double"):
            self.test_double_observed = True
        if ex.outcome != "RESPONDED" or ex.status != 200:
            raise RpcUnavailable(f"{method}: {ex.outcome} {ex.status} {ex.error}")
        try:
            doc = ex.json()
        except ValueError as e:
            raise RpcUnavailable(f"{method}: malformed JSON-RPC response") from e
        if "error" in doc:
            raise RpcUnavailable(f"{method}: {doc['error']}")
        return doc.get("result")

    def block_at(self, number: int) -> dict | None:
        return self.call("eth_getBlockByNumber", [hex(number), False])

    def head(self) -> int:
        return int(self.call("eth_blockNumber", []), 16)

    def logs(self, address: str, topic0: str, to_block: int) -> list:
        return self.call("eth_getLogs", [{"address": address, "topics": [topic0], "fromBlock": "0x0",
                                          "toBlock": hex(to_block)}])

    def receipt(self, tx_hash: str) -> dict | None:
        return self.call("eth_getTransactionReceipt", [tx_hash])

    def transaction(self, tx_hash: str) -> dict | None:
        return self.call("eth_getTransactionByHash", [tx_hash])

    def owner(self, address: str, block: int) -> str:
        res = self.call("eth_call", [{"to": address, "data": "0x" + SEL_OWNER}, hex(block)])
        return "0x" + res[-40:].lower()

    def chain_id(self) -> int:
        return int(self.call("eth_chainId", []), 16)

    def block(self) -> tuple[int, str]:
        n = int(self.call("eth_blockNumber", []), 16)
        blk = self.call("eth_getBlockByNumber", [hex(n), False])
        return n, blk["hash"]

    def code(self, address: str, block: int) -> bytes:
        return bytes.fromhex(self.call("eth_getCode", [address, hex(block)])[2:])

    def total_versions(self, address: str, block: int) -> int:
        return int(self.call("eth_call", [{"to": address, "data": "0x" + SEL_TOTAL_VERSIONS}, hex(block)]), 16)

    def checksum(self, address: str, index: int, block: int) -> str:
        res = self.call("eth_call", [{"to": address, "data": "0x" + SEL_GET_CHECKSUM + f"{index:064x}"}, hex(block)])
        return res[2:].lower()
