"""Raw HTTP and JSON-RPC transport for the gateway.

The HTTP client distinguishes three outcomes that matter for external-effect safety:
* NOT_SENT  - the TCP connection was refused/unreachable, so no request reached the Registry;
* UNCERTAIN - the request may have been delivered but no complete response arrived;
* RESPONDED - a complete HTTP response, whose exact bytes are retained.
"""

from __future__ import annotations

import contextlib
import contextvars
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

# MEC04.02: the two raw Registry routes return an ActionResult<string>. ASP.NET Core content negotiation
# serializes it as a quoted JSON string when the request prefers JSON, which was the calibration failure.
# The raw representation must therefore be requested explicitly as text/plain, and only a text/plain UTF-8
# response is accepted.
RAW_ACCEPT = "text/plain"
RAW_MAX_BYTES = 1024 * 1024  # above the 64 KiB admission bound, far below the transport bound
STRUCTURED_ACCEPT = "application/json, text/plain"  # unchanged for structured endpoints

# Read-only execution context (requalification): any Registry request other than GET is refused before a
# connection is opened; JSON-RPC is restricted to the read-method whitelist by Rpc itself.
_READ_ONLY = contextvars.ContextVar("veritrace_registry_read_only", default=False)


@contextlib.contextmanager
def read_only():
    token = _READ_ONLY.set(True)
    try:
        yield
    finally:
        _READ_ONLY.reset(token)


def in_read_only() -> bool:
    return _READ_ONLY.get()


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
                 content_type: str | None = None, timeout: float = 20.0, accept: str = STRUCTURED_ACCEPT,
                 _rpc_read: bool = False) -> HttpExchange:
    if _READ_ONLY.get() and method != "GET" and not _rpc_read:
        return HttpExchange("NOT_SENT", error=f"{method} refused in a read-only context")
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
    headers = {"Accept": accept, "User-Agent": "veritrace-gateway/0.4"}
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


@dataclass
class RawRepresentation:
    """Outcome of a raw-route retrieval. ``status`` is OK, NOT_FOUND, HTTP_ERROR, UNAVAILABLE or
    UNSUPPORTED_REPRESENTATION. ``body`` is kept exactly as received; it is never decoded, unquoted,
    normalized or trimmed."""
    status: str
    http_status: int | None = None
    body: bytes = b""
    content_type: str | None = None
    detail: str | None = None
    test_double: bool = False


def parse_media_type(value: str | None) -> tuple[str | None, dict]:
    if not value:
        return None, {}
    parts = [p.strip() for p in value.split(";")]
    params = {}
    for p in parts[1:]:
        k, _, v = p.partition("=")
        params[k.strip().lower()] = v.strip().strip('"').lower()
    return parts[0].lower(), params


def fetch_raw(base_url: str, path: str, *, timeout: float) -> RawRepresentation:
    """GET a raw Registry route with ``Accept: text/plain`` and validate the representation."""
    ex = http_request(base_url, "GET", path, timeout=timeout, accept=RAW_ACCEPT)
    double = bool(ex.headers and ex.headers.get("x-test-double"))
    if ex.outcome != "RESPONDED":
        return RawRepresentation("UNAVAILABLE", detail=ex.error, test_double=double)
    ctype = (ex.headers or {}).get("content-type")
    if ex.status == 404:
        return RawRepresentation("NOT_FOUND", 404, content_type=ctype, test_double=double)
    if ex.status != 200:
        return RawRepresentation("HTTP_ERROR", ex.status, content_type=ctype, test_double=double)
    media, params = parse_media_type(ctype)
    problem = None
    if media != "text/plain":
        problem = f"media type {media!r} is not text/plain"
    elif params.get("charset", "utf-8") not in ("utf-8", "utf8"):
        problem = f"charset {params.get('charset')!r} is not UTF-8"
    elif len(ex.body) > RAW_MAX_BYTES:
        problem = "raw representation exceeds the bound"
    else:
        try:
            ex.body.decode("utf-8", errors="strict")  # validation only; the bytes are not transformed
        except UnicodeDecodeError:
            problem = "body is not valid UTF-8"
    if problem:
        return RawRepresentation("UNSUPPORTED_REPRESENTATION", 200, ex.body, ctype, problem, double)
    return RawRepresentation("OK", 200, ex.body, ctype, test_double=double)


class RpcUnavailable(RuntimeError):
    pass


def _hex_int(v) -> int | None:
    try:
        return int(v, 16)
    except (TypeError, ValueError):
        return None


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
        ex = http_request(self.url, "POST", "", payload, content_type="application/json", timeout=self.timeout,
                          accept="application/json", _rpc_read=method in self.READ_METHODS)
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

    # Public nodes cap eth_getLogs by block range (Etherlink: 500 blocks, -32062 "Block range is too large"; found by
    # AUTH-04 on Shadownet, 12 December 2026). Logs of one contract are read backwards from to_block in windows of at
    # most LOG_SPAN blocks, down to the window holding its creation event (topic1 == 0): a contract has no logs before
    # it exists. Reaching LOG_MAX_QUERIES raises RpcUnavailable, so absence is never concluded from a partial scan.
    LOG_SPAN = 500
    LOG_MAX_QUERIES = 2000

    def logs(self, address: str, topic0: str, to_block: int) -> list:
        address = address.lower()
        out, seen, hi, queries = [], set(), to_block, 0
        while hi >= 0:
            if queries == self.LOG_MAX_QUERIES:
                raise RpcUnavailable(f"eth_getLogs: no creation event within {queries} windows of "
                                     f"{self.LOG_SPAN} blocks below {to_block}")
            lo, queries = max(0, hi - self.LOG_SPAN + 1), queries + 1
            batch = self.call("eth_getLogs", [{"address": address, "topics": [topic0], "fromBlock": hex(lo),
                                               "toBlock": hex(hi)}]) or []
            created = False
            for lg in batch:
                key = ((lg.get("transactionHash") or "").lower(), (lg.get("blockHash") or "").lower(),
                       lg.get("logIndex"))
                if key not in seen:
                    seen.add(key)
                    out.append(lg)
                topics = lg.get("topics") or []
                if (lg.get("address") or "").lower() == address and len(topics) > 1 and _hex_int(topics[1]) == 0:
                    created = True
            if created:
                break
            hi = lo - 1
        return sorted(out, key=lambda lg: (_hex_int(lg.get("blockNumber")) or 0, _hex_int(lg.get("logIndex")) or 0))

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
