"""TEST DOUBLE - NOT THE GENUINE COMPELLIO REGISTRY OR A BLOCKCHAIN.

An in-process emulation of the pinned Registry REST surface (REG01, REG06, REG07, REG09, REG10) and of
the read-only Ethereum JSON-RPC methods VERITRACE uses. It is built from the qualified contract
(compellio/DCAP.Web@341ddd7a embedded TAR.sol: ``Updated(uint256 indexed version, string checksum)``, the
constructor pushing version 0, deployer as owner) and P04.01/P04.03L wire observations. It exists only to
exercise VERITRACE logic where the genuine runtime cannot run. Its blocks, transactions, receipts and logs
are SIMULATED. Nothing it produces is blockchain evidence. Every HTTP response carries
``X-Test-Double: NOT-GENUINE-COMPELLIO``.

The creation code is a synthetic placeholder (not the GPL upstream bytecode); tests pin its digest.
Fault modes model each negative case of MEC04 section 20.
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
CREATION_CODE = b"VERITRACE-TEST-DOUBLE-CREATION-CODE-NOT-UPSTREAM-BYTECODE" + bytes(64)
UPDATED_TOPIC = "0x" + keccak.keccak256(b"Updated(uint256,string)").hex()
SEL = {name: keccak.selector(sig) for name, sig in [("total", "totalVersions()"), ("checksum", "getChecksum(uint256)"),
                                                     ("owner", "owner()")]}
BANNER = ("X-Test-Double", "NOT-GENUINE-COMPELLIO")
DEPLOYER = "0x" + "d0" * 20
FAULTS = {"normal", "ack_without_commit", "timeout_after_commit", "wrong_reported_checksum", "rpc_down",
          "registry_500_after_commit", "receipt_reverted", "receipt_missing", "receipt_wrong_tx",
          "receipt_wrong_contract", "receipt_block_mismatch", "event_wrong_topic", "event_wrong_checksum",
          "event_wrong_index", "repeated_checksum", "noncanonical_block", "wrong_registry_version",
          "receipt_route_missing", "receipt_route_contradiction", "wrong_owner", "creation_checksum_mismatch",
          # MEC04.02 read-time faults on the two raw routes (applied when the route is read, not at commit)
          "raw_json_regardless_of_accept", "raw_quoted_mislabelled", "raw_wrong_media_type", "raw_non_utf8_charset",
          "raw_no_content_type", "raw_trailing_newline", "raw_routes_missing", "raw_invalid_utf8"}


def negotiate_string_result(accept: str | None) -> str:
    """TEST DOUBLE emulation of ASP.NET Core's default output-formatter choice for ActionResult<string>.

    Basis: the pinned upstream raw actions return ``Ok(string)`` (TARController.GetRawByIdAndVersion,
    TARReceiptController.GetRawByReceiptId at DCAP.Web@341ddd7a). 63 genuine P04 reads with
    ``Accept: text/plain`` returned ``text/plain; charset=utf-8`` with the exact bytes, and Codex Local reported
    quoted JSON under a JSON-first Accept (CODEX.LOCAL.GENUINE.03; not available in Cloud). The rules below are
    an emulation of that behaviour, not upstream code: no Accept or ``*/*`` gives text; otherwise the first
    acceptable media type in quality order decides; and if no type is acceptable, the string formatter is used.
    Returns "text" or "json"."""
    if not accept:
        return "text"
    entries = []
    for i, part in enumerate(accept.split(",")):
        bits = [b.strip() for b in part.split(";")]
        q = 1.0
        for b in bits[1:]:
            if b.lower().startswith("q="):
                try:
                    q = float(b[2:])
                except ValueError:
                    q = 0.0
        entries.append((-q, i, bits[0].lower()))
    if any(mt == "*/*" for _, _, mt in entries):
        return "text"
    for negq, _, mt in sorted(entries):
        if negq == 0:
            continue
        if mt in ("text/plain", "text/*"):
            return "text"
        if mt in ("application/json", "text/json", "application/*") or mt.endswith("+json"):
            return "json"
    return "text"


def _h(*parts) -> str:
    return "0x" + keccak.keccak256("|".join(str(p) for p in parts).encode()).hex()


def _abi_string(s: str) -> str:
    raw = s.encode()
    padded = raw + bytes((-len(raw)) % 32)
    return "0x" + (32).to_bytes(32, "big").hex() + len(raw).to_bytes(32, "big").hex() + padded.hex()


class RpcError(Exception):
    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code, self.message = code, message


class State:
    def __init__(self, chain_id: int):
        self.chain_id = chain_id
        self.lock = threading.Lock()
        self.genesis = _h("genesis", chain_id, uuid.uuid4())
        self.blocks = [{"number": 0, "hash": self.genesis, "transactions": []}]
        self.txs: dict[str, dict] = {}
        self.receipts: dict[str, dict | None] = {}
        self.logs: list[dict] = []
        self.contracts: dict[str, dict] = {}
        self.tars: dict[str, list[dict]] = {}
        self.fault = "normal"
        self.tar_posts = 0           # Registry writes received (POST /api/v1/TAR)
        self.tar_puts = 0            # Registry updates received (PUT /api/v1/TAR/{id}); the product sends none
        self.raw_requests: list = []  # Accept headers seen on the two raw routes
        self.structured_accepts: list = []
        self.timeout_seconds = 0.0
        # WP4 single-flight observation (TEST DOUBLE instrumentation only): every POST /api/v1/TAR is held open
        # for post_hold_seconds, and the double records how many creations were in flight at the same time.
        self.post_hold_seconds = 0.0
        self.posts_in_flight = 0
        self.max_posts_in_flight = 0
        # Public-node eth_getLogs block-range cap (None: unlimited). The genuine Etherlink Shadownet node refused a
        # range from block 0 with -32062 "Block range is too large" (AUTH-04, 12 December 2026); 500 is the cap
        # documented for the public Etherlink nodes.
        self.log_range_cap: int | None = None

    @property
    def head(self) -> int:
        return len(self.blocks) - 1

    def mine(self, txs: list[str]) -> dict:
        n = len(self.blocks)
        blk = {"number": n, "hash": _h("block", n, self.genesis, *txs), "transactions": txs}
        self.blocks.append(blk)
        return blk

    def deploy(self, checksum: str) -> str:
        """Simulated contract creation emitting Updated(0, "0x"+checksum) - with fault injection."""
        f = self.fault
        address = "0x" + keccak.keccak256(f"addr-{uuid.uuid4()}".encode())[-20:].hex()
        tx = _h("tx", address)
        ctor_checksum = ("ff" * 32) if f == "creation_checksum_mismatch" else checksum
        inp = "0x" + CREATION_CODE.hex() + (96).to_bytes(32, "big").hex() + ctor_checksum + \
            (160).to_bytes(32, "big").hex() + bytes(64).hex()
        sender = ("0x" + "ee" * 20) if f == "wrong_owner" else DEPLOYER
        blk = self.mine([tx])
        reverted = f == "receipt_reverted"  # receipt reports failure (status 0x0) - must never verify
        committed = f != "ack_without_commit"
        self.contracts[address] = {"checksums": [checksum] if committed else [], "owner": DEPLOYER,
                                   "code": RUNTIME_CODE}
        log = None
        if committed:
            data = _abi_string("0x" + (("ab" * 32) if f == "event_wrong_checksum" else checksum))
            topics = [_h("other-event") if f == "event_wrong_topic" else UPDATED_TOPIC,
                      "0x" + ((1 if f == "event_wrong_index" else 0)).to_bytes(32, "big").hex()]
            log = {"address": address, "topics": topics, "data": data, "blockNumber": hex(blk["number"]),
                   "blockHash": blk["hash"], "transactionHash": tx, "transactionIndex": "0x0", "logIndex": "0x0",
                   "removed": False}
            self.logs.append(log)
            if f == "repeated_checksum":
                dup = dict(log, logIndex="0x1", transactionHash=_h("tx-dup", address))
                self.logs.append(dup)
        self.txs[tx] = {"hash": tx, "from": sender, "to": None, "input": inp, "blockHash": blk["hash"],
                        "blockNumber": hex(blk["number"]), "transactionIndex": "0x0"}
        receipt = {"transactionHash": tx, "status": "0x0" if reverted else "0x1", "blockHash": blk["hash"],
                   "blockNumber": hex(blk["number"]), "contractAddress": address, "logs": [log] if log else []}
        if f == "receipt_wrong_tx":
            receipt["transactionHash"] = _h("someone-else")
        if f == "receipt_wrong_contract":
            receipt["contractAddress"] = "0x" + "11" * 20
        if f == "receipt_block_mismatch":
            receipt["blockHash"] = _h("other-block")
        self.receipts[tx] = None if f == "receipt_missing" else receipt
        if f == "noncanonical_block":
            blk["hash"] = _h("reorganized", blk["number"])  # the canonical block at that height changed
        return address


def _registry_handler(st: State):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _send(self, status: int, body: bytes, ctype="application/json"):
            self.send_response(status)
            self.send_header(*BANNER)
            if ctype is not None:
                self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _by_receipt(self, rid):
            for tar_id, versions in st.tars.items():
                for v, rec in enumerate(versions, start=1):
                    if rec["receipt"] == rid:
                        return tar_id, v, rec
            return None

        def _raw(self, route: str, raw: bytes):
            """A raw route: ActionResult<string>, content-negotiated (see negotiate_string_result)."""
            accept = self.headers.get("Accept")
            with st.lock:
                st.raw_requests.append({"route": route, "accept": accept})
            f = st.fault
            if f == "raw_routes_missing":
                return self._send(404, b'{"title":"Not Found","status":404}')
            text = raw.decode("utf-8")
            quoted = json.dumps(text).encode()  # System.Text.Json-like string literal (ASCII-escaped)
            negotiated_json = negotiate_string_result(accept) == "json"
            if f == "raw_json_regardless_of_accept" or (not f.startswith("raw_") and negotiated_json):
                return self._send(200, quoted, "application/json; charset=utf-8")
            if f == "raw_quoted_mislabelled":
                return self._send(200, quoted, "text/plain; charset=utf-8")
            if f == "raw_wrong_media_type":
                return self._send(200, raw, "text/html; charset=utf-8")
            if f == "raw_non_utf8_charset":
                return self._send(200, raw, "text/plain; charset=iso-8859-1")
            if f == "raw_no_content_type":
                return self._send(200, raw, None)
            if f == "raw_trailing_newline":
                return self._send(200, raw + b"\n", "text/plain; charset=utf-8")
            if f == "raw_invalid_utf8":
                return self._send(200, raw + b"\xff", "text/plain; charset=utf-8")
            return self._send(200, raw, "text/plain; charset=utf-8")

        def do_GET(self):
            if self.path.startswith("/swagger/"):
                return self._send(200, b'{"openapi":"3.0.1","info":{"title":"TEST DOUBLE"}}')
            if self.path == "/__double/requests":
                with st.lock:
                    doc = {"tar_posts": st.tar_posts, "tar_puts": st.tar_puts, "transactions": len(st.txs),
                           "max_posts_in_flight": st.max_posts_in_flight,
                           "raw_requests": list(st.raw_requests), "structured_accepts": list(st.structured_accepts)}
                return self._send(200, json.dumps(doc).encode())
            for prefix, raw in (("/api/v1/TAR/version/raw/", True),):
                if self.path.startswith(prefix):
                    tar_id, _, ver = unquote(self.path[len(prefix):]).rpartition(":")
                    versions = st.tars.get(tar_id)
                    if not versions or not ver.isdigit() or not 1 <= int(ver) <= len(versions):
                        return self._send(404, b'{"title":"Not Found","status":404}')
                    return self._raw("version/raw", versions[int(ver) - 1]["raw"])
            for prefix in ("/api/v1/TAR/receipt/raw/", "/api/v1/TAR/receipt/"):
                if self.path.startswith(prefix):
                    found = self._by_receipt(self.path[len(prefix):])
                    if found is None or st.fault == "receipt_route_missing":
                        return self._send(404, b"")
                    tar_id, v, rec = found
                    if prefix.endswith("raw/"):
                        return self._raw("receipt/raw", rec["raw"])
                    with st.lock:
                        st.structured_accepts.append({"route": "receipt", "accept": self.headers.get("Accept")})
                    env = self._envelope(tar_id, v, rec)
                    if st.fault == "receipt_route_contradiction":
                        env["version"] = v + 1
                    return self._send(200, json.dumps(env).encode())
            return self._send(404, b'{"title":"Not Found","status":404}')

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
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
                out = [self._envelope(t, len(v), v[-1]) for t, v in st.tars.items()
                       if all(str(c) in json.dumps(v[-1]["data"]) for c in crit.values())]
                return self._send(200 if out else 404, json.dumps(out).encode() if out else b"[]")
            if self.path != "/api/v1/TAR":
                return self._send(404, b"{}")
            if (self.headers.get("Content-Type") or "").split(";")[0] != "application/json":
                return self._send(415, b"")
            with st.lock:
                st.tar_posts += 1
                st.posts_in_flight += 1
                st.max_posts_in_flight = max(st.max_posts_in_flight, st.posts_in_flight)
            try:
                if st.post_hold_seconds:
                    time.sleep(st.post_hold_seconds)
                return self._create(body)
            finally:
                with st.lock:
                    st.posts_in_flight -= 1

        def _create(self, body):
            try:
                data = json.loads(body)
            except ValueError:
                return self._send(400, b'"invalid JSON"')
            raw = body.strip(b" \t\r\n")
            checksum = hashlib.sha256(raw).hexdigest()
            with st.lock:
                address = st.deploy(checksum)
                tar_id = f"urn:tar:eip155.{st.chain_id}:{address}"
                rec = {"raw": raw, "data": data, "receipt": str(uuid.uuid4()), "checksum": checksum}
                st.tars[tar_id] = [rec]
            env = self._envelope(tar_id, 1, rec)
            if st.fault == "wrong_reported_checksum":
                env["checksum"] = "0x" + "ab" * 32
            if st.fault == "wrong_registry_version":
                env["version"] = 2
            if st.fault == "timeout_after_commit":
                time.sleep(st.timeout_seconds)
            if st.fault == "registry_500_after_commit":
                return self._send(500, b"")
            return self._send(201, json.dumps(env).encode())

        def do_PUT(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            with st.lock:
                st.tar_puts += 1
            return self._send(405, b'{"title":"updates are not supported by the TEST DOUBLE"}')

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
                out, status = b"service unavailable", 503
            else:
                req = json.loads(body)
                try:
                    out = json.dumps({"jsonrpc": "2.0", "id": req.get("id"),
                                      "result": self._dispatch(req["method"], req.get("params", []))}).encode()
                except RpcError as e:
                    out = json.dumps({"jsonrpc": "2.0", "id": req.get("id"),
                                      "error": {"code": e.code, "message": e.message}}).encode()
                except ValueError as e:
                    out = json.dumps({"jsonrpc": "2.0", "id": req.get("id"),
                                      "error": {"code": 3, "message": str(e)}}).encode()
                status = 200
            self.send_response(status)
            self.send_header(*BANNER)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def _dispatch(self, method, params):
            with st.lock:
                if method == "eth_chainId":
                    return hex(st.chain_id)
                if method == "eth_blockNumber":
                    return hex(st.head)
                if method == "eth_getBlockByNumber":
                    n = int(params[0], 16)
                    if n > st.head:
                        return None
                    b = st.blocks[n]
                    return {"number": hex(n), "hash": b["hash"], "transactions": list(b["transactions"])}
                if method == "eth_getCode":
                    c = st.contracts.get(params[0].lower())
                    return "0x" + (c["code"].hex() if c else "")
                if method == "eth_getLogs":
                    flt = params[0]
                    to = int(flt.get("toBlock", hex(st.head)), 16)
                    frm = int(flt.get("fromBlock", "0x0"), 16)
                    if st.log_range_cap is not None and to - frm + 1 > st.log_range_cap:
                        raise RpcError(-32062, "Block range is too large")
                    return [lg for lg in st.logs if lg["address"] == flt["address"].lower() and
                            frm <= int(lg["blockNumber"], 16) <= to]
                if method == "eth_getTransactionReceipt":
                    return st.receipts.get(params[0].lower())
                if method == "eth_getTransactionByHash":
                    return st.txs.get(params[0].lower())
                if method == "eth_call":
                    to, data = params[0]["to"].lower(), params[0]["data"][2:]
                    c = st.contracts.get(to)
                    if c is None:
                        return "0x"
                    if data.startswith(SEL["total"]):
                        return "0x" + f"{len(c['checksums']):064x}"
                    if data.startswith(SEL["owner"]):
                        return "0x" + "00" * 12 + c["owner"][2:]
                    if data.startswith(SEL["checksum"]):
                        i = int(data[8:], 16)
                        if i >= len(c["checksums"]):
                            raise ValueError("execution reverted: TAR: version does not exist")
                        return "0x" + c["checksums"][i]
                raise ValueError(f"unsupported {method}")
    return H


class RegistryDouble:
    def __init__(self, chain_id: int = 31337, registry_port: int = 0, rpc_port: int = 0):
        self.state = State(chain_id)
        self.registry = ThreadingHTTPServer(("127.0.0.1", registry_port), _registry_handler(self.state))
        self.rpc = ThreadingHTTPServer(("127.0.0.1", rpc_port), _rpc_handler(self.state))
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

    @property
    def creation_code_sha256(self) -> str:
        return hashlib.sha256(CREATION_CODE).hexdigest()

    @property
    def creation_code_length(self) -> int:
        return len(CREATION_CODE)

    @property
    def genesis_hash(self) -> str:
        return self.state.genesis

    def advance(self, blocks: int) -> None:
        """Mine empty simulated blocks (confirmation-policy fixtures)."""
        with self.state.lock:
            for _ in range(blocks):
                self.state.mine([])

    def push_update(self, address: str, checksum: str) -> str:
        """Simulated existing-record version update: push() on a deployed TAR emits Updated(n, checksum).

        TEST DOUBLE fixture for scope tests only. The product never issues updates (creation-only scope)."""
        with self.state.lock:
            st = self.state
            c = st.contracts[address]
            index = len(c["checksums"])
            tx = _h("tx-update", address, index)
            blk = st.mine([tx])
            c["checksums"].append(checksum)
            log = {"address": address, "topics": [UPDATED_TOPIC, "0x" + index.to_bytes(32, "big").hex()],
                   "data": _abi_string("0x" + checksum), "blockNumber": hex(blk["number"]), "blockHash": blk["hash"],
                   "transactionHash": tx, "transactionIndex": "0x0", "logIndex": "0x0", "removed": False}
            st.logs.append(log)
            st.txs[tx] = {"hash": tx, "from": DEPLOYER, "to": address, "input": "0xb298e36b",
                          "blockHash": blk["hash"], "blockNumber": hex(blk["number"]), "transactionIndex": "0x0"}
            st.receipts[tx] = {"transactionHash": tx, "status": "0x1", "blockHash": blk["hash"],
                               "blockNumber": hex(blk["number"]), "contractAddress": None, "logs": [log]}
            return tx

    def set_post_hold(self, seconds: float) -> None:
        """Hold every TAR creation open for ``seconds`` (WP4 observation).

        Switching a hold on resets the in-flight maximum; switching it off (0) keeps the maximum for reading."""
        with self.state.lock:
            self.state.post_hold_seconds = float(seconds)
            if seconds:
                self.state.max_posts_in_flight = 0

    def set_fault(self, mode: str, sleep: float = 0.0) -> None:
        assert mode in FAULTS, mode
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
    ap.add_argument("--identity-out", help="write the double's (simulated) identity values to this JSON file")
    ap.add_argument("--chain-id", type=int, default=31337,
                    help="simulated chain ID (127823 simulates Etherlink Shadownet for the testnet profile)")
    ap.add_argument("--block-interval", type=float, default=0.0,
                    help="if > 0, mine an empty simulated block every N seconds, like a live network")
    ap.add_argument("--log-range-cap", type=int, default=None,
                    help="refuse eth_getLogs spanning more blocks with -32062, like the public Etherlink nodes (500)")
    ap.add_argument("--premine", type=int, default=0, help="empty blocks mined at start, so the head is past the cap")
    a = ap.parse_args()
    d = RegistryDouble(chain_id=a.chain_id, registry_port=a.registry_port, rpc_port=a.rpc_port).start()
    d.state.log_range_cap = a.log_range_cap
    if a.premine > 0:
        d.advance(a.premine)
    if a.block_interval > 0:
        def _tick():
            while True:
                time.sleep(a.block_interval)
                d.advance(1)
        threading.Thread(target=_tick, daemon=True, name="double-blocks").start()
    ident = {"TEST_DOUBLE": "NOT-GENUINE-COMPELLIO", "registry_url": d.registry_url, "rpc_url": d.rpc_url,
             "chain_id": d.state.chain_id, "genesis_hash": d.genesis_hash, "code_sha256": d.code_sha256,
             "creation_code_sha256": d.creation_code_sha256, "creation_code_length": d.creation_code_length}
    if a.identity_out:
        Path(a.identity_out).write_text(json.dumps(ident))
    print(json.dumps(ident), flush=True)
    threading.Event().wait()
