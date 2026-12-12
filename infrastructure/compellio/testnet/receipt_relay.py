"""Loopback JSON-RPC relay that lets the pinned Registry wait for its own contract-creation receipt (AUTH-07 defect).

    python infrastructure/compellio/testnet/receipt_relay.py --port 26545 [--hold 120] [--log FILE]

The defect (upstream, not VERITRACE): compellio/DCAP.Web@341ddd7a ``Contracts/TARContract.cs`` ``DeployAsync``
sends the deployment (line 116), sleeps 2 s, reads the transaction (119), sleeps 2 s, then reads the receipt once
(129) and dereferences it (130: ``ContractAddress = receipt.ContractAddress``). On a local Anvil chain the receipt
exists at once. On Etherlink Shadownet the transaction can still be unmined after about 4 s, the node answers
``eth_getTransactionReceipt`` with ``null``, line 130 throws ``NullReferenceException``, and the Registry answers
HTTP 500 although its contract is then created on chain. This is exactly AUTH-07 (12 December 2026: 500 after 6.0 s,
contract 0xaf3b...d908 at block 7801841, no Registry record).

What the relay does: the Registry's ``DCAP__BlockchainUrl`` points at this loopback relay, which forwards every
request to the public node unchanged and returns the node's response bytes unchanged, with ONE exception: when the
node answers a single ``eth_getTransactionReceipt`` with ``"result": null``, the relay asks the node again (read-only,
every ``--interval`` seconds) for up to ``--hold`` seconds and returns the first non-null answer, or the last null
answer when the bound runs out. The relay:

* never creates, changes, signs or resends a transaction: a write (e.g. ``eth_sendRawTransaction``) is forwarded
  exactly once, and an upstream failure is returned as an error without a retry;
* never alters a response body; it only delays a null receipt answer;
* listens on 127.0.0.1 only and forwards only to the configured upstream (default: the official Shadownet node);
* logs one JSON line per request (method, held seconds, polls, whether the final answer was null); it never logs
  request parameters other than a receipt's transaction hash.

VERITRACE's own chain reads (gateway and ``veritrace_verify``) do NOT go through the relay: they read the public node
directly, so the relay cannot influence what VERITRACE verifies. It changes only how long the Registry waits.
"""

from __future__ import annotations

import argparse
import http.client
import json
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

SHADOWNET_RPC = "https://node.shadownet.etherlink.com"
MAX_BODY = 4 * 1024 * 1024


class Relay:
    def __init__(self, upstream: str = SHADOWNET_RPC, *, port: int = 0, hold: float = 120.0, interval: float = 1.0,
                 log_path: str | None = None, timeout: float = 30.0):
        u = urlsplit(upstream)
        if u.scheme not in ("https", "http") or not u.hostname:
            raise ValueError("upstream must be an http(s) URL")
        if u.scheme == "http" and u.hostname not in ("127.0.0.1", "localhost"):
            raise ValueError("a plain-http upstream is accepted on loopback only (tests)")
        self.upstream, self.u, self.port = upstream, u, port
        self.hold, self.interval, self.timeout = hold, interval, timeout
        self.log_path, self._lock, self.records = log_path, threading.Lock(), []

    # -- upstream -------------------------------------------------------------------------------------------
    def _post(self, body: bytes) -> tuple[int, bytes, str]:
        cls = http.client.HTTPSConnection if self.u.scheme == "https" else http.client.HTTPConnection
        kw = {"context": ssl.create_default_context()} if self.u.scheme == "https" else {}
        c = cls(self.u.hostname, self.u.port or (443 if self.u.scheme == "https" else 80), timeout=self.timeout, **kw)
        try:
            c.request("POST", self.u.path or "/", body=body, headers={"Content-Type": "application/json"})
            r = c.getresponse()
            return r.status, r.read(MAX_BODY + 1), r.getheader("Content-Type") or "application/json"
        finally:
            c.close()

    def _record(self, rec: dict) -> None:
        rec["at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with self._lock:
            self.records.append(rec)
            if self.log_path:
                with open(self.log_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(rec, sort_keys=True) + "\n")

    def handle(self, body: bytes) -> tuple[int, bytes, str]:
        try:
            req = json.loads(body)
        except ValueError:
            req = None
        method = req.get("method") if isinstance(req, dict) else ("batch" if isinstance(req, list) else None)
        status, resp, ctype = self._post(body)   # every request reaches the node exactly once first
        rec = {"method": method, "held_seconds": 0.0, "polls": 0, "upstream_status": status}
        if method == "eth_getTransactionReceipt" and status == 200:
            params = req.get("params") or []
            rec["tx_hash"] = params[0] if params and isinstance(params[0], str) else None
            started = time.monotonic()
            while _null_result(resp) and time.monotonic() - started < self.hold:
                time.sleep(self.interval)
                s2, r2, c2 = self._post(body)            # a read, repeated; never a write
                rec["polls"] += 1
                if s2 == 200:
                    status, resp, ctype = s2, r2, c2
            rec["held_seconds"] = round(time.monotonic() - started, 1)
            rec["final_null"] = _null_result(resp)
        self._record(rec)
        return status, resp, ctype

    # -- server ---------------------------------------------------------------------------------------------
    def serve(self) -> str:
        relay = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def do_POST(self):  # noqa: N802
                n = int(self.headers.get("Content-Length") or 0)
                if n > MAX_BODY:
                    return self._send(413, b"")
                try:
                    status, body, ctype = relay.handle(self.rfile.read(n))
                except OSError as e:     # upstream unreachable: an error, never a retried write
                    relay._record({"method": None, "error": type(e).__name__})
                    return self._send(502, json.dumps({"error": "upstream unavailable"}).encode())
                return self._send(status, body, ctype)

            def do_GET(self):  # noqa: N802
                return self._send(405, b"")

            def _send(self, code, body, ctype="application/json"):
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", self.port), H)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        return f"http://127.0.0.1:{self.httpd.server_port}/"

    def stop(self) -> None:
        self.httpd.shutdown()


def _null_result(body: bytes) -> bool:
    try:
        doc = json.loads(body)
    except ValueError:
        return False
    return isinstance(doc, dict) and "result" in doc and doc["result"] is None and "error" not in doc


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--upstream", default=SHADOWNET_RPC)
    ap.add_argument("--port", type=int, default=26545)
    ap.add_argument("--hold", type=float, default=120.0, help="longest wait for a null receipt, seconds")
    ap.add_argument("--interval", type=float, default=1.0)
    ap.add_argument("--log", help="JSON-lines log of the relayed requests")
    a = ap.parse_args(argv)
    r = Relay(a.upstream, port=a.port, hold=a.hold, interval=a.interval, log_path=a.log)
    print(json.dumps({"relay": r.serve(), "upstream": a.upstream, "hold_seconds": a.hold}), flush=True)
    threading.Event().wait()
    return 0


if __name__ == "__main__":
    sys.exit(main())
