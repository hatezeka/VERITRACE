"""Reproduction and fix of the AUTH-07 Registry 500 (offline: a loopback slow-mining chain, no network, no key).

``deploy_like_registry`` follows compellio/DCAP.Web@341ddd7a ``Contracts/TARContract.cs`` ``DeployAsync`` line by
line, with its two 2-second sleeps scaled by ``SCALE`` so the test is fast:

    116 transactionHash = await deploymentHandler.SendRequestAsync(deployment);   -> eth_sendRawTransaction
    117 Thread.Sleep(2000);
    119 await web3.Eth.Transactions.GetTransactionByHash.SendRequestAsync(...);     -> eth_getTransactionByHash
    120 Thread.Sleep(2000);
    129 var receipt = await web3.Eth.Transactions.GetTransactionReceipt.SendRequestAsync(transactionHash);
    130 ContractAddress = receipt.ContractAddress;                                  -> NullReferenceException if null

``SlowChain`` mines a transaction ``mine_after`` seconds after it is sent, like a public node under load, and
answers ``eth_getTransactionReceipt`` with ``null`` until then (the JSON-RPC behaviour of an unmined transaction).
"""

from __future__ import annotations

import json
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import receipt_relay as RR  # noqa: E402

SCALE = 0.1                    # 2 s in DeployAsync -> 0.2 s here
TX = "0x" + "ab" * 32
CONTRACT = "0x" + "cd" * 20


class SlowChain:
    def __init__(self, mine_after: float):
        self.mine_after, self.sent_at, self.calls = mine_after, None, []

    def serve(self) -> str:
        chain = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):  # noqa: N802
                req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                chain.calls.append(req["method"])
                result = None
                if req["method"] == "eth_sendRawTransaction":
                    chain.sent_at = time.monotonic()
                    result = TX
                elif req["method"] == "eth_getTransactionByHash":
                    result = {"hash": TX, "blockNumber": None}
                elif req["method"] == "eth_getTransactionReceipt":
                    mined = chain.sent_at is not None and time.monotonic() - chain.sent_at >= chain.mine_after
                    result = {"transactionHash": TX, "contractAddress": CONTRACT, "status": "0x1"} if mined else None
                elif req["method"] == "eth_chainId":
                    result = "0x1f34f"
                body = json.dumps({"jsonrpc": "2.0", "id": req.get("id"), "result": result}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        return f"http://127.0.0.1:{self.httpd.server_port}/"


def _rpc(url, method, params):
    req = urllib.request.Request(url, data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                                                       "params": params}).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read())


def deploy_like_registry(chain_url: str) -> str:
    tx = _rpc(chain_url, "eth_sendRawTransaction", ["0xf8"])["result"]          # line 116
    time.sleep(2 * SCALE)                                                       # line 117
    _rpc(chain_url, "eth_getTransactionByHash", [tx])                           # line 119
    time.sleep(2 * SCALE)                                                       # line 120
    receipt = _rpc(chain_url, "eth_getTransactionReceipt", [tx])["result"]     # line 129
    if receipt is None:                                                         # line 130
        raise AttributeError("NullReferenceException at TARContract.cs:line 130 (receipt is null)")
    return receipt["contractAddress"]


@pytest.fixture()
def slow_chain():
    c = SlowChain(mine_after=10 * SCALE)          # mined after ~1 s, i.e. ~10 s on the real time scale
    url = c.serve()
    yield c, url
    c.httpd.shutdown()


def test_before_registry_sequence_against_a_slow_chain_dereferences_a_null_receipt(slow_chain):
    chain, url = slow_chain
    with pytest.raises(AttributeError, match="line 130"):
        deploy_like_registry(url)
    # ...although the deployment was sent and is mined shortly after, as in AUTH-07.
    assert chain.calls.count("eth_sendRawTransaction") == 1
    time.sleep(10 * SCALE)
    assert _rpc(url, "eth_getTransactionReceipt", [TX])["result"]["contractAddress"] == CONTRACT


def test_after_the_relay_holds_the_null_receipt_until_mined_and_sends_the_write_once(slow_chain, tmp_path):
    chain, url = slow_chain
    relay = RR.Relay(url, hold=50 * SCALE, interval=SCALE, log_path=str(tmp_path / "relay.jsonl"))
    try:
        assert deploy_like_registry(relay.serve()) == CONTRACT
    finally:
        relay.stop()
    assert chain.calls.count("eth_sendRawTransaction") == 1          # the write reached the node exactly once
    rec = [r for r in relay.records if r["method"] == "eth_getTransactionReceipt"][0]
    assert rec["tx_hash"] == TX and rec["polls"] >= 1 and rec["final_null"] is False
    logged = [json.loads(x) for x in (tmp_path / "relay.jsonl").read_text().splitlines()]
    assert [x["method"] for x in logged] == ["eth_sendRawTransaction", "eth_getTransactionByHash",
                                             "eth_getTransactionReceipt"]
    assert all("params" not in x for x in logged)                    # no request parameters are logged


def test_relay_hold_is_bounded_and_returns_the_null_answer(tmp_path):
    chain = SlowChain(mine_after=1e9)                                # never mined
    url = chain.serve()
    relay = RR.Relay(url, hold=3 * SCALE, interval=SCALE)
    try:
        r = relay.serve()
        _rpc(r, "eth_sendRawTransaction", ["0xf8"])
        t0 = time.monotonic()
        assert _rpc(r, "eth_getTransactionReceipt", [TX])["result"] is None
        assert time.monotonic() - t0 < 3 * SCALE + 1.0
    finally:
        relay.stop()
        chain.httpd.shutdown()
    assert relay.records[-1]["final_null"] is True


def test_relay_returns_other_answers_byte_for_byte_and_accepts_only_safe_upstreams(slow_chain):
    chain, url = slow_chain
    relay = RR.Relay(url, hold=SCALE, interval=SCALE)
    try:
        r = relay.serve()
        body = json.dumps({"jsonrpc": "2.0", "id": 7, "method": "eth_chainId", "params": []}).encode()
        direct = urllib.request.urlopen(urllib.request.Request(url, data=body, method="POST",
                                                               headers={"Content-Type": "application/json"})).read()
        relayed = urllib.request.urlopen(urllib.request.Request(r, data=body, method="POST",
                                                                headers={"Content-Type": "application/json"})).read()
        assert relayed == direct
        assert relay.httpd.server_address[0] == "127.0.0.1"
    finally:
        relay.stop()
    with pytest.raises(ValueError):
        RR.Relay("http://node.shadownet.etherlink.com")             # plain http off loopback
    with pytest.raises(ValueError):
        RR.Relay("ftp://127.0.0.1/")


def test_registry_environment_points_at_the_relay_only_on_loopback(tmp_path):
    import registry_testnet as R
    key = "0x" + "11" * 32
    env = R.registry_environment({}, key, tmp_path, "http://127.0.0.1:26545/")
    assert env["DCAP__BlockchainUrl"] == "http://127.0.0.1:26545/" and env["DCAP__BlockchainId"] == "127823"
    assert R.registry_environment({}, key, tmp_path)["DCAP__BlockchainUrl"] == "https://node.shadownet.etherlink.com/"
    with pytest.raises(R.Refused):
        R.registry_environment({}, key, tmp_path, "http://192.0.2.1:26545/")
