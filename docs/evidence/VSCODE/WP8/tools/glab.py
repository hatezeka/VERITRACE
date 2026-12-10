"""WP8 helper used inside the private fixture namespace (loopback only). Read-only toward the chain and Registry.

    python -B glab.py wait-rpc URL [SECONDS]        wait until eth_blockNumber answers
    python -B glab.py genesis URL                   print block 0 hash (the provisioning record of this lab)
    python -B glab.py anvil-key CONFIG              print private_keys[0] of anvil --config-out (never logged)
    python -B glab.py wait-http URL [SECONDS]       wait until GET URL answers with a status below 500
    python -B glab.py chain-stats URL               JSON: head, transactions, contract creations (to == null)
    python -B glab.py double-posts URL              tar_posts of the labelled TEST DOUBLE control route
    python -B glab.py storage-count DIR             number of regular files below DIR
"""

import json
import os
import sys
import time
import urllib.error
import urllib.request


def rpc(url, method, params):
    req = urllib.request.Request(url, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
                                 .encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as r:
        doc = json.loads(r.read())
    if "error" in doc:
        raise RuntimeError(doc["error"])
    return doc["result"]


def wait(fn, seconds):
    end = time.time() + seconds
    while True:
        try:
            if fn():
                return 0
        except (OSError, urllib.error.URLError, RuntimeError, ValueError):
            pass
        if time.time() > end:
            return 1
        time.sleep(0.5)


def http_up(url):
    try:
        with urllib.request.urlopen(url, timeout=3) as r:
            return r.status < 500
    except urllib.error.HTTPError as e:
        return e.code < 500


def main():
    cmd, arg = sys.argv[1], sys.argv[2]
    extra = float(sys.argv[3]) if len(sys.argv) > 3 else 60
    if cmd == "wait-rpc":
        return wait(lambda: rpc(arg, "eth_blockNumber", []) is not None, extra)
    if cmd == "genesis":
        print(rpc(arg, "eth_getBlockByNumber", ["0x0", False])["hash"])
        return 0
    if cmd == "anvil-key":
        print(json.load(open(arg))["private_keys"][0])
        return 0
    if cmd == "wait-http":
        return wait(lambda: http_up(arg), extra)
    if cmd == "chain-stats":
        head = int(rpc(arg, "eth_blockNumber", []), 16)
        txs, creations = 0, 0
        for n in range(head + 1):
            blk = rpc(arg, "eth_getBlockByNumber", [hex(n), True])
            for tx in blk["transactions"]:
                txs += 1
                creations += 1 if tx.get("to") in (None, "") else 0
        print(json.dumps({"head": head, "transactions": txs, "contractCreations": creations}))
        return 0
    if cmd == "double-posts":
        with urllib.request.urlopen(arg.rstrip("/") + "/__double/requests", timeout=5) as r:
            print(json.loads(r.read())["tar_posts"])
        return 0
    if cmd == "storage-count":
        print(sum(len(files) for _, _, files in os.walk(arg)))
        return 0
    return 64


if __name__ == "__main__":
    sys.exit(main())
