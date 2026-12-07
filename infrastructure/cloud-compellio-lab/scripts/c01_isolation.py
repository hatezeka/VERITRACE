"""C01-NET: isolation probes from the evaluator container on the internal lab network.

Expects: lab services reachable by name; no DNS resolution or TCP egress to public addresses.
Uses only TEST/public anycast addresses for the negative probes; nothing is sent beyond a TCP SYN.
"""
import json
import socket
import sys

sys.path.insert(0, "/work/scripts")
import vtlab  # noqa: E402


def tcp(host, port, timeout=5):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return "connected"
    except Exception as exc:
        return f"{type(exc).__name__}: {exc}"


def dns(name):
    try:
        return sorted({a[4][0] for a in socket.getaddrinfo(name, 443)})
    except Exception as exc:
        return f"{type(exc).__name__}: {exc}"


out = {"experiment": "C01-NET", "at": vtlab.now(),
       "internalReachability": {h: tcp(h, p) for h, p in (("ethereum", 8545), ("registry-api", 8080), ("bcbcti", 8080))},
       "publicDns": {n: dns(n) for n in ("github.com", "ghcr.io")},
       "publicTcpEgress": {f"{h}:{p}": tcp(h, p) for h, p in (("1.1.1.1", 443), ("8.8.8.8", 53))}}
out["egressBlocked"] = all(v != "connected" for v in out["publicTcpEgress"].values()) and \
    all(isinstance(v, str) for v in out["publicDns"].values())
out["servicesReachable"] = all(v == "connected" for v in out["internalReachability"].values())
vtlab.write_json("C01_NET_ISOLATION.json", out)
print(json.dumps(out, indent=1))
