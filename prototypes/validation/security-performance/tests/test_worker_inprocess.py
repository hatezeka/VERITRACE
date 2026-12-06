"""In-process checks of code that normally runs only inside the bounded subprocess
(benchwork workloads, Merkle verification, worker allow-list and network guard)."""
import hashlib
import socket

import pytest

from veritrace_d03 import benchwork, worker


def test_merkle_rfc9162_small_tree():
    leaves = [bytes([i]) for i in range(7)]
    root = benchwork.merkle_root(leaves)
    # independent recomputation of RFC 9162 MTH for n=7 (split k=4)
    h = lambda b: hashlib.sha256(b).digest()
    L = [h(b"\x00" + x) for x in leaves]
    N = lambda a, b: h(b"\x01" + a + b)
    expect = N(N(N(L[0], L[1]), N(L[2], L[3])), N(N(L[4], L[5]), L[6]))
    assert root == expect
    for m in range(7):
        path = benchwork.merkle_path(m, leaves)
        assert benchwork.merkle_verify(m, 7, leaves[m], path, root)
        assert not benchwork.merkle_verify(m, 7, b"x", path, root)
        if path:
            assert not benchwork.merkle_verify(m, 7, leaves[m], path[:-1], root)


@pytest.mark.parametrize("workload,params", [
    ("sha256", {"bytes": 4096}), ("ed25519_verify", {"bytes": 64}), ("merkle_proof_verify", {"leaves": 64}),
    ("jcs_canonicalize", {"members": 20}), ("manifest_processing", {"members": 20}), ("audit_chain_verify", {"entries": 20}),
])
def test_workloads_in_process(workload, params):
    r = benchwork.run({"workload": workload, "params": params, "seed": 1, "warmup": 1, "repetitions": 2,
                       "iterations": 5, "concurrency": 1, "op_timeout_s": None})
    assert len(r["reps"]) == 2 and all(s == "ok" for rep in r["reps"] for s in rep["status"])
    r2 = benchwork.run({"workload": workload, "params": params, "seed": 1, "warmup": 0, "repetitions": 1,
                        "iterations": 5, "concurrency": 1, "op_timeout_s": None})
    assert r["outcome"] == r2["outcome"], "outcome digest independent of repetitions/timing"


def test_worker_rejects_non_target_module():
    with pytest.raises(PermissionError):
        worker._run_target({"module": "os", "variant": "reference", "cases": []})


def test_worker_records_target_exception_as_observation():
    out = worker._run_target({"module": "veritrace_d03.targets.replay", "variant": "reference", "fixture": {"window_seconds": 300},
                              "cases": [{"id": "c", "op": "no-such-op", "args": {}}]})
    assert "exception" in out["results"][0]["observed"]


def test_network_guard_refuses_non_loopback(monkeypatch):
    monkeypatch.setattr(socket.socket, "connect", socket.socket.connect)
    worker._guard_network(False)
    s = socket.socket()
    try:
        with pytest.raises(PermissionError):
            s.connect(("192.0.2.1", 443))   # TEST-NET-1, never reached
        with pytest.raises(PermissionError):
            s.connect(("127.0.0.1", 9))     # loopback also refused unless allowed
    finally:
        s.close()
