"""Benchmark workloads executed inside the bounded worker process.

Every workload op returns a deterministic output token; the digest of those tokens
is the reproducible OUTCOME, kept separate from timing MEASUREMENTS.
"""
from __future__ import annotations

import hashlib
import json
import random
import resource
import time
from concurrent.futures import ThreadPoolExecutor

import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def _merkle_leaf(b):
    return hashlib.sha256(b"\x00" + b).digest()


def _merkle_node(l, r):
    return hashlib.sha256(b"\x01" + l + r).digest()


def merkle_root(leaves):
    if len(leaves) == 1:
        return _merkle_leaf(leaves[0])
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return _merkle_node(merkle_root(leaves[:k]), merkle_root(leaves[k:]))


def merkle_path(m, leaves):
    if len(leaves) == 1:
        return []
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    if m < k:
        return merkle_path(m, leaves[:k]) + [merkle_root(leaves[k:])]
    return merkle_path(m - k, leaves[k:]) + [merkle_root(leaves[:k])]


def merkle_verify(idx, size, leaf, path, root):
    """RFC 9162 section 2.1.3.2 inclusion verification."""
    if idx >= size:
        return False
    fn, sn, r = idx, size - 1, _merkle_leaf(leaf)
    for p in path:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = _merkle_node(p, r)
            if not fn & 1:
                while fn & 1 == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = _merkle_node(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


class Workload:
    def __init__(self, name, p, seed):
        self.name, self.p = name, p
        rng = random.Random(f"{seed}:{name}")
        if name == "sha256":
            self.data = rng.randbytes(p["bytes"])
        elif name == "ed25519_verify":
            k = Ed25519PrivateKey.from_private_bytes(rng.randbytes(32))
            self.msgs = [rng.randbytes(p.get("bytes", 256)) for _ in range(64)]
            self.sigs = [k.sign(m) for m in self.msgs]
            self.pub = k.public_key()
        elif name == "merkle_proof_verify":
            n = p["leaves"]
            self.leaves = [rng.randbytes(32) for _ in range(n)]
            self.root = merkle_root(self.leaves)
            self.proofs = {i: merkle_path(i, self.leaves) for i in rng.sample(range(n), min(64, n))}
        elif name in ("jcs_canonicalize", "manifest_processing"):
            m = p["members"]
            self.blobs = [rng.randbytes(64) for _ in range(m)]
            self.manifest = {"format": "d03-bench", "entries": [
                {"id": f"e{i:06d}", "sha256": hashlib.sha256(b).hexdigest(), "size": len(b)} for i, b in enumerate(self.blobs)]}
            self.manifest_json = json.dumps(self.manifest)
        elif name == "audit_chain_verify":
            prev, self.chain = "0" * 64, []
            for i in range(p["entries"]):
                e = {"seq": i + 1, "prev": prev, "a": f"x{i}"}
                e["hash"] = hashlib.sha256(rfc8785.dumps({k: v for k, v in e.items() if k != "hash"})).hexdigest()
                self.chain.append(e)
                prev = e["hash"]
        elif name == "fault_injection":
            self.rng_seed = seed
        self.counter = 0

    def op(self, i):
        n = self.name
        if n == "sha256":
            return hashlib.sha256(self.data).hexdigest()[:16]
        if n == "ed25519_verify":
            j = i % len(self.msgs)
            self.pub.verify(self.sigs[j], self.msgs[j])
            return "ok"
        if n == "merkle_proof_verify":
            keys = sorted(self.proofs)
            m = keys[i % len(keys)]
            ok = merkle_verify(m, len(self.leaves), self.leaves[m], self.proofs[m], self.root)
            if not ok:
                raise ValueError("proof failed")
            return f"{m}"
        if n == "jcs_canonicalize":
            return hashlib.sha256(rfc8785.dumps(self.manifest)).hexdigest()[:16]
        if n == "manifest_processing":
            man = json.loads(self.manifest_json)
            for e, b in zip(man["entries"], self.blobs):
                if hashlib.sha256(b).hexdigest() != e["sha256"]:
                    raise ValueError("digest")
            return str(len(man["entries"]))
        if n == "audit_chain_verify":
            prev = "0" * 64
            for e in self.chain:
                if e["prev"] != prev or hashlib.sha256(rfc8785.dumps({k: v for k, v in e.items() if k != "hash"})).hexdigest() != e["hash"]:
                    raise ValueError("chain")
                prev = e["hash"]
            return prev[:16]
        if n == "fault_injection":
            # deterministic: every 7th op fails, every 11th op is slow (exceeds per-op timeout)
            if i % 7 == 3:
                raise RuntimeError("injected failure")
            if i % 11 == 5:
                time.sleep(self.p["slow_seconds"])
            return "ok"
        raise ValueError(f"unknown workload {n}")


def _timed(w, i, op_timeout):
    t0 = time.perf_counter_ns()
    try:
        out = w.op(i)
        status = "ok"
    except Exception as e:  # noqa: BLE001 - failures are data
        out, status = type(e).__name__, "fail"
    dt = time.perf_counter_ns() - t0
    if status == "ok" and op_timeout is not None and dt > op_timeout * 1e9:
        status = "timeout"  # censored: cooperative ops cannot be pre-empted; result discarded
    return i, status, dt, out


def run(req: dict) -> dict:
    p = req["params"]
    t_setup = time.perf_counter_ns()
    w = Workload(req["workload"], p, req["seed"])
    setup_ns = time.perf_counter_ns() - t_setup
    cold = _timed(w, 0, req.get("op_timeout_s"))  # first op in a fresh process
    for i in range(req["warmup"]):
        _timed(w, i, None)
    reps = []
    outs = []
    for rep in range(req["repetitions"]):
        t0 = time.perf_counter_ns()
        if req["concurrency"] == 1:
            res = [_timed(w, i, req.get("op_timeout_s")) for i in range(req["iterations"])]
        else:
            with ThreadPoolExecutor(max_workers=req["concurrency"]) as ex:
                res = list(ex.map(lambda i: _timed(w, i, req.get("op_timeout_s")), range(req["iterations"])))
        wall = time.perf_counter_ns() - t0
        res.sort()
        reps.append({"wall_ns": wall, "lat_ns": [r[2] for r in res], "status": [r[1] for r in res]})
        outs.append([(r[0], r[1], r[3]) for r in res])
    ru = resource.getrusage(resource.RUSAGE_SELF)
    return {"setup_ns": setup_ns, "cold": {"status": cold[1], "lat_ns": cold[2]}, "reps": reps,
            "peak_rss_kib": ru.ru_maxrss, "cpu_user_s": ru.ru_utime, "cpu_sys_s": ru.ru_stime,
            "outcome": hashlib.sha256(json.dumps(outs[0], sort_keys=True).encode()).hexdigest()}


def probe(req: dict) -> dict:
    """Resource-limit probes: allocate memory, burn CPU, write a file, or emit output."""
    kind = req["probe"]
    if kind == "memory":
        blocks = [bytearray(1024 * 1024) for _ in range(req["mib"])]
        return {"allocated_mib": len(blocks)}
    if kind == "cpu":
        x, t0 = 0, time.process_time()
        while time.process_time() - t0 < req["seconds"]:
            x += 1
        return {"spins": x}
    if kind == "sleep":
        time.sleep(req["seconds"])
        return {"slept": req["seconds"]}
    if kind == "file":
        with open("probe.bin", "wb") as fh:
            for _ in range(req["mib"]):
                fh.write(b"\0" * 1024 * 1024)
        return {"written_mib": req["mib"]}
    if kind == "output":
        return {"blob": "x" * req["bytes"]}
    raise ValueError(kind)
