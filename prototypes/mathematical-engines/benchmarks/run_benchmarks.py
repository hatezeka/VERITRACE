"""Bounded micro-benchmarks for the CLAUDE.C01 reference engines.

    PYTHONPATH=src python benchmarks/run_benchmarks.py [--out PATH] [--quick]

Preparation for EXP-01..EXP-04 measurement methodology ONLY. These numbers
describe this pure-Python prototype on the recorded machine; they are not
EXP results and must not be extrapolated to the integrated production system.
Timing and memory are measured in separate passes (tracemalloc perturbs timing).
"""

from __future__ import annotations

import argparse
import gc
import hashlib
import json
import os
import platform
import random
import resource
import statistics
import sys
import tempfile
import time
import tracemalloc
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import cryptography  # noqa: E402
import rfc8785  # noqa: E402,F401

from veritrace_math import hashchain, jcs, merkle, raw, signature  # noqa: E402

MiB = 1024 * 1024


def pct(sorted_vals: list[float], p: float) -> float:
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    k = (len(sorted_vals) - 1) * p
    lo, hi = int(k), min(int(k) + 1, len(sorted_vals) - 1)
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (k - lo)


def timeit(fn, reps: int, warmup: int = 2) -> dict:
    for _ in range(warmup):
        fn()
    samples = []
    for _ in range(reps):
        gc.disable()
        t0 = time.perf_counter_ns()
        fn()
        t1 = time.perf_counter_ns()
        gc.enable()
        samples.append((t1 - t0) / 1e3)  # microseconds
    s = sorted(samples)
    med = statistics.median(s)
    return {
        "unit": "microseconds", "repetitions": reps, "warmup": warmup,
        "median": med, "p05": pct(s, 0.05), "p95": pct(s, 0.95), "min": s[0], "max": s[-1],
        "stdev": statistics.stdev(s) if len(s) > 1 else 0.0,
        "cv": (statistics.stdev(s) / statistics.mean(s)) if len(s) > 1 else 0.0,
    }


def peak_bytes(fn) -> int:
    gc.collect()
    tracemalloc.start()
    fn()
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return peak


def environment() -> dict:
    cpu = "unknown"
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    mem = None
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal"):
                mem = int(line.split()[1]) * 1024
    except OSError:
        pass
    import ssl

    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "python": sys.version.split()[0], "implementation": platform.python_implementation(),
        "platform": platform.platform(), "machine": platform.machine(), "cpu_model": cpu,
        "logical_cpus": os.cpu_count(), "mem_total_bytes": mem, "openssl": ssl.OPENSSL_VERSION,
        "cryptography": cryptography.__version__, "rfc8785": "0.1.4",
        "environment_kind": "shared cloud container (virtualized; noisy neighbours possible)",
    }


def bench_raw(quick: bool) -> dict:
    out = {"sha256_bytes": [], "sha256_file_stream": []}
    rng = random.Random(1)
    sizes = [1024, 64 * 1024, MiB, 16 * MiB] + ([] if quick else [64 * MiB])
    for size in sizes:
        data = rng.randbytes(size)
        reps = 101 if size <= MiB else 15
        t = timeit(lambda: raw.sha256_bytes(data), reps)
        t["input_bytes"] = size
        t["throughput_MiB_s_at_median"] = size / MiB / (t["median"] / 1e6)
        out["sha256_bytes"].append(t)
        ref = hashlib.sha256(data).digest()
        v = timeit(lambda: raw.verify_bytes(data, ref), reps)
        v["input_bytes"] = size
        out.setdefault("verify_bytes", []).append(v)
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "evidence.bin"
        size = 32 * MiB if quick else 128 * MiB
        with open(p, "wb") as fh:
            for _ in range(size // MiB):
                fh.write(rng.randbytes(MiB))
        for chunk in (64 * 1024, MiB):
            t = timeit(lambda: raw.sha256_file(p, chunk_size=chunk), 7, warmup=1)
            t.update(input_bytes=size, chunk_bytes=chunk, throughput_MiB_s_at_median=size / MiB / (t["median"] / 1e6),
                     note="file is in the page cache after warmup; measures hashing + read syscalls, not disk")
            out["sha256_file_stream"].append(t)
        out["sha256_file_peak_traced_bytes"] = peak_bytes(lambda: raw.sha256_file(p))
    return out


def _manifest(members: int) -> bytes:
    rng = random.Random(members)
    obj = {f"k{rng.randrange(10**9):09d}": {"s": "é€\U0001f600" * 3, "n": rng.random() * 10**rng.randrange(-8, 25),
                                           "a": [1, 2.5, None, True]} for _ in range(members)}
    return json.dumps(obj, indent=1).encode()


def bench_jcs(quick: bool) -> list:
    out = []
    for members in [10, 100, 1000] + ([] if quick else [10000]):
        text = _manifest(members)
        reps = 51 if members <= 1000 else 11
        t = timeit(lambda: jcs.jcs_sha256(text), reps)
        t.update(input_bytes=len(text), members=members, canonical_bytes=len(jcs.canonicalize(text)))
        t["peak_traced_bytes"] = peak_bytes(lambda: jcs.jcs_sha256(text))
        out.append(t)
    return out


def bench_merkle(quick: bool) -> list:
    out = []
    sizes = [16, 256, 1000, 4096, 65536] + ([] if quick else [131072])
    for n in sizes:
        rng = random.Random(n)
        digests = [rng.randbytes(32) for _ in range(n)]
        build = timeit(lambda: merkle.MerkleTree.from_manifest_digests(digests), 9 if n <= 4096 else 5, warmup=1)
        tree = merkle.MerkleTree.from_manifest_digests(digests)
        idx = [rng.randrange(n) for _ in range(200)]
        proofs = {i: tree.inclusion_proof(i) for i in idx}
        lh = {i: tree.leaf_hash_at(i) for i in idx}
        gen = timeit(lambda: [tree.inclusion_proof(i) for i in idx], 15)
        ver = timeit(lambda: [merkle.verify_inclusion(leaf_hash_value=lh[i], leaf_index=i, tree_size=n,
                                                      proof=proofs[i], root=tree.root) for i in idx], 15)
        lengths = [len(p) for p in proofs.values()]
        old = max(1, n // 3)
        cons = timeit(lambda: tree.consistency_proof(old), 9)
        out.append({
            "leaves": n,
            "build_root": build,
            "inclusion_proof_generation_per_proof_us_median": gen["median"] / len(idx),
            "inclusion_proof_generation_batch": gen,
            "inclusion_proof_verification_per_proof_us_median": ver["median"] / len(idx),
            "inclusion_proof_verification_batch": ver,
            "proofs_sampled": len(idx),
            "proof_nodes_min_mean_max": [min(lengths), statistics.mean(lengths), max(lengths)],
            "proof_bytes_max": 32 * max(lengths),
            "ceil_log2_n": (n - 1).bit_length(),
            "consistency_proof_generation": {**cons, "old_size": old, "nodes": len(tree.consistency_proof(old))},
            "build_peak_traced_bytes": peak_bytes(lambda: merkle.MerkleTree.from_manifest_digests(digests)),
        })
    return out


def bench_chain(quick: bool) -> list:
    out = []
    for n in [1000, 10000] + ([] if quick else [100000]):
        rng = random.Random(n)
        ds = [rng.randbytes(32) for _ in range(n)]
        build = timeit(lambda: hashchain.build_chain(ds), 7 if n < 100000 else 3, warmup=1)
        entries = hashchain.build_chain(ds)
        head = entries[-1].head
        ver = timeit(lambda: hashchain.verify_chain(entries, trusted_head=head, trusted_length=n),
                     7 if n < 100000 else 3, warmup=1)
        seq = timeit(lambda: hashchain.verify_digest_sequence(ds, trusted_head=head), 7 if n < 100000 else 3, warmup=1)
        out.append({"entries": n, "build": build, "verify_stored_links": ver, "verify_digest_sequence": seq,
                    "build_peak_traced_bytes": peak_bytes(lambda: hashchain.build_chain(ds))})
    return out


def bench_signature() -> dict:
    seed = random.Random(7).randbytes(32)
    pk = signature.public_key_from_seed(seed)
    h_m = hashlib.sha256(b"m").digest()
    s = signature.sign_manifest_digest_for_testing(seed, h_m)
    return {"sign": timeit(lambda: signature.sign_manifest_digest_for_testing(seed, h_m), 301),
            "verify": timeit(lambda: signature.verify_manifest_signature(pk, h_m, s), 301),
            "signature_bytes": len(s), "message_bytes": len(signature.manifest_signing_message(h_m))}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("--quick", action="store_true")
    a = ap.parse_args()
    t0 = time.perf_counter()
    res = {
        "notice": ("CLAUDE.C01 prototype micro-benchmarks. Preparation for EXP-01..EXP-04 methodology only; "
                   "not EXP results; not extrapolable to the integrated production system."),
        "environment": environment(),
        "raw_sha256": bench_raw(a.quick),
        "jcs_sha256": bench_jcs(a.quick),
        "merkle": bench_merkle(a.quick),
        "hash_chain": bench_chain(a.quick),
        "ed25519": bench_signature(),
    }
    res["process_max_rss_bytes"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024
    res["wall_seconds"] = time.perf_counter() - t0
    text = json.dumps(res, indent=1)
    if a.out:
        a.out.write_text(text + "\n", encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
