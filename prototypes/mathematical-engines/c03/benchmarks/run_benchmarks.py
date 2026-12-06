"""Standalone, reproducible measurements of Engines I, J and K and the combined workflow (CLAUDE.C03).

Every measurement runs in a fresh child process (isolated RSS; no warm caches carried between cases).
Timing runs and memory runs are separate because tracemalloc distorts timing. Inputs are generated from
fixed seeds. Three classes of result are kept apart:
  * "algorithm": one engine operation, timed directly;
  * "workflow":  the combined offline C01-C03 demonstration, end to end;
  * "simulation": SIMULATED batching (synthetic traces, synthetic service times, caller-supplied cost
                  units). Simulated latency is model output, not a measured system latency.
Results describe THIS prototype on THIS machine only and are never extrapolated to sizes that were not run.

Usage:
    python benchmarks/run_benchmarks.py --out results.json [--quick]
    python benchmarks/run_benchmarks.py --child '<json spec>'      (internal)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import random
import resource
import statistics
import subprocess
import sys
import time
import tracemalloc
from pathlib import Path

HERE = Path(__file__).resolve().parent
C03 = HERE.parent
sys.path[:0] = [str(C03 / "src"), str(C03.parent / "c02" / "src"), str(C03.parent / "src")]

from veritrace_math import merkle  # noqa: E402
from veritrace_c03 import batching as bt  # noqa: E402
from veritrace_c03 import simulator as sim  # noqa: E402
from veritrace_c03 import trust  # noqa: E402
from veritrace_c03 import verifier as vf  # noqa: E402
from veritrace_c03 import workflow as wf  # noqa: E402
from veritrace_c03.common import check, ok  # noqa: E402
from veritrace_c03.common import Outcome  # noqa: E402

SEED = 0xC03B


def pct(values: list[float]) -> dict:
    v = sorted(values)
    if not v:
        return {}
    q = lambda p: v[min(len(v) - 1, max(0, int(round(p * (len(v) - 1)))))]  # noqa: E731
    return {"n": len(v), "p50_ms": q(0.5) * 1e3, "p95_ms": q(0.95) * 1e3, "p99_ms": q(0.99) * 1e3,
            "max_ms": v[-1] * 1e3, "mean_ms": statistics.fmean(v) * 1e3,
            "stdev_ms": statistics.pstdev(v) * 1e3}


def sample(fn, k: int) -> list[float]:
    out = []
    for _ in range(k):
        t0 = time.perf_counter()
        fn()
        out.append(time.perf_counter() - t0)
    return out


def digest(i: int) -> bytes:
    return hashlib.sha256(f"bench/{i}".encode()).digest()


# --------------------------------------------------------------------- Engine I


def trust_inputs(history: int, checks: int):
    rng = random.Random(SEED + history)
    recs = tuple(trust.Adjudication("src", f"it-{k}", "cohort", rng.random() < 0.9, 1000 + k % 500, "analyst",
                                    f"g{k % max(1, history // 3)}" if k % 3 == 0 else None)
                 for k in range(history))
    integ = tuple(ok(f"check_{j}") for j in range(checks))
    pol = trust.TrustPolicy("bench", "0", frozenset(f"check_{j}" for j in range(checks)), "sign",
                            frozenset({trust.Dim.I, trust.Dim.A, trust.Dim.C, trust.Dim.R}),
                            reliability_min_sample=30, reliability_z=1.96, quality_max_age=1000)
    inp = trust.TrustInput("t", "ev", "1", 2000, integ, ok("ed25519_signature"), ok("signer_trust"),
                           trust.CompletenessEvidence("s", True, True, 0, 999, True,
                                                      tuple((k * 10, k * 10 + 1, "PENDING") for k in range(5))),
                           trust.ReliabilityEvidence("src", "cohort", recs),
                           trust.QualityEvidence(True, 1990, "EVIDENCE_SUPPORTED",
                                                 tuple(trust.Corroboration(f"c{k}", "SUPPORTS") for k in range(5))))
    return inp, pol


def child_trust(spec: dict) -> dict:
    h, c = spec["history"], spec["checks"]
    inp, pol = trust_inputs(h, c)
    if spec["mode"] == "memory":
        tracemalloc.start()
        a = trust.evaluate_trust(inp, pol)
        d = a.to_dict()
        cur, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        return {"history": h, "checks": c, "tracemalloc_peak_bytes": peak, "retained_bytes": cur, "keys": len(d)}
    k = spec["samples"]
    a = trust.evaluate_trust(inp, pol)
    ev = sample(lambda: trust.evaluate_trust(inp, pol), k)
    ex = sample(a.to_dict, k)
    return {"history": h, "checks": c, "evaluate": pct(ev), "explanation_to_dict": pct(ex),
            "interpretation": a.interpretation, "reliabilityGroups": a.dimensions[trust.Dim.R].factors["groups"]}


# --------------------------------------------------------------------- Engine J


def child_policy(spec: dict) -> dict:
    """Latency of one adaptive decision over a scope queue of n pending items (no seal possible)."""
    n = spec["n"]
    pol = bt.AdaptiveDeadlinePolicy(100, 1e18, 1e-9, 0)
    q = bt._ScopeQueue(("t", "s", "e"))
    for i in range(n):
        it = bt.BatchItem("t", f"e{i}", digest(i), i, 10_000_000 + i, None, "s", "e")
        q.pending[i] = it
        q.sum_arrival += it.arrival
        q.heap.append((it.absolute_deadline, i))
    q.heap.sort()
    k = spec["samples"]
    times = sample(lambda: pol.decide(q, n, n, n + 1), k)
    return {"pending": n, "decide": pct(times), "decision": repr(pol.decide(q, n, n, n + 1))}


def child_batching(spec: dict) -> dict:
    """Admission + sealing throughput with an always-free writer (Merkle and all proofs included)."""
    n, cap = spec["n"], spec["cap"]
    items = [bt.BatchItem("t", f"e{i}", digest(i), i, 50, None, "s", "e") for i in range(n)]
    sc = bt.BatchScheduler(policy=bt.AdaptiveDeadlinePolicy(10, 0.0, 0.0), limits=bt.Limits(cap, n + 1),
                           service_bound=10)
    if spec["mode"] == "memory":
        tracemalloc.start()
        for it in items:
            sc.admit(it, it.arrival)
        cur, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        return {"items": n, "pending_retained_bytes": cur, "peak_bytes": peak, "bytes_per_pending_item": cur / n,
                "note": "admission state only (identity map, queues, heap); item objects created before tracing"}
    t0 = time.perf_counter()
    for it in items:
        sc.admit(it, it.arrival)
        sc.step(it.arrival)
    sc.close(n + 100, final="SEAL_PARTIAL")
    total = time.perf_counter() - t0
    bs = list(sc.batches.values())
    m = sum(b.merkle_seconds for b in bs)
    p = sum(b.proof_seconds for b in bs)
    return {"items": n, "cap": cap, "total_s": total, "items_per_s": n / total, "batches": len(bs),
            "merkle_s": m, "proof_s": p, "scheduling_s": total - m - p, "conserved": sc.conservation().conserved}


def child_merkle(spec: dict) -> dict:
    n = spec["n"]
    ds = [digest(i) for i in range(n)]
    t0 = time.perf_counter()
    tree = merkle.MerkleTree.from_manifest_digests(ds)
    root = tree.root
    t1 = time.perf_counter()
    proofs = [tree.inclusion_proof(i) for i in range(n)]
    t2 = time.perf_counter()
    rng = random.Random(SEED)
    idx = [rng.randrange(n) for _ in range(min(n, spec["samples"]))]
    ver = []
    for i in idx:
        a = time.perf_counter()
        r = merkle.verify_manifest_inclusion(manifest_digest=ds[i], leaf_index=i, tree_size=n, proof=proofs[i],
                                             root=root)
        ver.append(time.perf_counter() - a)
        assert r.is_valid
    return {"leaves": n, "build_root_s": t1 - t0, "all_proofs_s": t2 - t1,
            "proof_nodes_max": max(len(p) for p in proofs), "verify_inclusion": pct(ver)}


# --------------------------------------------------------------------- Engine K


def child_verifier(spec: dict) -> dict:
    n = spec["world"]
    w = wf.build_world(n, batch_cap=spec["cap"])
    cfg, pol = wf.reference_config(w), wf.reference_policy(w)
    pkgs = [wf.package(w, i) for i in range(min(n, spec["samples"]))]
    if spec["mode"] == "memory":
        tracemalloc.start()
        rep = vf.verify_package(pkgs[0], pol, cfg)
        cur, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        return {"world": n, "peak_bytes": peak, "disposition": rep.disposition}
    times, disp = [], set()
    for p in pkgs:
        t0 = time.perf_counter()
        r = vf.verify_package(p, pol, cfg)
        times.append(time.perf_counter() - t0)
        disp.add(r.disposition)
    graph = len(w.graph_nodes) + len(w.graph_edges)
    return {"world": n, "chain_entries": len(w.chain), "graph_statements": graph, "verify_package": pct(times),
            "dispositions": sorted(disp)}


def child_boundary(spec: dict) -> dict:
    times = sample(wf.registry_boundary, spec["samples"])
    return {"fixtures": 17, "registry_boundary_17": pct(times)}


def child_workflow(spec: dict) -> dict:
    times = sample(wf.run_demo, spec["samples"])
    return {"run_demo": pct(times), "engines": 11}


# ------------------------------------------------------------------- simulation

SERVICE = sim.ServiceModel(1000, 100.0)  # SYNTHETIC: 1 s base + Exp(mean 100 ms) confirmation time
BOUND_Q, BOUND_SAMPLES, BOUND_SEED = 0.99, 10_000, 17


def policies(s_b: int, cap: int, which: list[str], lam: float = 1e-3):
    out = {}
    for w in which:
        if w == "fixed-size":
            out[w] = bt.FixedSizePolicy(cap)
        elif w == "fixed-size-64":
            out[w] = bt.FixedSizePolicy(64)
        elif w == "fixed-time":
            out[w] = bt.FixedTimePolicy(1000)  # period shorter than the mean synthetic service time
        elif w == "fixed-time-2000":
            out[w] = bt.FixedTimePolicy(2000)  # period above the service bound s_B
        elif w == "adaptive-deadline":
            out[w] = bt.AdaptiveDeadlinePolicy(s_b, 1.0, 0.0, 0)
        elif w == "adaptive-cost":
            out[w] = bt.AdaptiveDeadlinePolicy(s_b, 1.0, lam, 0)
    return out


def child_simulation(spec: dict) -> dict:
    s_b = SERVICE.empirical_bound(BOUND_Q, BOUND_SAMPLES, BOUND_SEED)
    kw = dict(deadline=spec["deadline"])
    if spec.get("urgent"):
        kw.update(urgent_deadline=spec["urgent"], urgent_fraction=spec["urgent_fraction"])
    trace = sim.make_trace(spec["pattern"], spec["n"], SEED, scopes=spec.get("scopes", 1), **kw)
    pol = policies(s_b, spec["cap"], [spec["policy"]], spec.get("lam", 1e-3))[spec["policy"]]
    cost = sim.CostParams(1.0, spec.get("lam", 1e-3), 0.0)
    t0 = time.perf_counter()
    m = sim.simulate(trace, pol, bt.Limits(spec["cap"], 10_000_000), SERVICE, service_bound=s_b, cost=cost,
                     seed=SEED, validate=spec["n"] <= 20_000)
    m["simulator_wall_s"] = time.perf_counter() - t0
    m["serviceModel"] = {"base": SERVICE.base, "jitterMean": SERVICE.jitter_mean, "boundQuantile": BOUND_Q,
                         "boundSamples": BOUND_SAMPLES, "label": "SYNTHETIC"}
    return m


# ------------------------------------------------------------------- harness


def child_main(spec: dict) -> None:
    kind = spec["kind"]
    fn = {"trust": child_trust, "policy": child_policy, "batching": child_batching, "merkle": child_merkle,
          "verifier": child_verifier, "boundary": child_boundary, "workflow": child_workflow,
          "simulation": child_simulation}[kind]
    out = fn(spec)
    out["child_max_rss_kib"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    print(json.dumps(out, default=str))


def run_child(spec: dict, py: str) -> dict:
    r = subprocess.run([py, str(Path(__file__).resolve()), "--child", json.dumps(spec)], capture_output=True,
                       text=True, env={**os.environ, "PYTHONHASHSEED": "0"})
    if r.returncode != 0:
        return {"error": r.stderr.strip().splitlines()[-1] if r.stderr.strip() else f"exit {r.returncode}"}
    return json.loads(r.stdout)


def aggregate(runs: list[dict]) -> dict:
    """Median of every numeric top-level metric across repetitions; nested latency dicts are medianed per key.
    The min and max across repetitions of every float metric are kept as the variability record."""
    if any("error" in r for r in runs):
        return {"error": next(r["error"] for r in runs if "error" in r)}
    agg: dict = {}
    for key, v in runs[0].items():
        vals = [r[key] for r in runs]
        if isinstance(v, bool) or not isinstance(v, (int, float, dict)):
            agg[key] = v
        elif isinstance(v, dict) and v and all(isinstance(x, (int, float)) and not isinstance(x, bool)
                                               for x in v.values()):
            agg[key] = {k: statistics.median(r[key][k] for r in runs) for k in v}
            agg[key + "__repetition_range"] = {k: [min(r[key][k] for r in runs), max(r[key][k] for r in runs)]
                                               for k in v if isinstance(v[k], float)}
        elif isinstance(v, dict):
            agg[key] = v
        else:
            agg[key] = statistics.median(vals)
            if len(vals) > 1 and isinstance(v, float):
                agg[key + "__min"], agg[key + "__max"] = min(vals), max(vals)
    agg["repetitions"] = len(runs)
    return agg


def environment() -> dict:
    cpu = next((ln.split(":", 1)[1].strip() for ln in Path("/proc/cpuinfo").read_text().splitlines()
                if ln.startswith("model name")), platform.processor()) if Path("/proc/cpuinfo").exists() else ""
    mem = next((ln.split()[1] for ln in Path("/proc/meminfo").read_text().splitlines()
                if ln.startswith("MemTotal")), None) if Path("/proc/meminfo").exists() else None
    head = subprocess.run(["git", "-C", str(C03), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    src = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted((C03 / "src" / "veritrace_c03").glob("*.py"))}
    return {"python": sys.version, "implementation": platform.python_implementation(), "platform": platform.platform(),
            "cpu": cpu, "logical_cpus": os.cpu_count(), "mem_total_kib": int(mem) if mem else None,
            "git_head": head, "working_tree": "uncommitted C03 sources (hashes below)", "c03_source_sha256": src,
            "seed": SEED, "timer": "time.perf_counter", "isolation": "one child process per measurement",
            "concurrency": "measurements run one at a time; no test suite ran concurrently"}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--child")
    ap.add_argument("--out", type=Path)
    ap.add_argument("--quick", action="store_true", help="small sizes only (smoke run)")
    ap.add_argument("--simulation-only", action="store_true", help="re-run only the simulation section, "
                    "merging into an existing --out file")
    args = ap.parse_args()
    if args.child:
        child_main(json.loads(args.child))
        return 0
    py = sys.executable
    Q = args.quick
    reps = lambda big: 3 if big else 5  # noqa: E731
    R: dict = {"environment": environment(), "algorithm": {}, "workflow": {}, "simulation": {}, "complete": False}
    if args.simulation_only and args.out and args.out.exists():
        prev = json.loads(args.out.read_text())
        R.update({k: prev[k] for k in ("algorithm", "workflow") if k in prev})
        R["algorithm_environment"] = prev.get("environment")
        R["simulation_rerun"] = "simulation section re-run alone with additional static comparators"

    def save() -> None:
        if args.out:
            args.out.write_text(json.dumps(R, indent=1, sort_keys=True, default=str) + "\n")

    def put(section: str, key: str, spec: dict, big: bool = False, memory: bool = False) -> None:
        t = aggregate([run_child(spec, py) for _ in range(1 if Q else reps(big))])
        entry = {"time": t}
        if memory:
            entry["memory"] = run_child(dict(spec, mode="memory"), py)
        R[section][key] = entry
        save()
        print(f"{section} {key} done", file=sys.stderr, flush=True)

    for h in ([] if args.simulation_only else [100, 1_000] if Q else [100, 1_000, 10_000, 100_000]):
        put("algorithm", f"trust/history={h}/checks=10",
            {"kind": "trust", "history": h, "checks": 10, "samples": 200 if h <= 10_000 else 20, "mode": "time"},
            big=h > 10_000, memory=True)
    for c in ([] if args.simulation_only else [10, 100] if Q else [10, 100, 1_000]):
        put("algorithm", f"trust/history=1000/checks={c}",
            {"kind": "trust", "history": 1_000, "checks": c, "samples": 200, "mode": "time"})
    for n in ([] if args.simulation_only else [10, 1_000] if Q else [10, 1_000, 100_000, 1_000_000]):
        put("algorithm", f"adaptive_decide/pending={n}", {"kind": "policy", "n": n, "samples": 1_000},
            big=n > 100_000)
    for n in ([] if args.simulation_only else [1_000] if Q else [1_000, 10_000, 100_000, 1_000_000]):
        put("algorithm", f"batching/items={n}/cap=256", {"kind": "batching", "n": n, "cap": 256, "mode": "time"},
            big=n > 10_000, memory=True)
    for n in ([] if args.simulation_only else [1, 256] if Q else [1, 16, 256, 4_096, 65_536]):
        put("algorithm", f"merkle/leaves={n}", {"kind": "merkle", "n": n, "samples": 500}, big=n > 4_096)
    for n in ([] if args.simulation_only else [8, 64] if Q else [8, 64, 512, 2_048]):
        put("algorithm", f"verifier/world={n}", {"kind": "verifier", "world": n, "cap": 64,
                                                 "samples": 50 if n <= 512 else 10, "mode": "time"},
            big=n > 512, memory=True)
    if not args.simulation_only:
        put("algorithm", "verifier/p0401_registry_boundary", {"kind": "boundary", "samples": 20})
        put("workflow", "combined_c01_c03_demo", {"kind": "workflow", "samples": 5 if Q else 10})

    n_sim = 3_000 if Q else 20_000
    base = {"kind": "simulation", "cap": 256, "deadline": 5_000}
    patterns = {"steady": {}, "bursty": {}, "sparse": {}, "rate_change": {},
                "mixed_urgency": {"pattern": "steady", "urgent": 2_000, "urgent_fraction": 0.1},
                "independent_scopes": {"pattern": "steady", "scopes": 16}}
    for name, extra in patterns.items():
        for p in ("fixed-size", "fixed-size-64", "fixed-time", "fixed-time-2000", "adaptive-deadline",
                  "adaptive-cost"):
            spec = {**base, "pattern": extra.get("pattern", name), "n": n_sim if name != "sparse" else n_sim // 10,
                    "policy": p, **{k: v for k, v in extra.items() if k != "pattern"}}
            R["simulation"][f"{name}/{p}"] = run_child(spec, py)
            save()
            print(f"simulation {name}/{p} done", file=sys.stderr, flush=True)
    big = 10_000 if Q else 100_000
    for p in ("fixed-size", "fixed-size-64", "fixed-time", "fixed-time-2000", "adaptive-deadline",
              "adaptive-cost"):
        R["simulation"][f"large_bounded_{big}/{p}"] = run_child({**base, "pattern": "steady", "n": big, "policy": p},
                                                                 py)
        save()
    for pattern in ("steady", "sparse"):
        for lam in (0.0, 1e-5, 1e-4, 1e-3, 1e-2):
            R["simulation"][f"lambda_sweep/{pattern}/lambda={lam}"] = run_child(
                {**base, "pattern": pattern, "n": n_sim if pattern == "steady" else n_sim // 10,
                 "policy": "adaptive-cost", "lam": lam}, py)
            save()
    R["simulation_label"] = sim.SIMULATION_LABEL
    R["scope_statement"] = (
        "Standalone prototype measurements on one machine. Algorithm and workflow timings are measured; "
        "simulation figures are SIMULATED model outputs over synthetic traces and synthetic service times, "
        "with costs in caller-supplied arbitrary units (no Compellio price). Nothing is extrapolated.")
    R["complete"] = True
    save()
    if not args.out:
        print(json.dumps(R, indent=1, sort_keys=True, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
