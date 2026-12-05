"""Standalone, reproducible measurements of Engines G and H (CLAUDE.C02).

Every measurement runs in a fresh child process (isolated RSS; no warm caches carried between cases).
Timing runs and memory runs are separate because tracemalloc distorts timing. Inputs are generated from
fixed seeds. Results describe THIS prototype on THIS machine only: they are not a forecast for the
integrated VERITRACE system and are never extrapolated to sizes that were not executed.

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
C02 = HERE.parent
sys.path[:0] = [str(C02 / "src"), str(C02.parent / "src")]

from veritrace_c02.gaps import (EpochRecord, FixedGracePolicy, Heartbeat, HeartbeatPolicy,  # noqa: E402
                                MissingEvidenceDetector, Observation, Scope, SequenceSemantics, StreamProfile)
from veritrace_c02.graph import (Budget, ConfidenceBasis, Edge, EdgeType, Node, NodeId, NodeType,  # noqa: E402
                                 ProvenanceGraph, verify_snapshot)

TEN = "bench"
SEED = 0xC02B


# ------------------------------------------------------------------ graph inputs

def graph_shape(shape: str, n: int, seed: int):
    """Return (node ids list, edges list[(src_index, dst_index)]) for a derived_from graph."""
    rng = random.Random(seed)
    if shape == "long_chain":
        kinds = [NodeType.EVIDENCE] + [NodeType.DERIVED] * (n - 1)
        edges = [(i, i - 1) for i in range(1, n)]
    elif shape == "disconnected":  # components of 10: one original and a 9-step derivation chain
        kinds = [NodeType.EVIDENCE if i % 10 == 0 else NodeType.DERIVED for i in range(n)]
        edges = [(i, i - 1) for i in range(n) if i % 10]
    else:
        n_orig = max(1, n // 10)
        kinds = [NodeType.EVIDENCE if i < n_orig else NodeType.DERIVED for i in range(n)]
        degree = {"sparse": (1, 2), "dense": (8, 8)}[shape]
        edges = []
        for i in range(n_orig, n):
            k = min(i, rng.randint(*degree))
            for j in rng.sample(range(i), k):
                edges.append((i, j))
    ids = [NodeId(TEN, kinds[i], f"n{i:07d}", 1) for i in range(n)]
    return ids, edges


def build_graph(ids, edges, cycle_cap=None) -> tuple[ProvenanceGraph, int]:
    g = ProvenanceGraph(cycle_check_max_nodes=cycle_cap)
    for i, nid in enumerate(ids):
        g.add_node(Node(nid, hashlib.sha256(nid.key.encode()).digest()))
    accepted = 0
    for k, (a, b) in enumerate(edges):
        r = g.add_edge(Edge(f"e{k}", 1, TEN, EdgeType.DERIVED_FROM, ids[a], ids[b], "bench", ConfidenceBasis.DECLARED,
                            k))
        accepted += r.accepted
    return g, accepted


def pct(values: list[float]) -> dict:
    v = sorted(values)
    if not v:
        return {}
    q = lambda p: v[min(len(v) - 1, max(0, int(round(p * (len(v) - 1)))))]  # noqa: E731
    return {"n": len(v), "p50_ms": q(0.5) * 1e3, "p95_ms": q(0.95) * 1e3, "max_ms": v[-1] * 1e3,
            "mean_ms": statistics.fmean(v) * 1e3}


def timed(fn):
    t0 = time.perf_counter()
    out = fn()
    return time.perf_counter() - t0, out


def child_graph(spec: dict) -> dict:
    shape, n = spec["shape"], spec["n"]
    ids, edges = graph_shape(shape, n, SEED + n)
    if spec["mode"] == "memory":
        tracemalloc.start()
        g, acc = build_graph(ids, edges)
        cur, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        return {"nodes": n, "edges_accepted": acc, "tracemalloc_retained_bytes": cur,
                "tracemalloc_peak_bytes": peak, "bytes_per_node_plus_edges": cur / (n + acc),
                "note": "engine allocations only; node/edge input objects created before tracing are excluded"}
    t_build, (g, acc) = timed(lambda: build_graph(ids, edges))
    rng = random.Random(SEED)
    samples = spec["samples"]
    derived = [x for x in ids if x.node_type is NodeType.DERIVED]
    originals = [x for x in ids if x.node_type is NodeType.EVIDENCE]
    big = Budget(n + 1, n + 1, n + 1, 100)
    pick = lambda pool, k: [pool[i] for i in sorted(rng.sample(range(len(pool)), min(k, len(pool))))]  # noqa
    res: dict = {"nodes": n, "edges_proposed": len(edges), "edges_accepted": acc, "build_s": t_build,
                 "edges_per_s": acc / t_build if t_build else None}
    ops = {
        "ancestors": (pick(derived, samples), lambda x: g.ancestors(TEN, x, big)),
        "descendants": (pick(originals, samples), lambda x: g.descendants(TEN, x, big)),
        "dependencies": (pick(derived, samples), lambda x: g.dependencies(TEN, x, big)),
        "reverse_dependencies": (pick(originals, samples), lambda x: g.reverse_dependencies(TEN, x, big)),
        "origins": (pick(derived, samples), lambda x: g.origins(TEN, x, big)),
        "impact_of": (pick(originals, max(1, samples // 5)), lambda x: g.impact_of(TEN, x, big)),
        "provenance_paths_max100": (pick(derived, max(1, samples // 5)),
                                    lambda x: g.provenance_paths(TEN, x, big)),
    }
    for name, (pool, fn) in ops.items():
        lat, sizes = [], []
        for x in pool:
            dt, out = timed(lambda: fn(x))
            lat.append(dt)
            sizes.append(len(getattr(out, "depth", None) or getattr(getattr(out, "traversal", None), "depth", {})
                             or getattr(out, "classification", {}) or getattr(out, "paths", ())))
        res[name] = dict(pct(lat), result_size_median=statistics.median(sizes) if sizes else None)
    nodes, eds = g.snapshot(TEN)
    dt, rep = timed(lambda: verify_snapshot(nodes, eds, TEN))
    res["verify_snapshot_s"], res["verify_snapshot_consistent"] = dt, rep.consistent
    dt, _ = timed(lambda: g.projection_digest(TEN))
    res["projection_digest_s"] = dt
    return res


def child_adversarial(spec: dict) -> dict:
    """Worst case for incremental cycle checks: every check must traverse a long chain and fail to reach."""
    m, cap = spec["m"], spec.get("cap")
    a = [NodeId(TEN, NodeType.DERIVED, f"a{i:07d}", 1) for i in range(m)]
    b = [NodeId(TEN, NodeType.DERIVED, f"b{i:07d}", 1) for i in range(m)]
    g = ProvenanceGraph(cycle_check_max_nodes=cap)
    for x in a + b:
        g.add_node(Node(x, hashlib.sha256(x.key.encode()).digest()))
    k = 0

    def add(s, t):
        nonlocal k
        k += 1
        return g.add_edge(Edge(f"x{k}", 1, TEN, EdgeType.DERIVED_FROM, s, t, "bench", ConfidenceBasis.DECLARED, k))

    for i in range(1, m):
        add(a[i], a[i - 1])  # chain A, appended cheaply (new source has no in-edges)
    for i in range(m - 1):
        add(b[i + 1], b[i])  # chain B: every b_i (i < m-1) now has an in-edge
    t0 = time.perf_counter()
    reasons: dict[str, int] = {}
    for i in range(m - 1):
        r = add(b[i], a[-1])  # check must search forward from a[-1] through all of chain A
        reasons[r.reason.value] = reasons.get(r.reason.value, 0) + 1
    dt = time.perf_counter() - t0
    return {"chain_length": m, "checked_edges": m - 1, "cycle_check_max_nodes": cap, "total_s": dt,
            "per_edge_ms": dt / (m - 1) * 1e3, "outcomes": reasons}


# --------------------------------------------------------------- sequence inputs

SCOPE = Scope(TEN, "src", "stream", "ep-1")


def sequence_events(pattern: str, n: int, seed: int):
    rng = random.Random(seed)
    if pattern == "in_order":
        seqs = list(range(n))
    elif pattern == "windowed_reorder_64":
        seqs = []
        for s in range(0, n, 64):
            block = list(range(s, min(n, s + 64)))
            rng.shuffle(block)
            seqs += block
    elif pattern == "drops_1pct":
        seqs = [i for i in range(n) if rng.random() >= 0.01]
    elif pattern == "sparse_1e9_stride":
        seqs = [i * 10**9 for i in range(n)]
    elif pattern in ("duplicates_1pct", "conflicts_0_1pct"):
        seqs = list(range(n))
    else:
        raise ValueError(pattern)
    events = []
    for t, k in enumerate(seqs):
        events.append((k, False))
        if pattern == "duplicates_1pct" and rng.random() < 0.01:
            events.append((k, False))
        if pattern == "conflicts_0_1pct" and rng.random() < 0.001:
            events.append((k, True))
    return events


def make_detector(n_events: int) -> MissingEvidenceDetector:
    d = MissingEvidenceDetector(max_open_gaps_per_epoch=n_events + 10)
    d.register_profile(StreamProfile(SCOPE.key, SequenceSemantics.CONTIGUOUS, "bench-profile"))
    d.register_epoch(EpochRecord(SCOPE, True, 0, "bench-auth"))
    d.register_heartbeat_policy(SCOPE.key, HeartbeatPolicy(100, 0, 0))
    return d


def observations(events):
    for t, (k, conflict) in enumerate(events):
        digest = hashlib.sha256(f"{k}{'x' if conflict else ''}".encode()).digest()
        yield Observation(SCOPE, k, f"ev{k}{'x' if conflict else ''}", digest, t, f"o{t}")


def child_sequence(spec: dict) -> dict:
    pattern, n = spec["pattern"], spec["n"]
    events = sequence_events(pattern, n, SEED + n)
    end = len(events)
    if spec["mode"] == "memory":
        tracemalloc.start()
        d = make_detector(end)
        for o in observations(events):
            d.observe(o)
        cur, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        st = d.stats(SCOPE)
        return {"observations": end, "accepted": d.accepted_count(SCOPE), "open_gaps": st["open_gaps"],
                "tracemalloc_retained_bytes": cur, "tracemalloc_peak_bytes": peak,
                "bytes_per_accepted": cur / max(1, d.accepted_count(SCOPE)),
                "note": "includes observation objects retained by the engine (generated inside the traced region)"}
    obs = list(observations(events))
    d = make_detector(end)
    for t in range(0, end + 101, 100):
        d.record_heartbeat(Heartbeat(SCOPE.key, SCOPE.epoch, t, f"hb{t}", True))
    t_obs, _ = timed(lambda: [d.observe(o) for o in obs])
    grace = {SCOPE.key: FixedGracePolicy(50, "bench-fixed").decide()}
    t_eval, out = timed(lambda: d.evaluate(end + 100, grace, clock_qualified={SCOPE.key: True}))
    t_eval2, out2 = timed(lambda: d.evaluate(end + 101, grace, clock_qualified={SCOPE.key: True}))
    st = d.stats(SCOPE)
    t_q, mi = timed(lambda: d.missing_intervals(SCOPE))
    return {"observations": end, "observe_s": t_obs, "observations_per_s": end / t_obs,
            "evaluate_first_s": t_eval, "transitions_first": len(out), "evaluate_repeat_s": t_eval2,
            "transitions_repeat": len(out2), "missing_intervals_s": t_q, "missing_intervals": len(mi),
            "stats": st, "high_water_mark": d.high_water_mark(SCOPE)}


# ------------------------------------------------------------------- orchestration

def run_child(spec: dict, python: str) -> dict:
    r = subprocess.run([python, str(Path(__file__)), "--child", json.dumps(spec)], capture_output=True, text=True,
                       env={**os.environ, "PYTHONHASHSEED": "0", "PYTHONDONTWRITEBYTECODE": "1"})
    if r.returncode != 0:
        return {"error": r.stderr[-2000:]}
    return json.loads(r.stdout)


def child_main(spec: dict) -> None:
    kind = spec["kind"]
    out = {"graph": child_graph, "adversarial": child_adversarial, "sequence": child_sequence}[kind](spec)
    out["child_max_rss_kib"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    print(json.dumps(out))


def aggregate(runs: list[dict]) -> dict:
    """Median of every numeric top-level metric across repetitions; nested latency dicts are medianed per key."""
    if any("error" in r for r in runs):
        return {"error": next(r["error"] for r in runs if "error" in r)}
    agg: dict = {}
    for key, v in runs[0].items():
        vals = [r[key] for r in runs]
        if isinstance(v, bool) or not isinstance(v, (int, float, dict)):
            agg[key] = v
        elif isinstance(v, dict) and all(isinstance(x, (int, float)) for x in v.values()):
            agg[key] = {k: statistics.median(r[key][k] for r in runs) for k in v}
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
    head = subprocess.run(["git", "-C", str(C02), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    src = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted((C02 / "src" / "veritrace_c02").glob("*.py"))}
    return {"python": sys.version, "implementation": platform.python_implementation(), "platform": platform.platform(),
            "cpu": cpu, "logical_cpus": os.cpu_count(), "mem_total_kib": int(mem) if mem else None,
            "git_head": head, "working_tree": "uncommitted C02 sources (hashes below)", "c02_source_sha256": src,
            "seed": SEED, "timer": "time.perf_counter", "isolation": "one child process per measurement"}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--child")
    ap.add_argument("--out", type=Path)
    ap.add_argument("--quick", action="store_true", help="small sizes only (smoke run)")
    args = ap.parse_args()
    if args.child:
        child_main(json.loads(args.child))
        return 0
    py = sys.executable
    graph_sizes = [100, 1000] if args.quick else [100, 1_000, 10_000, 100_000]
    seq_sizes = [1_000] if args.quick else [1_000, 10_000, 100_000, 1_000_000]
    reps = lambda n: 5 if n <= 10_000 else 3  # noqa: E731
    results: dict = {"environment": environment(), "graph": {}, "adversarial_cycle_check": {}, "sequence": {},
                     "complete": False}

    def save() -> None:  # partial results survive an interrupted run; "complete" marks a full run
        if args.out:
            args.out.write_text(json.dumps(results, indent=1, sort_keys=True) + "\n")
    for shape in ("sparse", "dense", "disconnected", "long_chain"):
        for n in graph_sizes:
            samples = 100 if n <= 10_000 else 10
            spec = {"kind": "graph", "shape": shape, "n": n, "samples": samples, "mode": "time"}
            t = aggregate([run_child(spec, py) for _ in range(reps(n))])
            m = run_child(dict(spec, mode="memory"), py)
            results["graph"][f"{shape}/{n}"] = {"time": t, "memory": m}
            save()
            print(f"graph {shape}/{n}: build {t.get('build_s', 0):.3f}s", file=sys.stderr, flush=True)
    for m, cap in ([(500, None), (2_000, None)] if args.quick else
                   [(500, None), (2_000, None), (5_000, None), (50_000, 1_000)]):
        spec = {"kind": "adversarial", "m": m, "cap": cap}
        results["adversarial_cycle_check"][f"{m}/cap={cap}"] = aggregate([run_child(spec, py) for _ in range(3)])
        save()
        print(f"adversarial {m}/{cap} done", file=sys.stderr, flush=True)
    results["adversarial_cycle_check"]["not_executed"] = (
        "Unbounded adversarial cycle checking beyond a 5,000-node chain was not run: the cost is quadratic by "
        "construction. No figure for larger sizes is reported or implied; the bounded (fail-closed) variant was "
        "run at 50,000.")
    for pattern in ("in_order", "windowed_reorder_64", "drops_1pct", "duplicates_1pct", "conflicts_0_1pct",
                    "sparse_1e9_stride"):
        for n in seq_sizes:
            spec = {"kind": "sequence", "pattern": pattern, "n": n, "mode": "time"}
            t = aggregate([run_child(spec, py) for _ in range(reps(n))])
            mm = run_child(dict(spec, mode="memory"), py)
            results["sequence"][f"{pattern}/{n}"] = {"time": t, "memory": mm}
            save()
            print(f"sequence {pattern}/{n}: {t.get('observations_per_s', 0):.0f} obs/s", file=sys.stderr, flush=True)
    results["scope_statement"] = (
        "Standalone prototype measurements on one machine. They do not predict the integrated system (no "
        "database, network, authentication, serialization or concurrency) and are not extrapolated.")
    results["complete"] = True
    if args.out:
        save()
    else:
        print(json.dumps(results, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
