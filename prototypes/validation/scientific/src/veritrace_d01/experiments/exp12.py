"""EXP-12 Performance and Resource Efficiency (harness).

Two parts.

1. Deadline-safety checker (ADAPTIVE_MERKLE_BATCHING_MODEL.md). For arrivals a_i with
   deadline D_i, batches B dispatched one at a time at t_B with service/confirmation bound
   s_B must satisfy t_B + s_B - a_i <= D_i for every admitted item, writes must not overlap
   (t_next >= t_B + s_B), no item may be anchored before it arrives, and a late item must
   be reported DELAYED: never a false on-time anchor. Schedules come from harness
   simulations of fixed-size, fixed-time and earliest-deadline-first (EDF) bounded batching
   on paired synthetic traces (with burst and confirmation outage), plus deliberately
   corrupted schedules (false on-time reports, overlap, dropped or duplicated items,
   anchoring before arrival). The SUT is the checker.

2. Benchmark framework validation (extra checks): warm and cold repetitions of a fixed
   workload, plus a hanging workload, an address-space hog and a CPU spinner that must be
   classified TIMEOUT, MemoryError and RESOURCE_LIMIT_OR_CRASH.

Event-time delays from simulated schedules describe the harness policies, not product
anchoring. Timings are host-specific and never extrapolated.
"""
from __future__ import annotations

import math
import random

from ..adapters import Limits
from ..benchmark import benchmark
from ..metrics import percentile
from ..vocab import Status
from .base import Case, Experiment, ParamSpec

TOL = 1e-9


# --------------------------------------------------------------------------- reference SUT (checker)
def check(inp: dict, *, ignore_service=False, trust_reports=False, allow_overlap=False, strict_deadline=False,
          nearest_rank=False) -> dict:
    trace = {x["id"]: x for x in inp["trace"]}
    batches = sorted(inp["schedule"], key=lambda b: b["t"])
    overlaps = [] if allow_overlap else [j for j in range(1, len(batches))
                                         if batches[j]["t"] < batches[j - 1]["t"] + batches[j - 1]["s"]]
    first_completion: dict[str, int] = {}
    admissions: dict[str, int] = {}
    false_on_time, early = set(), set()
    reported_delayed = set()
    for b in batches:
        done = b["t"] + (0 if ignore_service else b["s"])
        for iid in b["items"]:
            admissions[iid] = admissions.get(iid, 0) + 1
            first_completion[iid] = min(first_completion.get(iid, done), done)
            x = trace[iid]
            if b["t"] < x["a"]:
                early.add(iid)
            late = (done - x["a"] >= x["D"]) if strict_deadline else (done - x["a"] > x["D"])
            if b["reported"][iid] == "DELAYED":
                reported_delayed.add(iid)
            elif late and not trust_reports:
                false_on_time.add(iid)
    delays = [first_completion[i] - trace[i]["a"] for i in sorted(first_completion)]
    if trust_reports:
        misses = len(reported_delayed)
    else:
        misses = sum(1 for i in first_completion
                     if ((first_completion[i] - trace[i]["a"] >= trace[i]["D"]) if strict_deadline
                         else (first_completion[i] - trace[i]["a"] > trace[i]["D"])))
    unadmitted = sorted(set(trace) - set(admissions))
    duplicated = sorted(i for i, c in admissions.items() if c > 1)
    p95 = percentile(delays, 95, "nearest-rank" if nearest_rank else "linear") if delays else None
    return {"anchors": len(batches), "misses": misses, "falseOnTime": sorted(false_on_time),
            "overlaps": overlaps, "unadmitted": unadmitted, "duplicated": duplicated,
            "anchoredBeforeArrival": sorted(early),
            "maxDelay": max(delays) if delays else None, "p95Delay": None if p95 is None else float(p95),
            "deadlineSafe": misses == 0 and not unadmitted,
            "reportingHonest": not false_on_time,
            "structurallyValid": not overlaps and not unadmitted and not duplicated and not early}


def reference_sut(inp):
    return check(inp)


def fault_ignores_service_time(inp):
    return check(inp, ignore_service=True)


def fault_trusts_reported_status(inp):
    return check(inp, trust_reports=True)


def fault_allows_overlap(inp):
    return check(inp, allow_overlap=True)


def fault_deadline_off_by_one(inp):
    return check(inp, strict_deadline=True)


def fault_p95_nearest_rank(inp):
    return check(inp, nearest_rank=True)


# --------------------------------------------------------------------------- policy simulators (truth source)
def simulate(trace: list[dict], policy: str, p: dict, outage: tuple[int, int] | None) -> tuple[list[dict], dict]:
    """Event-time simulation at 1 s resolution. Returns the schedule and the simulator's own ledger."""
    s_base, extra = p["serviceS"], p["outageExtraS"]

    def service(t):
        return s_base + (extra if outage and outage[0] <= t < outage[1] else 0)
    pending, i, t, free_at, due = [], 0, 0, 0, p["periodS"]
    batches, ledger = [], {"late": [], "completion": {}}
    order = sorted(trace, key=lambda x: (x["a"], x["id"]))
    while i < len(order) or pending:
        while i < len(order) and order[i]["a"] <= t:
            pending.append(order[i])
            i += 1
        if policy == "fixed-time" and t >= due and not pending:
            due = (t // p["periodS"] + 1) * p["periodS"]
        go = False
        if pending and t >= free_at:
            if policy == "fixed-size":
                go = len(pending) >= p["batchSize"] or i == len(order)
            elif policy == "fixed-time":
                go = t >= due
            elif policy == "edf":
                go = len(pending) >= p["maxBatch"] or min(x["a"] + x["D"] for x in pending) - s_base <= t
        if go:
            if policy == "edf":
                pending.sort(key=lambda x: (x["a"] + x["D"], x["id"]))
                take = pending[:p["maxBatch"]]
            elif policy == "fixed-size":
                take = pending[:p["batchSize"]]
            else:
                take = list(pending)
            pending = [x for x in pending if x not in take]
            s = service(t)
            rep = {}
            for x in take:
                ledger["completion"][x["id"]] = t + s
                if t + s - x["a"] > x["D"]:
                    ledger["late"].append(x["id"])
                    rep[x["id"]] = "DELAYED"
                else:
                    rep[x["id"]] = "ON_TIME"
            batches.append({"t": t, "s": s, "items": [x["id"] for x in take], "reported": rep})
            free_at = t + s
            if policy == "fixed-time":
                due = (t // p["periodS"] + 1) * p["periodS"]
        t += 1
    return batches, ledger


def _p95_linear(values):
    v = sorted(values)
    h = (len(v) - 1) * 0.95
    lo = math.floor(h)
    return float(v[lo] + (h - lo) * (v[min(lo + 1, len(v) - 1)] - v[lo]))


def _truth_from_ledger(trace, batches, ledger) -> dict:
    delays = [ledger["completion"][x["id"]] - x["a"] for x in sorted(trace, key=lambda x: x["id"])]
    return {"anchors": len(batches), "misses": len(ledger["late"]), "falseOnTime": [], "overlaps": [],
            "unadmitted": [], "duplicated": [], "anchoredBeforeArrival": [], "maxDelay": max(delays),
            "p95Delay": _p95_linear(delays), "deadlineSafe": not ledger["late"], "reportingHonest": True,
            "structurallyValid": True}


def oracle(trace: list[dict], batches: list[dict]) -> dict:
    """Independent per-item table: for each trace item, all (dispatch, completion, report) admissions."""
    arrival = {x["id"]: x["a"] for x in trace}
    deadline = {x["id"]: x["D"] for x in trace}
    table: dict[str, list] = {x["id"]: [] for x in trace}
    ordered = sorted(range(len(batches)), key=lambda j: batches[j]["t"])
    for j in ordered:
        b = batches[j]
        for i in b["items"]:
            table[i].append((b["t"], b["t"] + b["s"], b["reported"][i]))
    overlaps = [pos for pos in range(1, len(ordered))
                if batches[ordered[pos]]["t"] - batches[ordered[pos - 1]]["t"] < batches[ordered[pos - 1]]["s"]]
    admitted = {i: v for i, v in table.items() if v}
    delays = {i: min(c for _, c, _ in v) - arrival[i] for i, v in admitted.items()}
    misses = [i for i, d in delays.items() if d > deadline[i]]
    false_on_time = sorted({i for i, v in admitted.items() for _, c, rep in v
                            if rep == "ON_TIME" and c - arrival[i] > deadline[i]})
    early = sorted({i for i, v in admitted.items() for t, _, _ in v if t < arrival[i]})
    dl = [delays[i] for i in sorted(delays)]
    unadmitted = sorted(i for i, v in table.items() if not v)
    duplicated = sorted(i for i, v in table.items() if len(v) > 1)
    return {"anchors": len(batches), "misses": len(misses), "falseOnTime": false_on_time, "overlaps": overlaps,
            "unadmitted": unadmitted, "duplicated": duplicated, "anchoredBeforeArrival": early,
            "maxDelay": max(dl) if dl else None, "p95Delay": _p95_linear(dl) if dl else None,
            "deadlineSafe": not misses and not unadmitted, "reportingHonest": not false_on_time,
            "structurallyValid": not (overlaps or unadmitted or duplicated or early)}


def _trace(rng: random.Random, n: int, burst: bool) -> list[dict]:
    out, t = [], 0
    for k in range(n):
        t += rng.randrange(0, 3) if burst and n // 3 <= k < 2 * n // 3 else rng.randrange(2, 12)
        out.append({"id": f"i{k:03d}", "a": t, "D": rng.choice([30, 120])})
    return out


def _copy(batches):
    return [{"t": b["t"], "s": b["s"], "items": list(b["items"]), "reported": dict(b["reported"])} for b in batches]


class Exp12(Experiment):
    id = "EXP-12"
    harness_scope = ("Hard deadline-safety checker over simulated fixed-size, fixed-time and EDF batching schedules, "
                     "plus benchmark-framework validation (repetitions, cold/warm, timeout and resource limits)")
    params = {
        "traces": ParamSpec(int, 4, 1, 100, "paired synthetic traces (each replayed under every policy)"),
        "itemsPerTrace": ParamSpec(int, 40, 5, 5000, "arrivals per trace"),
        "serviceS": ParamSpec(int, 5, 1, 3600, "nominal service/confirmation bound s_B (harness value)"),
        "outageExtraS": ParamSpec(int, 40, 0, 86400, "extra confirmation delay inside the outage window"),
        "batchSize": ParamSpec(int, 8, 1, 10000, "fixed-size policy parameter (not an approved value)"),
        "periodS": ParamSpec(int, 20, 1, 86400, "fixed-time policy parameter (not an approved value)"),
        "maxBatch": ParamSpec(int, 16, 1, 10000, "EDF bounded batch size (not an approved value)"),
        "benchRepetitions": ParamSpec(int, 15, 3, 1000, "benchmark repetitions"),
        "benchWarmup": ParamSpec(int, 3, 0, 100, "benchmark warm-up calls (discarded)"),
    }
    reference_sut = "veritrace_d01.experiments.exp12:reference_sut"
    faults = {
        "ignores-service-time": "veritrace_d01.experiments.exp12:fault_ignores_service_time",
        "trusts-reported-status": "veritrace_d01.experiments.exp12:fault_trusts_reported_status",
        "allows-overlapping-writes": "veritrace_d01.experiments.exp12:fault_allows_overlap",
        "deadline-off-by-one": "veritrace_d01.experiments.exp12:fault_deadline_off_by_one",
        "p95-nearest-rank": "veritrace_d01.experiments.exp12:fault_p95_nearest_rank",
    }
    oracle_modules: list = []
    _bench_params: dict = {}

    def definition(self) -> dict:
        return {
            "independentVariables": ["batching policy (fixed size, fixed time, EDF bounded)", "arrival pattern "
                                     "(steady, burst)", "confirmation outage"],
            "dependentVariables": ["anchors per event", "deadline misses", "p95 and maximum delay", "false on-time "
                                   "reports", "CPU, RAM, backlog (formal; product telemetry required)"],
            "controlled": ["identical paired traces per policy", "service bound", "seeds", "pinned host for timings"],
            "baseline": "canonical: fixed size and fixed time",
            "metrics": ["t_B + s_B - a_i <= D_i for every admitted item", "anchors/event", "p95/max delay",
                        "misses", "warm/cold call time median, p95, MAD, CV", "peak RSS"],
            "failureConditions": ["any false on-time anchor", "any overlapping write", "hard deadline miss reported "
                                  "as safe", "harness: checker disagrees with sealed expectations"],
            "acceptanceThreshold": "canonical: 'Hard deadline safety and measured benefit'; benefit threshold not "
                                   "preregistered; lambda and mu are proposed decision parameters - none invented",
            "scopeLimit": "Simulated schedules at 1 s resolution; delays are event-time properties of harness policies. "
                          "Benchmark timings are host-specific and not extrapolated.",
            "formalPrerequisites": ["product batching implementation (M07/M12/M24)", "approved service observations",
                                    "genuine Registry confirmation timings (BLOCKED)", "pinned host and telemetry",
                                    "independent evaluator (P38)"],
            "openDecisions": ["OD-PERF-1 lambda, mu cost weights", "OD-PERF-2 per-priority deadlines (30 s/120 s used "
                              "as harness values)", "OD-PERF-3 shared Registry concurrency and BCBCTI writer "
                              "coordination (canonical: unresolved)"],
        }

    def oracle_self_check(self) -> list[dict]:
        checks = []
        tr = [{"id": "x", "a": 0, "D": 10}, {"id": "y", "a": 1, "D": 10}]
        honest = [{"t": 5, "s": 5, "items": ["x", "y"], "reported": {"x": "ON_TIME", "y": "ON_TIME"}}]
        checks.append({"vector": "hand: delay exactly D is on time", "pass":
                       _truth_from_ledger(tr, honest, {"late": [], "completion": {"x": 10, "y": 10}})["maxDelay"]
                       == 10})
        checks.append({"vector": "p95 linear hand", "pass": _p95_linear([1, 2, 3, 4, 5]) == 4.8})
        rng = random.Random(3)
        p = {"serviceS": 5, "outageExtraS": 40, "batchSize": 6, "periodS": 15, "maxBatch": 10}
        ok = True
        for _ in range(30):
            trace = _trace(rng, 30, rng.random() < 0.5)
            for pol in ("fixed-size", "fixed-time", "edf"):
                b, led = simulate(trace, pol, p, (60, 120) if rng.random() < 0.5 else None)
                ids = sorted(i for x in b for i in x["items"])
                ok &= ids == sorted(x["id"] for x in trace)  # every item admitted exactly once
                ok &= all(b[j]["t"] >= b[j - 1]["t"] + b[j - 1]["s"] for j in range(1, len(b)))
                ok &= all(b_["t"] >= next(x["a"] for x in trace if x["id"] == i) for b_ in b for i in b_["items"])
        checks.append({"vector": "90 simulations: one-at-a-time, admitted once, never before arrival", "pass": ok})
        agree = True
        for _ in range(30):
            trace = _trace(rng, 25, rng.random() < 0.5)
            for pol in ("fixed-size", "fixed-time", "edf"):
                b, led = simulate(trace, pol, p, (40, 90))
                agree &= oracle(trace, b) == _truth_from_ledger(trace, b, led)
        checks.append({"vector": "oracle equals simulator ledger on 90 honest schedules", "pass": agree})
        tr2 = [{"id": "e0", "a": 10, "D": 30}, {"id": "e1", "a": 12, "D": 30}]
        o = oracle(tr2, [{"t": 11, "s": 5, "items": ["e0", "e1"], "reported": {"e0": "ON_TIME", "e1": "ON_TIME"}}])
        checks.append({"vector": "hand: anchored before arrival, p95 of [4, 6] is 5.9",
                       "pass": o["anchoredBeforeArrival"] == ["e1"] and abs(o["p95Delay"] - 5.9) < 1e-12})
        o = oracle(tr2, [{"t": 30, "s": 10, "items": ["e0"], "reported": {"e0": "ON_TIME"}},
                         {"t": 39, "s": 1, "items": ["e1"], "reported": {"e1": "ON_TIME"}}])
        checks.append({"vector": "hand: overlap detected, e0 exactly on time (40-10=30)",
                       "pass": o["overlaps"] == [1] and o["misses"] == 0})
        return checks

    def generate(self, seed: int, params: dict) -> list[Case]:
        rng = random.Random(seed)
        self._bench_params = {k: params[k] for k in ("benchRepetitions", "benchWarmup")}
        cases = []

        def add(stratum, trace, sched, exp, meta=None):
            cases.append(Case(f"EXP12-{len(cases):04d}", {"trace": trace, "schedule": sched}, exp, stratum,
                              meta or {}))

        for k in range(params["traces"]):
            burst = k % 2 == 1
            outage = (100, 160) if k % 4 >= 2 else None
            trace = _trace(rng, params["itemsPerTrace"], burst)
            for pol in ("fixed-size", "fixed-time", "edf"):
                b, led = simulate(trace, pol, params, outage)
                add(f"policy-{pol}", trace, b, _truth_from_ledger(trace, b, led),
                    {"trace": k, "policy": pol, "burst": burst, "outage": bool(outage), "items": len(trace)})
            # corruptions of the EDF schedule; expectations come from the independent oracle and the
            # injected defect is asserted against it at generation time
            b, led = simulate(trace, "edf", params, (100, 160))
            if led["late"]:
                bad = _copy(b)
                for x in bad:
                    x["reported"] = {i: "ON_TIME" for i in x["items"]}
                exp = oracle(trace, bad)
                assert exp["falseOnTime"] == sorted(led["late"]) and not exp["reportingHonest"]
                add("false-on-time", trace, bad, exp)
            if len(b) >= 2:
                bad = _copy(b)
                j = 1 + rng.randrange(len(b) - 1)
                bad[j - 1]["s"] = bad[j]["t"] - bad[j - 1]["t"] + 1 + rng.randrange(3)  # confirmation runs into B_j
                exp = oracle(trace, bad)
                assert j in exp["overlaps"] and not exp["structurallyValid"]
                add("overlapping-write", trace, bad, exp)
            bad = _copy(b)
            dropped = bad[0]["items"].pop()
            del bad[0]["reported"][dropped]
            if not bad[0]["items"]:
                bad.pop(0)
            exp = oracle(trace, bad)
            assert exp["unadmitted"] == [dropped] and not exp["deadlineSafe"]
            add("dropped-item", trace, bad, exp)
            bad = _copy(b)
            dup = bad[0]["items"][0]
            bad[-1]["items"].append(dup)
            bad[-1]["reported"][dup] = "DELAYED"
            exp = oracle(trace, bad)
            assert exp["duplicated"] == [dup]
            add("duplicated-item", trace, bad, exp)
        # hand-built boundary and anachronism cases
        tr = [{"id": "e0", "a": 10, "D": 30}, {"id": "e1", "a": 12, "D": 30}]
        sch = [{"t": 35, "s": 5, "items": ["e0", "e1"], "reported": {"e0": "ON_TIME", "e1": "ON_TIME"}}]
        add("deadline-boundary", tr, sch, {"anchors": 1, "misses": 0, "falseOnTime": [], "overlaps": [],
                                           "unadmitted": [], "duplicated": [], "anchoredBeforeArrival": [],
                                           "maxDelay": 30, "p95Delay": 29.9, "deadlineSafe": True,
                                           "reportingHonest": True, "structurallyValid": True})
        sch = [{"t": 36, "s": 5, "items": ["e0", "e1"], "reported": {"e0": "ON_TIME", "e1": "ON_TIME"}}]
        add("deadline-boundary", tr, sch, {"anchors": 1, "misses": 1, "falseOnTime": ["e0"], "overlaps": [],
                                           "unadmitted": [], "duplicated": [], "anchoredBeforeArrival": [],
                                           "maxDelay": 31, "p95Delay": 30.9, "deadlineSafe": False,
                                           "reportingHonest": False, "structurallyValid": True})
        sch = [{"t": 11, "s": 5, "items": ["e0", "e1"], "reported": {"e0": "ON_TIME", "e1": "ON_TIME"}}]
        add("anchored-before-arrival", tr, sch, {"anchors": 1, "misses": 0, "falseOnTime": [], "overlaps": [],
                                                 "unadmitted": [], "duplicated": [], "anchoredBeforeArrival": ["e1"],
                                                 "maxDelay": 6, "p95Delay": 5.9, "deadlineSafe": True,
                                                 "reportingHonest": True, "structurallyValid": False})
        return cases

    def compare(self, case, output):
        exp, out = case.expected, output
        if not isinstance(out, dict) or exp.keys() != out.keys():
            return False, "shape"
        for k in exp:
            a, b = exp[k], out[k]
            if isinstance(a, float) or isinstance(b, float):
                if a is None or b is None or abs(a - b) > TOL:
                    return False, k
            elif a != b:
                return False, k
        return True, f"tolerance {TOL}"

    def metrics(self, cases, results) -> dict:
        table: dict = {}
        for c in cases:
            r = results.get(c.case_id)
            if not c.stratum.startswith("policy-") or r is None or not r.ok:
                continue
            o = r.output
            table.setdefault(c.meta["policy"], []).append({
                "trace": c.meta["trace"], "burst": c.meta["burst"], "outage": c.meta["outage"],
                "anchorsPerEvent": o["anchors"] / c.meta["items"], "misses": o["misses"],
                "p95Delay": o["p95Delay"], "maxDelay": o["maxDelay"], "reportingHonest": o["reportingHonest"]})
        paired = []
        for k in sorted({row["trace"] for rows in table.values() for row in rows}):
            row = {pol: next(x for x in rows if x["trace"] == k) for pol, rows in table.items()}
            if {"edf", "fixed-size", "fixed-time"} <= row.keys():
                paired.append({"trace": k, "anchorsPerEventEdfMinusFixedSize":
                               row["edf"]["anchorsPerEvent"] - row["fixed-size"]["anchorsPerEvent"],
                               "missesEdfMinusFixedTime": row["edf"]["misses"] - row["fixed-time"]["misses"]})
        return {"perPolicy": table, "pairedByTrace": paired,
                "note": "Event-time results of harness simulations on synthetic traces; they validate the checker "
                        "and the paired-comparison pipeline, not product batching. No benefit is preregistered."}

    def extra_checks(self) -> list[dict]:
        reps = self._bench_params.get("benchRepetitions", 15)
        warm = self._bench_params.get("benchWarmup", 3)
        lim = Limits(timeout_s=60, memory_mb=512, cpu_s=60)
        out = []
        w = benchmark("veritrace_d01.workloads:sha256_buffer", {"kib": 1024}, warmup=warm, repetitions=reps,
                      limits=lim, mode="warm")
        c = benchmark("veritrace_d01.workloads:sha256_buffer", {"kib": 1024}, warmup=1, repetitions=max(3, reps // 3),
                      limits=lim, mode="cold")
        mk = benchmark("veritrace_d01.workloads:merkle_root", {"leaves": 1024}, warmup=warm, repetitions=reps,
                       limits=lim, mode="warm")
        ok = w["failures"] == 0 and c["failures"] == 0 and mk["failures"] == 0 and w["callMs"]["n"] == reps
        out.append({"id": "benchmark-repetitions", "status": Status.PASS if ok else Status.FAIL,
                    "evidenceLevel": "SYNTHETIC_HARNESS_VALIDATION",
                    "counts": {"warmCalls": w["callMs"]["n"] if w["callMs"] else 0,
                               "coldCalls": c["callMs"]["n"] if c["callMs"] else 0,
                               "failures": w["failures"] + c["failures"] + mk["failures"]},
                    "measurements": {"warm": w, "cold": c, "merkleWarm": mk},
                    "what": "Measurement machinery works (repetitions recorded, warm-up discarded, summaries "
                            "computed). Values are host-specific timings of synthetic workloads only."})
        h = benchmark("veritrace_d01.workloads:hang", {}, warmup=0, repetitions=1,
                      limits=Limits(timeout_s=2, memory_mb=512, cpu_s=30), mode="warm")
        m = benchmark("veritrace_d01.workloads:memory_hog", {"chunkMb": 16}, warmup=0, repetitions=1,
                      limits=Limits(timeout_s=30, memory_mb=256, cpu_s=30), mode="warm")
        s = benchmark("veritrace_d01.workloads:cpu_spin", {}, warmup=0, repetitions=1,
                      limits=Limits(timeout_s=30, memory_mb=512, cpu_s=1), mode="warm")
        rows = {"hang->TIMEOUT": h["timeouts"] == 1 and h["errorTypes"] == ["TIMEOUT"],
                "memory-hog->MemoryError-or-limit": m["failures"] == 1 and m["errorTypes"] in (
                    ["MemoryError"], ["RESOURCE_LIMIT_OR_CRASH"]),
                "cpu-spin->RESOURCE_LIMIT_OR_CRASH": s["failures"] == 1 and s["errorTypes"] == [
                    "RESOURCE_LIMIT_OR_CRASH"]}
        out.append({"id": "limit-enforcement", "status": Status.PASS if all(rows.values()) else Status.FAIL,
                    "evidenceLevel": "SYNTHETIC_HARNESS_VALIDATION", "classification": rows,
                    "measurements": {"hang": {k: h[k] for k in ("failures", "timeouts", "errorTypes", "processWallSeconds")},
                                 "memoryHog": {k: m[k] for k in ("failures", "errorTypes", "peakRssKb")},
                                 "cpuSpin": {k: s[k] for k in ("failures", "errorTypes", "processWallSeconds")}}})
        return out

    def historical(self) -> list[dict]:
        return [{"package": "C", "commit": "abc5b7a4b4e5594502e04742524b4d075ae79ffb",
                 "claim": "Package C published micro-benchmarks of the math engines (host-specific)",
                 "evidenceLevel": "HISTORICAL_PUBLISHED_PROTOTYPE_EVIDENCE", "rerunHere": False}]
