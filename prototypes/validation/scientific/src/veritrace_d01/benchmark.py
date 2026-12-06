"""Benchmark framework: warm-up, repetitions, cold versus warm, robust summaries, limits.

* warm: one isolated worker process runs ``warmup + repetitions`` calls; the warm-up calls
  are discarded; per-call time is measured inside the worker (perf_counter_ns).
* cold: ``repetitions`` separate worker processes, one call each; both the in-worker call
  time and the whole process wall time (interpreter start, imports) are recorded.

Results are host-specific measurements of the named workload on the captured hardware.
They are never extrapolated to other hosts, loads or product deployments.
"""
from __future__ import annotations

from .adapters import Limits, SubprocessCallableAdapter
from .environment import capture
from .metrics import summarize
from .vocab import TargetKind


def _record(results, cases):
    ok = [results[c["caseId"]] for c in cases if results[c["caseId"]].ok]
    failures = [r for r in (results[c["caseId"]] for c in cases) if not r.ok]
    return ok, failures


def benchmark(callable_path: str, inp: dict, *, warmup: int, repetitions: int, limits: Limits,
              mode: str = "warm") -> dict:
    if repetitions < 1 or warmup < 0:
        raise ValueError("repetitions >= 1 and warmup >= 0 required")
    adapter = SubprocessCallableAdapter(f"bench:{callable_path}", TargetKind.HARNESS_REFERENCE, callable_path)
    out: dict = {"workload": callable_path, "mode": mode, "warmup": warmup, "repetitions": repetitions,
                 "limits": limits.to_json()}
    if mode == "warm":
        cases = [{"caseId": f"w{i:04d}", "input": inp} for i in range(warmup + repetitions)]
        rec = adapter.execute(cases, limits)
        measured = cases[warmup:]
        ok, failures = _record(rec.results, measured)
        warm_fail = [c for c in cases[:warmup] if not rec.results[c["caseId"]].ok]
        out.update({"callMs": summarize([r.elapsed_ns / 1e6 for r in ok]) if ok else None,
                    "failures": len(failures) + len(warm_fail),
                    "timeouts": sum(1 for r in rec.results.values() if r.timed_out),
                    "errorTypes": sorted({(r.error or {}).get("type") for r in failures if r.error}),
                    "peakRssKb": rec.max_rss_kb, "processWallSeconds": round(rec.wall_s, 6)})
    elif mode == "cold":
        call_ms, wall_s, rss, fails, timeouts, types = [], [], [], 0, 0, set()
        for i in range(warmup + repetitions):
            rec = adapter.execute([{"caseId": "c", "input": inp}], limits)
            r = rec.results["c"]
            if i < warmup:
                continue
            if r.ok:
                call_ms.append(r.elapsed_ns / 1e6)
                wall_s.append(rec.wall_s)
                if rec.max_rss_kb:
                    rss.append(rec.max_rss_kb)
            else:
                fails += 1
                timeouts += r.timed_out
                types.add((r.error or {}).get("type"))
        out.update({"callMs": summarize(call_ms) if call_ms else None,
                    "processWallSeconds": summarize(wall_s) if wall_s else None,
                    "failures": fails, "timeouts": timeouts, "errorTypes": sorted(t for t in types if t),
                    "peakRssKb": max(rss) if rss else None})
    else:
        raise ValueError("mode must be 'warm' or 'cold'")
    out["environment"] = capture()
    out["scope"] = "host-specific measurement; not extrapolated"
    return out
