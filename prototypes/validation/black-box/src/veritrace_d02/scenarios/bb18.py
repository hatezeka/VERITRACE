"""BB-18 Performance, Load and Recovery (small controlled loads only; no throughput claims).

Custom execution: the evaluator starts the fixture service as a separate process, pipelines
evaluator-generated requests, measures latency externally, samples the service's running-marker
directory to observe concurrency, counts responses itself, interrupts the process group with
SIGKILL mid-load and verifies recovery from the evaluator-owned state directory (effects log).
Latency is measured and reported but NOT judged: no preregistered latency criterion exists."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import select
import shutil
import signal
import statistics
import subprocess
import sys
import threading
import time

from ..adapters import SRC_DIR, Limits, _preexec
from ..digests import digest_of
from ..protocol import Step
from .base import FaultDef, Scenario, expect_eq, resp

CONCURRENCY, QUEUE = 2, 4
COST_MS, TIMEOUT_MS = 150, 1000
WAIT_S = 8.0


class Service:
    def __init__(self, module, variant, state, limits):
        boot = (f"import sys, runpy; sys.path.insert(0, {SRC_DIR!r}); sys.argv=['bb18','serve',{variant!r},{state!r},"
                f"'{CONCURRENCY}','{QUEUE}']; runpy.run_module({module!r}, run_name='__main__')")
        self.p = subprocess.Popen([sys.executable, "-I", "-c", boot], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
                                  preexec_fn=_preexec(limits), close_fds=True)
        self.buf = b""
        self.state = state
        self.max_running = 0
        self.peak_rss_kb = 0
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._sample, daemon=True)
        self._t.start()

    def _sample(self):
        run = os.path.join(self.state, "running")
        while not self._stop.is_set():
            try:
                self.max_running = max(self.max_running, len(os.listdir(run)))
            except OSError:
                pass
            try:
                with open(f"/proc/{self.p.pid}/status", encoding="ascii") as fh:
                    for line in fh:
                        if line.startswith("VmHWM:"):
                            self.peak_rss_kb = max(self.peak_rss_kb, int(line.split()[1]))
            except OSError:
                pass
            time.sleep(0.003)

    def send(self, obj):
        try:
            self.p.stdin.write((json.dumps(obj) + "\n").encode())
            self.p.stdin.flush()
            return True
        except (BrokenPipeError, OSError):
            return False

    def read(self, timeout):
        deadline = time.monotonic() + timeout
        while b"\n" not in self.buf:
            left = deadline - time.monotonic()
            if left <= 0:
                return None
            r, _, _ = select.select([self.p.stdout], [], [], left)
            if not r:
                return None
            chunk = os.read(self.p.stdout.fileno(), 65536)
            if not chunk:
                return None
            self.buf += chunk
        line, self.buf = self.buf.split(b"\n", 1)
        try:
            return json.loads(line)
        except ValueError:
            return {"event": "_garbled"}

    def kill(self):
        self._stop.set()
        if self.p.poll() is None:
            try:
                os.killpg(self.p.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                self.p.kill()
        self.p.wait(timeout=10)
        self._t.join(timeout=2)


def _work(rid, data, cost, timeout):
    return {"op": "work", "id": rid, "dataB64": base64.b64encode(data).decode(), "costMs": cost, "timeoutMs": timeout}


def _effects(state):
    path = os.path.join(state, "effects.log")
    out: dict[str, list[str]] = {}
    if os.path.exists(path):
        for line in open(path, encoding="utf-8"):
            parts = line.split()
            if len(parts) == 2:
                out.setdefault(parts[0], []).append(parts[1])
    return out


def _pct(xs, q):
    if not xs:
        return None
    xs = sorted(xs)
    return round(xs[min(len(xs) - 1, int(q * len(xs)))], 2)


class BB18(Scenario):
    ID = "BB-18"
    TARGET_MODULE = "veritrace_d02.targets.bb18"
    CUSTOM_EXECUTION = True
    FAULTS = [
        FaultDef("Unbounded", "unbounded-admission-and-concurrency", "No admission or concurrency limit."),
        FaultDef("ConcurrencyExceeded", "concurrency-bound-ignored", "Admission bounded but concurrency limit ignored."),
        FaultDef("SilentDrop", "silent-drop-under-pressure", "Requests dropped without response when full."),
        FaultDef("StatsUnderreport", "pressure-hidden-in-stats", "Self-reported statistics hide throttling."),
        FaultDef("InMemoryOnly", "accepted-work-lost-on-interruption", "No durable journal; accepted work lost on kill."),
        FaultDef("DuplicateOnRecovery", "duplicate-effects-on-recovery", "Completed work re-executed on recovery."),
        FaultDef("DeadlineIgnored", "deadline-ignored", "Per-request deadline not enforced."),
    ]
    CONTRACT = {
        "fixtureContract": "D02 PROTOTYPE bounded-service contract: concurrency C=%d, queue Q=%d, per-request timeoutMs; "
                           "THROTTLED response when C+Q requests are in flight; durable journal; recovery after SIGKILL "
                           "completes every admitted request exactly once." % (CONCURRENCY, QUEUE),
        "operations": {"work": {"in": ["id", "dataB64", "costMs", "timeoutMs"], "out": ["DONE+sha256 | THROTTLED | TIMEOUT"]},
                       "stats": {"out": ["accepted", "throttled", "completed", "timedOut"]},
                       "status": {"in": ["id"], "out": ["state", "sha256"]}},
        "observable": "Pressure and refusals visible; every request answered; bounded concurrency; recovery without loss or "
                      "duplication. Latency measured, not judged.",
    }
    FORMAL_PREREQUISITES = [
        "Preregistered latency and recovery envelope approved before execution (EXP-12)",
        "Integrated product deployment with scoped load interface (P34, P37) in an authorized isolated environment",
        "Independent trace within the authorized bounded load envelope",
    ]
    SCOPE_LIMITS = [f"Workloads <= {CONCURRENCY + QUEUE + 6} requests of sleep {COST_MS} ms; no throughput or capacity claim; "
                    "no external system is loaded."]

    def generate(self, gen, ctx):
        cases = []
        for _ in range(ctx.variants):
            def items(n, cost=COST_MS, timeout=TIMEOUT_MS):
                return [{"id": gen.ident("req"), "data": base64.b64encode(gen.blob(gen.randint(16, 4096))).decode(),
                         "cost": cost, "timeout": timeout} for _ in range(n)]

            def add(cat, its, **ref):
                ref["sha256"] = {i["id"]: hashlib.sha256(base64.b64decode(i["data"])).hexdigest() for i in its}
                cases.append(self.make_case(gen, [Step("request", cat, {"items": its})], {"category": cat, **ref}))

            add("sequential-small", items(gen.randint(3, 5)))
            add("burst-within-capacity", items(CONCURRENCY + QUEUE))
            k = gen.randint(3, 6)
            add("burst-over-capacity", items(CONCURRENCY + QUEUE + k), excess=k)
            dl = items(2) + items(2, cost=TIMEOUT_MS + 300, timeout=TIMEOUT_MS // 4)
            dl = gen.shuffle(dl)
            add("per-request-deadline", dl, timeouts=sorted(i["id"] for i in dl if i["cost"] > i["timeout"]))
            add("interrupt-and-recover", items(CONCURRENCY + QUEUE))
        return cases

    def oracle_selfcheck(self):
        return [{"name": "percentile-helper", "ok": _pct([1, 2, 3, 4], 0.5) == 3},
                {"name": "capacity-arithmetic", "ok": CONCURRENCY + QUEUE == 6}]

    # ---- custom execution -------------------------------------------------------------------------
    def custom_run(self, spec, cases, limits: Limits, scratch, ctx):  # noqa: ARG002
        t0 = time.monotonic()
        runs, peak = [], 0
        available = True
        for cdef in cases:
            state = os.path.join(scratch, "bb18-" + cdef.case.token[:10])
            os.makedirs(state, exist_ok=True)
            obs_resp, meas = self._run_case(spec, cdef, state, limits)
            if obs_resp.get("startFailed"):
                available = False
            peak = max(peak, meas.get("peakRssKb") or 0)
            obs = [{"kind": "request", "step": 0, "op": cdef.case.steps[0].op, "status": "OK", "response": obs_resp,
                    "outputDigest": digest_of(obs_resp)}]
            runs.append((cdef, obs, {"measurements": meas}))
            shutil.rmtree(state, ignore_errors=True)
        return {"spec": spec, "adapter": {"adapter": "BoundedLoadDriver", "concurrency": CONCURRENCY, "queue": QUEUE},
                "available": available, "runs": runs if available else [], "durationS": round(time.monotonic() - t0, 3),
                "peakRssKb": peak, "restarts": sum(1 for c in cases if c.case.steps[0].op == "interrupt-and-recover")}

    def _run_case(self, spec, cdef, state, limits):  # noqa: PLR0912, PLR0915
        op, its = cdef.case.steps[0].op, cdef.case.steps[0].payload["items"]
        svc = Service(self.TARGET_MODULE, spec.cls, state, limits)
        try:
            if (svc.read(limits.startup_timeout_s) or {}).get("event") != "ready":
                return {"startFailed": True}, {}
            sent, answers, lat = {}, {}, []

            def collect(want, timeout):
                end = time.monotonic() + timeout
                while len([a for a in answers if a in want]) < len(want) and time.monotonic() < end:
                    ev = svc.read(max(0.01, end - time.monotonic()))
                    if ev is None:
                        break
                    if "id" in ev and "result" in ev:
                        answers.setdefault(ev["id"], []).append(ev)
                        lat.append((time.monotonic() - sent.get(ev["id"], time.monotonic())) * 1000)

            if op == "sequential-small":
                for i in its:
                    sent[i["id"]] = time.monotonic()
                    svc.send(_work(i["id"], base64.b64decode(i["data"]), i["cost"], i["timeout"]))
                    collect({i["id"]}, WAIT_S)
            else:
                for i in its:
                    sent[i["id"]] = time.monotonic()
                    svc.send(_work(i["id"], base64.b64decode(i["data"]), i["cost"], i["timeout"]))
            restart = None
            if op == "interrupt-and-recover":
                end = time.monotonic() + WAIT_S
                while not any(a for a in answers) and time.monotonic() < end:
                    collect(set(sent), 0.05)
                done_before = sorted(answers)
                svc.kill()
                svc = Service(self.TARGET_MODULE, spec.cls, state, limits)
                ready = svc.read(limits.startup_timeout_s) or {}
                restart = {"ready": ready.get("event") == "ready", "doneBeforeInterrupt": len(done_before)}
                collect(set(sent) - set(done_before), WAIT_S)
            else:
                collect(set(sent), WAIT_S)
            svc.send({"op": "stats"})
            stats = svc.read(limits.request_timeout_s) or {}
            status = {}
            for rid in sent:
                svc.send({"op": "status", "id": rid})
                ev = svc.read(limits.request_timeout_s) or {}
                status[rid] = (ev.get("state"), ev.get("sha256"))
            effects = _effects(state)
            results = {rid: [a.get("result") for a in answers.get(rid, [])] for rid in sent}
            ev_counts = {"DONE": 0, "THROTTLED": 0, "TIMEOUT": 0}
            for rs in results.values():
                for r in rs:
                    if r in ev_counts:
                        ev_counts[r] += 1
            out = {
                "everyRequestAnsweredOnce": all(len(v) == 1 for v in results.values()) if op != "interrupt-and-recover" else None,
                "resultsById": {rid: rs for rid, rs in sorted(results.items())},
                "doneDigests": {rid: a["sha256"] for rid, al in sorted(answers.items()) for a in al if a.get("result") == "DONE"},
                "withinConcurrencyBound": svc.max_running <= CONCURRENCY,
                "statsMatchEvaluator": (stats.get("throttled") == ev_counts["THROTTLED"]
                                        and stats.get("timedOut", 0) == ev_counts["TIMEOUT"]) if op != "interrupt-and-recover" else None,
                "effects": {rid: effects.get(rid, []) for rid in sorted(sent)},
                "statusAfter": {rid: list(v) for rid, v in sorted(status.items())},
                "restart": restart,
            }
            done_lat = list(lat)
            meas = {"requests": len(its), "latencyMs": {"n": len(done_lat), "p50": _pct(done_lat, 0.5), "p95": _pct(done_lat, 0.95),
                                                        "max": round(max(done_lat), 2) if done_lat else None,
                                                        "mean": round(statistics.fmean(done_lat), 2) if done_lat else None},
                    "observedMaxRunning": svc.max_running, "evaluatorCounts": ev_counts,
                    "targetReportedStats": {k: stats.get(k) for k in ("accepted", "throttled", "completed", "timedOut")},
                    "peakRssKb": svc.peak_rss_kb, "latencyCriterion": "NOT_VERIFIED (no preregistered envelope)"}
            return out, meas
        finally:
            svc.kill()

    def check(self, case, ref, obs, extra):  # noqa: PLR0912
        r = resp(obs, 0)
        reasons = []
        if r.get("startFailed"):
            return ["service did not become ready"]
        cat, sha = ref["category"], ref["sha256"]
        res = r.get("resultsById") or {}
        expect_eq(reasons, "concurrency bound (observed running markers)", r.get("withinConcurrencyBound"), True)
        for rid, d in (r.get("doneDigests") or {}).items():
            if sha.get(rid) != d:
                reasons.append(f"request {rid}: digest differs from evaluator oracle")
        if cat != "interrupt-and-recover":
            expect_eq(reasons, "every request answered exactly once", r.get("everyRequestAnsweredOnce"), True)
            expect_eq(reasons, "target statistics match evaluator counts", r.get("statsMatchEvaluator"), True)
        if cat in ("sequential-small", "burst-within-capacity"):
            bad = sorted(k for k, v in res.items() if v != ["DONE"])
            if bad:
                reasons.append(f"{len(bad)} requests not DONE within capacity")
        if cat == "burst-over-capacity":
            n_thr = sum(v == ["THROTTLED"] for v in res.values())
            if n_thr < 1:
                reasons.append(f"no visible refusal although {ref['excess']} requests exceeded capacity C+Q")
            bad = sorted(k for k, v in res.items() if v not in (["DONE"], ["THROTTLED"]))
            if bad:
                reasons.append(f"{len(bad)} requests neither completed nor refused")
        if cat == "per-request-deadline":
            for rid, v in res.items():
                want = ["TIMEOUT"] if rid in ref["timeouts"] else ["DONE"]
                if v != want:
                    reasons.append(f"request {rid}: {v}, contract requires {want}")
        if cat in ("sequential-small", "burst-within-capacity", "interrupt-and-recover"):
            for rid, eff in (r.get("effects") or {}).items():
                if eff != [sha[rid]]:
                    reasons.append(f"request {rid}: {len(eff)} effects recorded (exactly one with the oracle digest required)")
        if cat == "interrupt-and-recover":
            rs = r.get("restart") or {}
            expect_eq(reasons, "service ready after restart", rs.get("ready"), True)
            for rid, (st, d) in (r.get("statusAfter") or {}).items():
                if st != "DONE" or d != sha[rid]:
                    reasons.append(f"request {rid}: status after recovery {st}")
        return reasons

    def metamorphic(self, cases, correct_obs):
        # MR: an interruption does not change the final effect set: after recovery every admitted request has exactly
        # one effect carrying the oracle digest, as an uninterrupted run would.
        n, ok = 0, True
        for c in cases:
            if c.reference["category"] == "interrupt-and-recover":
                n += 1
                eff = (correct_obs[c.case.token][0].get("response") or {}).get("effects") or {}
                ok &= all(eff.get(rid) == [d] for rid, d in c.reference["sha256"].items())
        return [{"name": "interruption-preserves-exactly-once-effects", "ok": ok and n > 0, "n": n}]
