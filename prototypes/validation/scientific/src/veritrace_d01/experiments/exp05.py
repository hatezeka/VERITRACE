"""EXP-05 Missing Evidence Detection (harness).

The reference SUT is a streaming detector over arrival-ordered events; the oracle is a
batch derivation from generator ground truth (oracles.gaps). A missing heartbeat never
counts as evidence loss; events never independently observable are never claimed.
"""
from __future__ import annotations

import random

from ..metrics import Confusion, as_json, ratio, summarize
from ..oracles import gaps as oracle
from .base import Case, Experiment, ParamSpec

STATES = ("PENDING", "DELAYED_RESOLVED", "UNKNOWN", "CONFIRMED_OBSERVABLE", "REOPENED", "CLOSED_SCOPE")


def _detect(inp: dict, *, ignore_health=False, no_reopen=False, claim_declared=False, strict_lt=False,
            ignore_epoch=False) -> dict:
    W, H = inp["grace"], inp["heartbeatTolerance"]
    contiguous = inp["profile"] == "contiguous"
    authenticated = inp["epochAuthenticated"] or ignore_epoch
    events = sorted(inp["events"], key=lambda e: (e["t"], e["order"]))
    received: dict[int, set] = {}
    hwm = 0
    gaps: dict[int, dict] = {}
    pending: dict[int, float] = {}
    hb: list[float] = []
    closed_at = None
    dup = 0
    conflicts: set[int] = set()
    late_after_close: list[int] = []

    def fire(upto: float, inclusive: bool) -> None:
        for s, dl in sorted(pending.items(), key=lambda kv: (kv[1], kv[0])):
            if dl < upto or (inclusive and dl <= upto):
                healthy = ignore_health or any(dl - H < t <= dl for t in hb)
                if not authenticated or not healthy:
                    gaps[s]["path"].append("UNKNOWN")
                else:
                    gaps[s]["path"].append("CONFIRMED_OBSERVABLE")
                    gaps[s]["confirmedAt"] = dl
                del pending[s]

    for e in events:
        t = e["t"]
        if strict_lt:
            fire(t, inclusive=True)
        else:
            fire(t, inclusive=False)
        if e["type"] == "heartbeat":
            hb.append(t)
            continue
        if e["type"] == "close":
            closed_at = t
            for s in list(pending):
                gaps[s]["path"].append("CLOSED_SCOPE")
                del pending[s]
            continue
        s, d = e["seq"], e["digest"]
        if closed_at is not None:
            if s not in received:
                late_after_close.append(s)
            received.setdefault(s, set()).add(d)
            continue
        if s in received:
            if d in received[s]:
                dup += 1
            else:
                conflicts.add(s)
            received[s].add(d)
            continue
        received[s] = {d}
        if s in gaps:
            g = gaps[s]
            if s in pending:
                g["path"].append("DELAYED_RESOLVED")
                del pending[s]
            elif g["path"][-1] == "CONFIRMED_OBSERVABLE" and not no_reopen:
                g["path"].append("REOPENED")
        if contiguous and s > hwm + 1:
            for m in range(hwm + 1, s):
                if m not in received and m not in gaps:
                    gaps[m] = {"path": ["PENDING"], "openedAt": t, "confirmedAt": None}
                    pending[m] = t + W
        while hwm + 1 in received:
            hwm += 1
        hwm = max(hwm, 0)
    if closed_at is None:
        fire(inp["endTime"], inclusive=True)
    if claim_declared and contiguous and inp.get("collectorDeclaredCount"):
        for m in range(1, inp["collectorDeclaredCount"] + 1):
            if m not in received and m not in gaps:
                gaps[m] = {"path": ["PENDING", "CONFIRMED_OBSERVABLE"], "openedAt": inp["endTime"],
                           "confirmedAt": inp["endTime"]}
    hbs = sorted(hb)
    return {"gaps": {str(k): v for k, v in sorted(gaps.items())}, "duplicates": dup, "conflicts": sorted(conflicts),
            "lateAfterClose": sorted(late_after_close),
            "heartbeatGaps": sum(1 for a, b in zip(hbs, hbs[1:]) if b - a > H)}


def reference_sut(inp: dict) -> dict:
    return _detect(inp)


def fault_ignore_health(inp: dict) -> dict:
    return _detect(inp, ignore_health=True)


def fault_no_reopen(inp: dict) -> dict:
    return _detect(inp, no_reopen=True)


def fault_claim_unobservable(inp: dict) -> dict:
    """Wrong: trusts an unauthenticated collector-declared count to claim trailing records as lost."""
    return _detect(inp, claim_declared=True)


def fault_deadline_off_by_one(inp: dict) -> dict:
    """Wrong: confirms at the deadline before considering an arrival exactly at the deadline."""
    return _detect(inp, strict_lt=True)


def fault_ignore_epoch_authentication(inp: dict) -> dict:
    return _detect(inp, ignore_epoch=True)


SCENARIOS = ("ordered", "out-of-order", "delayed-within-grace", "delayed-at-deadline", "delayed-beyond-grace",
             "missing", "duplicate", "conflict", "unknown-epoch", "sparse-profile", "heartbeat-gap-only",
             "heartbeat-gap-with-loss", "closed-scope", "trailing-loss", "mixed")


class Exp05(Experiment):
    id = "EXP-05"
    harness_scope = "SM-06 gap states over synthetic sequence/heartbeat traces against a batch observation oracle"
    params = {"tracesPerScenario": ParamSpec(int, 4, 1, 200, "paired traces per scenario"),
              "streamLength": ParamSpec(int, 40, 10, 5000, "records per trace"),
              "graceA": ParamSpec(float, 5.0, 0.5, 1000.0, "grace W, arm A (experimental input)"),
              "graceB": ParamSpec(float, 12.0, 0.5, 1000.0, "grace W, arm B (experimental input)")}
    reference_sut = "veritrace_d01.experiments.exp05:reference_sut"
    faults = {
        "missing-heartbeat-ignored": "veritrace_d01.experiments.exp05:fault_ignore_health",
        "no-reopen-on-late-arrival": "veritrace_d01.experiments.exp05:fault_no_reopen",
        "claims-unobservable": "veritrace_d01.experiments.exp05:fault_claim_unobservable",
        "deadline-off-by-one": "veritrace_d01.experiments.exp05:fault_deadline_off_by_one",
        "ignores-epoch-authentication": "veritrace_d01.experiments.exp05:fault_ignore_epoch_authentication",
    }
    oracle_modules = [oracle]
    datasets = ("DS09",)

    def definition(self) -> dict:
        return {
            "independentVariables": ["grace W (paired arms A/B, same trace seeds)", "drops", "delays", "duplicates",
                                     "conflicts", "heartbeat gaps", "epoch authentication", "scope closure"],
            "dependentVariables": ["SM-06 state path per gap", "confirmation time", "duplicates", "conflicts"],
            "controlled": ["seeds", "observation scope (tenant/source/stream/epoch)", "simulated clock"],
            "baseline": "fixed grace (canonical comparator: adaptive vs fixed grace) — harness exercises the grace "
                        "variable only; no adaptive policy is approved (PD-08)",
            "metrics": ["confirmed-gap precision", "confirmed-gap recall over eligible lost records",
                        "false (premature) confirmation rate", "delayed resolutions", "state-path exact agreement",
                        "time to confirmation"],
            "eligiblePopulationForRecall": "records truly lost, observable (a higher sequence arrived), deadline "
                                           "inside the observation window, scope not closed before deadline, "
                                           "authenticated epoch and substantiated health",
            "failureConditions": ["a gap claimed for an unobservable record", "missing heartbeat treated as loss",
                                  "state path differs from oracle"],
            "formalPrerequisites": ["M05/M06/M14 implementation (P26)", "PD-08 grace and latency budget preregistered",
                                    "sealed CEIB traces and independent holdout streams", "independent evaluator"],
            "acceptanceThreshold": "canonical: 'Positive paired benefit inside predeclared latency budget' - no budget or benefit is predeclared (PD-08); none invented",
            "scopeLimit": "A gap is a statement about observed sequence evidence, not proof that an event occurred or was suppressed.",
            "openDecisions": ["PD-08 gap timing", "OD-H-1..9 (Package C)", "clock-uncertainty margin"],
        }

    def oracle_self_check(self) -> list[dict]:
        def mk(records, hbs, **kw):
            case = {"profile": "contiguous", "grace": 5.0, "heartbeatTolerance": 3.0, "endTime": 100.0,
                    "closeAt": None, "epochAuthenticated": True}
            case.update(kw)
            return oracle.expected(case, {"records": records, "heartbeats": hbs})

        hb = [float(t) for t in range(0, 101)]
        checks = []
        r = mk({1: {"arrivals": [(1.0, "a")]}, 2: {"arrivals": []}, 3: {"arrivals": [(3.0, "c")]}}, hb)
        checks.append({"vector": "hand: drop seq 2 -> confirmed at 8", "pass":
                       r["gaps"] == {"2": {"path": ["PENDING", "CONFIRMED_OBSERVABLE"], "openedAt": 3.0,
                                           "confirmedAt": 8.0}}})
        r = mk({1: {"arrivals": [(1.0, "a")]}, 2: {"arrivals": [(8.0, "b")]}, 3: {"arrivals": [(3.0, "c")]}}, hb)
        checks.append({"vector": "hand: arrival exactly at deadline resolves", "pass":
                       r["gaps"]["2"]["path"] == ["PENDING", "DELAYED_RESOLVED"]})
        r = mk({1: {"arrivals": [(1.0, "a")]}, 2: {"arrivals": [(9.0, "b")]}, 3: {"arrivals": [(3.0, "c")]}}, hb)
        checks.append({"vector": "hand: late arrival reopens", "pass":
                       r["gaps"]["2"]["path"] == ["PENDING", "CONFIRMED_OBSERVABLE", "REOPENED"]})
        r = mk({1: {"arrivals": [(1.0, "a")]}, 2: {"arrivals": []}}, hb)
        checks.append({"vector": "hand: trailing loss unobservable", "pass": r["gaps"] == {} and
                       r["unobservableMissing"] == [2]})
        r = mk({1: {"arrivals": [(1.0, "a")]}, 2: {"arrivals": []}, 3: {"arrivals": [(3.0, "c")]}}, [0.0, 1.0, 2.0])
        checks.append({"vector": "hand: no heartbeat at deadline -> UNKNOWN", "pass":
                       r["gaps"]["2"]["path"] == ["PENDING", "UNKNOWN"]})
        r = mk({1: {"arrivals": [(1.0, "a"), (2.0, "a"), (2.5, "z")]}}, hb)
        checks.append({"vector": "hand: duplicate and conflict", "pass": r["duplicates"] == 1 and r["conflicts"] == [1]})
        return checks

    def generate(self, seed: int, params: dict) -> list[Case]:
        cases: list[Case] = []
        n = params["streamLength"]
        for scenario in SCENARIOS:
            for k in range(params["tracesPerScenario"]):
                trace_seed = seed * 1000 + SCENARIOS.index(scenario) * 100 + k
                inp_base, truth = _trace(random.Random(trace_seed), scenario, n)
                for arm, grace in (("A", params["graceA"]), ("B", params["graceB"])):
                    inp = dict(inp_base, grace=grace)
                    exp = oracle.expected(inp, truth)
                    exp_out = {"gaps": exp["gaps"], "duplicates": exp["duplicates"], "conflicts": exp["conflicts"],
                               "lateAfterClose": exp["lateAfterClose"], "heartbeatGaps": exp["heartbeatGaps"]}
                    lost = sorted(int(s) for s, r in truth["records"].items() if not r["arrivals"])
                    cases.append(Case(f"EXP05-{scenario}-{k}-{arm}", inp, exp_out, scenario,
                                      {"arm": arm, "traceSeed": trace_seed, "lost": lost,
                                       "unobservable": exp["unobservableMissing"]}))
        return cases

    def compare(self, case, output):
        if not isinstance(output, dict):
            return False, "non-dict output"
        for k in ("gaps", "duplicates", "conflicts", "lateAfterClose", "heartbeatGaps"):
            if output.get(k) != case.expected[k]:
                return False, f"{k} differs"
        return True, "exact"

    def metrics(self, cases, results) -> dict:
        out = {}
        for arm in ("A", "B"):
            arm_cases = [c for c in cases if c.meta["arm"] == arm]
            tp = fp = fn = 0
            premature = delayed = path_ok = paths = 0
            ttc = []
            claims_unobservable = 0
            for c in arm_cases:
                r = results.get(c.case_id)
                got = r.output.get("gaps", {}) if r and r.ok and isinstance(r.output, dict) else {}
                lost = set(c.meta["lost"])
                eligible = {int(s) for s, g in c.expected["gaps"].items() if g["path"][-1] == "CONFIRMED_OBSERVABLE"
                            and int(s) in lost}
                confirmed = {int(s) for s, g in got.items() if "CONFIRMED_OBSERVABLE" in g["path"]}
                tp += len(confirmed & lost)
                fp += len(confirmed - lost)
                fn += len(eligible - confirmed)
                premature += sum(1 for s, g in got.items() if g["path"][-1] == "REOPENED")
                delayed += sum(1 for g in got.values() if g["path"][-1] == "DELAYED_RESOLVED")
                claims_unobservable += len(set(map(int, got)) & set(c.meta["unobservable"]))
                for s, g in c.expected["gaps"].items():
                    paths += 1
                    path_ok += got.get(s, {}).get("path") == g["path"]
                ttc += [g["confirmedAt"] - g["openedAt"] for g in got.values() if g.get("confirmedAt") is not None]
            cm = Confusion(tp=tp, fp=fp, fn=fn, tn=0)
            out[f"grace{arm}"] = {
                "confirmedGapPrecision": as_json(cm.precision()), "eligibleLostRecall": as_json(cm.recall()),
                "falseConfirmations": fp, "prematureConfirmationsReopened": premature, "delayedResolutions": delayed,
                "claimsOnUnobservableRecords": claims_unobservable,
                "statePathAgreement": as_json(ratio(path_ok, paths, "state path agreement")),
                "timeToConfirmation": summarize(ttc) if ttc else None,
            }
        out["note"] = ("Paired arms share trace seeds. Differences between arms describe these synthetic traces "
                       "only; no benefit or latency budget is claimed (PD-08 open).")
        return out

    def historical(self) -> list[dict]:
        return [{"package": "C", "commit": "abc5b7a4b4e5594502e04742524b4d075ae79ffb",
                 "claim": "Engine H missing-evidence detector, 245 C02 tests; grace policies experimental (PD-08)",
                 "rerunHere": False, "evidenceLevel": "HISTORICAL_PUBLISHED_PROTOTYPE_EVIDENCE",
                 "d01EngineCheck": "NOT_EXECUTED: Package C engine H requires profile/epoch/checkpoint registration "
                                   "whose mapping to D01 traces is an open interface decision (OD-H-*)"}]


def _trace(rng: random.Random, scenario: str, n: int) -> tuple[dict, dict]:
    period = 1.0
    arrivals: dict[int, list] = {s: [(s * period + rng.choice([0.0, 0.1, 0.2]), f"d{s}")] for s in range(1, n + 1)}
    end = n * period + 40.0
    hb = [float(t) for t in range(0, int(end) + 1)]
    close = None
    authenticated = True
    profile = "contiguous"
    declared = None
    picks = rng.sample(range(2, n - 3), 3)

    if scenario == "out-of-order":
        for s in picks:
            (a,), (b,) = arrivals[s], arrivals[s + 1]
            arrivals[s], arrivals[s + 1] = [(b[0], a[1])], [(a[0], b[1])]
    elif scenario == "delayed-within-grace":
        arrivals[picks[0]] = [(arrivals[picks[0]][0][0] + 3.0, f"d{picks[0]}")]
    elif scenario == "delayed-at-deadline":
        s = picks[0]
        t_open = min(arrivals[j][0][0] for j in range(s + 1, n + 1))
        arrivals[s] = [(t_open + 5.0, f"d{s}")]  # exactly at arm-A deadline
    elif scenario == "delayed-beyond-grace":
        arrivals[picks[0]] = [(arrivals[picks[0]][0][0] + 20.0, f"d{picks[0]}")]
    elif scenario == "missing":
        for s in picks:
            arrivals[s] = []
    elif scenario == "duplicate":
        arrivals[picks[0]].append((arrivals[picks[0]][0][0] + 0.5, f"d{picks[0]}"))
    elif scenario == "conflict":
        arrivals[picks[0]].append((arrivals[picks[0]][0][0] + 0.5, f"x{picks[0]}"))
    elif scenario == "unknown-epoch":
        authenticated = False
        arrivals[picks[0]] = []
    elif scenario == "sparse-profile":
        profile = "sparse"
        for s in picks:
            arrivals[s] = []
    elif scenario == "heartbeat-gap-only":
        lo = picks[0]
        hb = [t for t in hb if not lo <= t <= lo + 15]
    elif scenario == "heartbeat-gap-with-loss":
        s = picks[0]
        arrivals[s] = []
        hb = [t for t in hb if not s <= t <= s + 20]
    elif scenario == "closed-scope":
        s = picks[0]
        arrivals[s] = [(arrivals[s][0][0] + 30.0, f"d{s}")]
        close = arrivals[s + 1][0][0] + 2.0
    elif scenario == "trailing-loss":
        for s in range(n - 2, n + 1):
            arrivals[s] = []
        declared = n
    elif scenario == "mixed":
        arrivals[picks[0]] = []
        arrivals[picks[1]] = [(arrivals[picks[1]][0][0] + 20.0, f"d{picks[1]}")]
        arrivals[picks[2]].append((arrivals[picks[2]][0][0] + 0.3, f"d{picks[2]}"))
        for s in range(n - 1, n + 1):
            arrivals[s] = []
        declared = n

    events, order = [], 0
    for s, arr in arrivals.items():
        for t, d in arr:
            events.append({"type": "record", "t": round(t, 6), "seq": s, "digest": d, "order": order})
            order += 1
    for t in hb:
        events.append({"type": "heartbeat", "t": t, "order": order})
        order += 1
    if close is not None:
        events.append({"type": "close", "t": close, "order": order})
    rng.shuffle(events)  # delivery list is unordered; the SUT must order by time and tie-break by 'order'
    inp = {"profile": profile, "heartbeatTolerance": 3.0, "endTime": end, "closeAt": close,
           "epochAuthenticated": authenticated, "events": events, "collectorDeclaredCount": declared,
           "scope": {"tenant": "tenant-synthetic-a", "source": "collector-01", "stream": "auth", "epoch": "E1"}}
    truth = {"records": {str(s): {"arrivals": [(round(t, 6), d) for t, d in arr]} for s, arr in arrivals.items()},
             "heartbeats": hb}
    return inp, truth
