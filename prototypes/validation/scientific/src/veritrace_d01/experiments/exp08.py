"""EXP-08 SOC/SIEM Detection (harness).

No canonical detection-rule catalog exists. SOC_SIEM_RESEARCH.md names four rule families
(event signature, behavior, evidence trust, context). This harness defines a small,
explicitly harness-only rule set (pin ``HARNESS-RULES-D01-v1``) to exercise the
measurement machinery:

* ``SIG-AUTHFAIL`` (event signature): at least ``authFailThreshold`` distinct
  authentication failures for one (tenant, entity) within ``authFailWindowS`` seconds,
  window inclusive at both ends; at most one alert per (tenant, entity), at the earliest
  qualifying event time.
* ``SIG-PRIV`` (event signature): every successful privilege change with a known entity.
* ``CORR-AUTH-PRIV`` (correlation): a ``SIG-PRIV`` event at time p for the same tenant and
  entity with a <= p <= a + correlationWindowS, where a is the ``SIG-AUTHFAIL`` alert time.

Semantics independent of thresholds: events are processed in event-time order (time, id),
not arrival order; repeated event ids count once; an event with no entity yields an
UNKNOWN record (never a negative); a source declared UNAVAILABLE is reported as such and
never counted as a negative; entities never join across tenants.

Threshold values are harness parameters, NOT approved detection thresholds. Incident labels
are synthetic by construction, so precision/recall here measure the harness, never product
detection quality.
"""
from __future__ import annotations

import random

from ..metrics import Confusion, as_json, ratio, summarize
from .base import Case, Experiment, ParamSpec

RULE_PIN = "HARNESS-RULES-D01-v1"
STRATA = ("burst-then-priv", "burst-only", "priv-only", "threshold-exact", "threshold-minus-one",
          "window-edge-inclusive", "window-edge-exceeded", "correlation-edge", "correlation-edge-exceeded",
          "slow-attack", "out-of-order-arrival", "duplicate-events", "missing-entity", "cross-tenant",
          "unavailable-source", "multi-source-burst", "failed-priv-attempt", "benign-noise")
INCIDENT = {"burst-then-priv", "threshold-exact", "window-edge-inclusive", "correlation-edge",
            "correlation-edge-exceeded", "slow-attack", "out-of-order-arrival"}


# --------------------------------------------------------------------------- reference SUT
def _detect(inp: dict, *, order_by_arrival=False, strict_threshold=False, count_duplicates=False,
            join_across_tenants=False, missing_as_negative=False, unavailable_as_evaluated=False) -> dict:
    rules = inp["rules"]
    n_req, win, corr = rules["authFailThreshold"], rules["authFailWindowS"], rules["correlationWindowS"]
    events = list(inp["events"])
    if not count_duplicates:
        seen, uniq = set(), []
        for e in events:
            if e["id"] not in seen:
                seen.add(e["id"])
                uniq.append(e)
        events = uniq
    if not order_by_arrival:
        events.sort(key=lambda e: (e["time"], e["id"]))
    unknown = []
    fails: dict[tuple, list[int]] = {}
    privs: list[tuple] = []
    for e in events:
        relevant = e["action"] == "authenticate" and e["result"] == "failure" or \
            e["action"] == "privilege_change" and e["result"] == "success"
        if not relevant:
            continue
        rule = "SIG-AUTHFAIL" if e["action"] == "authenticate" else "SIG-PRIV"
        if e["entity"] is None:
            if not missing_as_negative:
                unknown.append({"rule": rule, "eventId": e["id"], "reason": "MISSING_ENTITY"})
            continue
        key = ("*" if join_across_tenants else e["tenant"], e["entity"])
        if rule == "SIG-AUTHFAIL":
            fails.setdefault(key, []).append(e["time"])
        else:
            privs.append((key, e["tenant"], e["time"]))
    alerts, fail_alert = [], {}
    for key, times in fails.items():
        lo = 0
        for hi, t in enumerate(times):  # two-pointer sliding window over (assumed) time order
            while t - times[lo] > win:
                lo += 1
            count = hi - lo + 1
            if (count > n_req) if strict_threshold else (count >= n_req):
                fail_alert[key] = t
                break
    tenant_of = {}
    for e in events:
        if e["entity"] is not None:
            tenant_of.setdefault(("*" if join_across_tenants else e["tenant"], e["entity"]), e["tenant"])
    for key, t in fail_alert.items():
        alerts.append({"rule": "SIG-AUTHFAIL", "tenant": tenant_of[key], "entity": key[1], "at": t})
    incidents = {}
    for key, tenant, p in privs:
        alerts.append({"rule": "SIG-PRIV", "tenant": tenant, "entity": key[1], "at": p})
        a = fail_alert.get(key)
        if a is not None and a <= p <= a + corr and (tenant, key[1]) not in incidents:
            incidents[(tenant, key[1])] = p
    coverage = {s: ("EVALUATED" if (st == "AVAILABLE" or unavailable_as_evaluated) else "UNAVAILABLE")
                for s, st in sorted(inp["sources"].items())}
    return {"rulePin": RULE_PIN,
            "alerts": sorted(alerts, key=lambda a: (a["rule"], a["tenant"], a["entity"], a["at"])),
            "incidents": [{"rule": "CORR-AUTH-PRIV", "tenant": t, "entity": en, "at": p}
                          for (t, en), p in sorted(incidents.items())],
            "unknown": sorted(unknown, key=lambda u: (u["rule"], u["eventId"])),
            "sourceCoverage": coverage}


def reference_sut(inp: dict) -> dict:
    return _detect(inp)


def fault_strict_threshold(inp):
    """Wrong: off-by-one, requires more than the threshold."""
    return _detect(inp, strict_threshold=True)


def fault_arrival_order(inp):
    """Wrong: order-dependent, evaluates windows in arrival order instead of event time."""
    return _detect(inp, order_by_arrival=True)


def fault_count_duplicates(inp):
    return _detect(inp, count_duplicates=True)


def fault_cross_tenant_join(inp):
    return _detect(inp, join_across_tenants=True)


def fault_missing_as_negative(inp):
    """Wrong: silently drops events whose entity is unknown (missing context becomes 'no alert')."""
    return _detect(inp, missing_as_negative=True)


def fault_unavailable_as_evaluated(inp):
    """Wrong: an unavailable source is reported as evaluated, i.e. counted as a negative."""
    return _detect(inp, unavailable_as_evaluated=True)


# --------------------------------------------------------------------------- brute-force oracle
def brute_force(inp: dict) -> dict:
    """Independent re-statement of the rule semantics by exhaustive enumeration (self-check only)."""
    r = inp["rules"]
    byid = {}
    for e in inp["events"]:
        byid.setdefault(e["id"], e)
    ev = list(byid.values())
    unknown, alerts, incidents = [], [], []
    for e in ev:
        if e["entity"] is None and ((e["action"], e["result"]) in (("authenticate", "failure"),
                                                                   ("privilege_change", "success"))):
            unknown.append({"rule": "SIG-AUTHFAIL" if e["action"] == "authenticate" else "SIG-PRIV",
                            "eventId": e["id"], "reason": "MISSING_ENTITY"})
    keys = {(e["tenant"], e["entity"]) for e in ev if e["entity"] is not None}
    fa = {}
    for k in keys:
        ft = [e["time"] for e in ev if (e["tenant"], e["entity"]) == k and e["action"] == "authenticate"
              and e["result"] == "failure"]
        cand = [t for t in ft if sum(1 for u in ft if t - r["authFailWindowS"] <= u <= t) >= r["authFailThreshold"]]
        if cand:
            fa[k] = min(cand)
            alerts.append({"rule": "SIG-AUTHFAIL", "tenant": k[0], "entity": k[1], "at": min(cand)})
    for k in keys:
        ps = sorted(e["time"] for e in ev if (e["tenant"], e["entity"]) == k and e["action"] == "privilege_change"
                    and e["result"] == "success")
        alerts += [{"rule": "SIG-PRIV", "tenant": k[0], "entity": k[1], "at": p} for p in ps]
        hit = [p for p in ps if k in fa and fa[k] <= p <= fa[k] + r["correlationWindowS"]]
        if hit:
            incidents.append({"rule": "CORR-AUTH-PRIV", "tenant": k[0], "entity": k[1], "at": min(hit)})
    return {"rulePin": RULE_PIN,
            "alerts": sorted(alerts, key=lambda a: (a["rule"], a["tenant"], a["entity"], a["at"])),
            "incidents": sorted(incidents, key=lambda a: (a["tenant"], a["entity"])),
            "unknown": sorted(unknown, key=lambda u: (u["rule"], u["eventId"])),
            "sourceCoverage": {s: "EVALUATED" if st == "AVAILABLE" else "UNAVAILABLE"
                               for s, st in sorted(inp["sources"].items())}}


# --------------------------------------------------------------------------- generator
class _Builder:
    def __init__(self, rng: random.Random, prefix: str):
        self.rng, self.prefix, self.events, self.n = rng, prefix, [], 0

    def ev(self, t, tenant, entity, action, result, source="auth"):
        e = {"id": f"{self.prefix}-e{self.n:03d}", "time": t, "tenant": tenant, "entity": entity,
             "action": action, "result": result, "source": source}
        self.n += 1
        self.events.append(e)
        return e


def _scenario(rng: random.Random, stratum: str, prefix: str, p: dict) -> tuple[dict, dict, dict]:
    N, W, C = p["authFailThreshold"], p["authFailWindowS"], p["correlationWindowS"]
    b = _Builder(rng, prefix)
    tenant, other = "tenant-a", "tenant-b"
    user = f"user-{rng.randrange(1000):03d}"
    t0 = rng.randrange(600, 1800)
    sources = {"auth": "AVAILABLE", "edr": "AVAILABLE"}
    alerts, incidents, unknown = [], [], []

    def burst(n, span, start=t0, src_cycle=("auth",), ten=tenant, ent=user):
        times = [start] + sorted(start + rng.randrange(1, span) for _ in range(max(0, n - 2))) + \
            ([start + span] if n >= 2 else [])
        for i, t in enumerate(times[:n]):
            b.ev(t, ten, ent, "authenticate", "failure", src_cycle[i % len(src_cycle)])
        return times[:n]

    def priv(t, ten=tenant, ent=user, result="success", src="edr"):
        b.ev(t, ten, ent, "privilege_change", result, src)
        if result == "success" and ent is not None:
            alerts.append({"rule": "SIG-PRIV", "tenant": ten, "entity": ent, "at": t})

    def fail_alert(times):
        alerts.append({"rule": "SIG-AUTHFAIL", "tenant": tenant, "entity": user, "at": times[N - 1]})
        return times[N - 1]

    s = stratum
    if s in ("burst-then-priv", "threshold-exact", "out-of-order-arrival"):
        a = fail_alert(burst(N, rng.randrange(N, W)))
        pt = a + rng.randrange(1, C)
        priv(pt)
        incidents.append({"rule": "CORR-AUTH-PRIV", "tenant": tenant, "entity": user, "at": pt})
    elif s == "burst-only":
        fail_alert(burst(N + rng.randrange(0, 3), rng.randrange(N + 3, W)))
    elif s == "priv-only":
        priv(t0)
    elif s == "threshold-minus-one":
        burst(N - 1, rng.randrange(N, W))
        priv(t0 + W)
    elif s == "window-edge-inclusive":
        a = fail_alert(burst(N, W))  # first and N-th failure exactly W apart
        priv(a + 1)
        incidents.append({"rule": "CORR-AUTH-PRIV", "tenant": tenant, "entity": user, "at": a + 1})
    elif s == "window-edge-exceeded":
        burst(N, W + 1)
    elif s == "correlation-edge":
        a = fail_alert(burst(N, rng.randrange(N, W)))
        priv(a + C)
        incidents.append({"rule": "CORR-AUTH-PRIV", "tenant": tenant, "entity": user, "at": a + C})
    elif s == "correlation-edge-exceeded":
        a = fail_alert(burst(N, rng.randrange(N, W)))
        priv(a + C + 1)  # a genuine (synthetic) incident that the correlation rule misses: disclosed
    elif s == "slow-attack":
        for i in range(N):  # failures spaced beyond the window: rule cannot fire
            b.ev(t0 + i * (W + 1), tenant, user, "authenticate", "failure")
        priv(t0 + N * (W + 1))
    elif s == "duplicate-events":
        burst(N - 1, rng.randrange(N, W))
        b.events.append(dict(b.events[-1]))  # verbatim retransmission of the last failure
    elif s == "missing-entity":
        times = burst(N, rng.randrange(N, W))
        hole = b.events[rng.randrange(len(times))]
        hole["entity"] = None
        unknown.append({"rule": "SIG-AUTHFAIL", "eventId": hole["id"], "reason": "MISSING_ENTITY"})
        b.ev(t0 + 5, tenant, None, "privilege_change", "success", "edr")
        unknown.append({"rule": "SIG-PRIV", "eventId": b.events[-1]["id"], "reason": "MISSING_ENTITY"})
    elif s == "cross-tenant":
        burst(N - 1, rng.randrange(N, W))
        b.ev(t0 + W // 2, other, user, "authenticate", "failure")
        priv(t0 + W, ten=other)
    elif s == "unavailable-source":
        sources["edr"] = "UNAVAILABLE"
        fail_alert(burst(N, rng.randrange(N, W)))
    elif s == "multi-source-burst":
        fail_alert(burst(N, rng.randrange(N, W), src_cycle=("auth", "vpn")))
        sources["vpn"] = "AVAILABLE"
    elif s == "failed-priv-attempt":
        fail_alert(burst(N, rng.randrange(N, W)))
        priv(t0 + W, result="failure")
    elif s == "benign-noise":
        pass
    # unrelated noise: other entities and tenants, sub-threshold failures, successful logins
    for j in range(rng.randrange(3, 8)):
        ten = rng.choice([tenant, other])
        ent = f"noise-{j}"
        for k in range(rng.randrange(0, N - 1)):
            b.ev(rng.randrange(0, 3600) + k * (W + 1) * 4, ten, ent, "authenticate", "failure")
        b.ev(rng.randrange(0, 7200), ten, ent, "authenticate", "success")
    events = list(b.events)
    if s == "out-of-order-arrival":
        events.sort(key=lambda e: (-e["time"], e["id"]))  # newest first: arrival order reversed
    else:
        rng.shuffle(events) if rng.random() < 0.5 else events.sort(key=lambda e: (e["time"], e["id"]))
    end = max(e["time"] for e in events) + 60
    inp = {"rules": {"authFailThreshold": N, "authFailWindowS": W, "correlationWindowS": C, "rulePin": RULE_PIN},
           "events": events, "sources": dict(sorted(sources.items())), "observation": {"start": 0, "end": end}}
    expected = {"rulePin": RULE_PIN,
                "alerts": sorted(alerts, key=lambda a: (a["rule"], a["tenant"], a["entity"], a["at"])),
                "incidents": incidents, "unknown": sorted(unknown, key=lambda u: (u["rule"], u["eventId"])),
                "sourceCoverage": {k: "EVALUATED" if v == "AVAILABLE" else "UNAVAILABLE"
                                   for k, v in sorted(sources.items())}}
    meta = {"incident": s in INCIDENT, "incidentStart": t0, "tenant": tenant, "entity": user,
            "sourceHours": sum(1 for v in sources.values() if v == "AVAILABLE") * end / 3600}
    return inp, expected, meta


class Exp08(Experiment):
    id = "EXP-08"
    harness_scope = ("Detection/correlation measurement machinery over synthetic event streams with a harness-only "
                     "rule pin; thresholds are parameters, not approved values")
    params = {
        "authFailThreshold": ParamSpec(int, 5, 2, 50, "harness parameter; NOT an approved threshold"),
        "authFailWindowS": ParamSpec(int, 300, 30, 86400, "harness parameter; NOT an approved window"),
        "correlationWindowS": ParamSpec(int, 900, 30, 86400, "harness parameter; NOT an approved window"),
        "casesPerScenario": ParamSpec(int, 3, 1, 50, "independent incident blocks per scenario"),
    }
    reference_sut = "veritrace_d01.experiments.exp08:reference_sut"
    faults = {
        "off-by-one-threshold": "veritrace_d01.experiments.exp08:fault_strict_threshold",
        "arrival-order-dependent": "veritrace_d01.experiments.exp08:fault_arrival_order",
        "duplicates-counted": "veritrace_d01.experiments.exp08:fault_count_duplicates",
        "cross-tenant-join": "veritrace_d01.experiments.exp08:fault_cross_tenant_join",
        "missing-context-as-negative": "veritrace_d01.experiments.exp08:fault_missing_as_negative",
        "unavailable-source-as-negative": "veritrace_d01.experiments.exp08:fault_unavailable_as_evaluated",
    }
    oracle_modules: list = []

    def definition(self) -> dict:
        return {
            "independentVariables": ["single-event rules (baseline) versus correlation rule", "scenario category"],
            "dependentVariables": ["incident-level precision and recall", "false positives per source-hour",
                                   "per-category recall", "event-time detection delay", "per-case processing latency"],
            "controlled": [f"rule pin {RULE_PIN}", "tenant scope", "identical event streams for both arms (paired)"],
            "baseline": "canonical: single-event rules; harness: any SIG-* alert counts as an incident prediction",
            "positiveClass": "synthetic incident block (label fixed by scenario construction)",
            "metrics": ["precision", "recall", "FP per source-hour", "per-category recall", "delay p95",
                        "UNKNOWN count", "UNAVAILABLE sources (excluded from negatives)"],
            "failureConditions": ["harness: reference SUT disagrees with sealed expectations",
                                  "formal: preregistered benefit/latency not met (not preregistered yet)"],
            "acceptanceThreshold": "canonical: 'Preregister benefit and latency; disclose failed categories' - no "
                                   "approved numerical threshold exists; none is invented here",
            "scopeLimit": "No canonical rule catalog; harness rules exist only to validate measurement. Synthetic "
                          "labels make precision/recall a property of the construction, not of detection quality.",
            "formalPrerequisites": ["rule catalog and pins (M13-M15, P25)", "authorized LANL/CIC intake (DS rights)",
                                    "CEIB approval", "incident adjudication protocol with human labels",
                                    "preregistered benefit and latency criteria", "independent evaluator (P38)"],
            "openDecisions": ["OD-SOC-1 detection rule catalog absent", "OD-SOC-2 thresholds not approved",
                              "OD-SOC-3 source-hour denominator definition (available sources x observation span "
                              "used here)"],
        }

    def oracle_self_check(self) -> list[dict]:
        checks = []
        p = {"authFailThreshold": 3, "authFailWindowS": 10, "correlationWindowS": 20}
        ev = [{"id": f"h{i}", "time": t, "tenant": "t", "entity": "u", "action": "authenticate",
               "result": "failure", "source": "auth"} for i, t in enumerate([0, 5, 10])]
        ev.append({"id": "hp", "time": 30, "tenant": "t", "entity": "u", "action": "privilege_change",
                   "result": "success", "source": "edr"})
        out = brute_force({"rules": p, "events": ev, "sources": {"auth": "AVAILABLE"}})
        checks.append({"vector": "hand: 3 failures over exactly the window, priv at alert+20",
                       "pass": [a["at"] for a in out["alerts"]] == [10, 30] and out["incidents"][0]["at"] == 30})
        ev2 = [dict(e, time=e["time"] * 2) for e in ev[:3]]
        out = brute_force({"rules": p, "events": ev2, "sources": {}})
        checks.append({"vector": "hand: window exceeded (span 20 > 10)", "pass": out["alerts"] == []})
        ev3 = ev[:2] + [dict(ev[1])]
        out = brute_force({"rules": p, "events": ev3, "sources": {}})
        checks.append({"vector": "hand: repeated id counts once", "pass": out["alerts"] == []})
        # generator truth versus brute-force enumeration, every scenario, two seeds
        gp = {"authFailThreshold": 5, "authFailWindowS": 300, "correlationWindowS": 900}
        for seed in (1, 2):
            rng = random.Random(seed)
            for s in STRATA:
                inp, exp, _ = _scenario(rng, s, f"sc{seed}-{s}", gp)
                bf = brute_force(inp)
                checks.append({"vector": f"generator-truth/{s}/seed{seed}", "pass": bf == exp})
        return checks

    def generate(self, seed: int, params: dict) -> list[Case]:
        rng = random.Random(seed)
        cases = []
        for s in STRATA:
            for i in range(params["casesPerScenario"]):
                cid = f"EXP08-{s}-{i:02d}"
                inp, exp, meta = _scenario(rng, s, cid, params)
                cases.append(Case(cid, inp, exp, s, meta))
        return cases

    def metrics(self, cases, results) -> dict:
        arms = {"singleEventBaseline": [], "correlation": []}
        per_cat: dict[str, dict] = {}
        delays, source_hours, fp_counts = [], 0.0, {"singleEventBaseline": 0, "correlation": 0}
        unknown = unavailable = errors = 0
        for c in cases:
            r = results.get(c.case_id)
            if r is None or not r.ok:
                errors += 1
                continue
            out = r.output
            ent = (c.meta["tenant"], c.meta["entity"])
            base = any((a["tenant"], a["entity"]) == ent for a in out["alerts"])
            corr = [i for i in out["incidents"] if (i["tenant"], i["entity"]) == ent]
            arms["singleEventBaseline"].append((c.meta["incident"], base))
            arms["correlation"].append((c.meta["incident"], bool(corr)))
            source_hours += c.meta["sourceHours"]
            # false-positive alerts: any alert/incident in a non-incident block
            if not c.meta["incident"]:
                fp_counts["singleEventBaseline"] += len(out["alerts"])
                fp_counts["correlation"] += len(out["incidents"])
            if corr and c.meta["incident"]:
                delays.append(corr[0]["at"] - c.meta["incidentStart"])
            unknown += len(out["unknown"])
            unavailable += sum(1 for v in out["sourceCoverage"].values() if v == "UNAVAILABLE")
            pc = per_cat.setdefault(c.stratum, {"incident": c.meta["incident"], "n": 0, "baselineHit": 0,
                                                "correlationHit": 0})
            pc["n"] += 1
            pc["baselineHit"] += base
            pc["correlationHit"] += bool(corr)
        out = {"note": "Synthetic labels fixed by scenario construction; these figures validate the metric "
                       "pipeline and say nothing about product detection quality. No threshold is approved.",
               "rulePin": RULE_PIN, "errorsOrTimeouts": errors, "unknownRecords": unknown,
               "unavailableSourceObservations": unavailable, "sourceHours": round(source_hours, 6)}
        for arm, pairs in arms.items():
            cm = Confusion.from_labels([t for t, _ in pairs], [p for _, p in pairs])
            out[arm] = {"confusion": cm.to_json(), "precision": as_json(cm.precision()),
                        "recall": as_json(cm.recall()),
                        "falsePositiveAlertsPerSourceHour": as_json(ratio(fp_counts[arm], source_hours,
                                                                          "source-hours"))}
        out["perCategory"] = {k: {**v, "disclosure": ("missed by correlation" if v["incident"] and
                                                      v["correlationHit"] < v["n"] else "")}
                              for k, v in sorted(per_cat.items())}
        out["failedCategoriesCorrelation"] = sorted(k for k, v in per_cat.items()
                                                    if v["incident"] and v["correlationHit"] < v["n"])
        out["eventTimeDetectionDelayS"] = summarize(delays) if delays else None
        lat = [results[c.case_id].elapsed_ns / 1e6 for c in cases
               if c.case_id in results and results[c.case_id].ok and results[c.case_id].elapsed_ns]
        out["processingLatencyMs"] = summarize(lat) if lat else None
        return out

    def historical(self) -> list[dict]:
        return [{"package": None, "claim": "No published SOC/SIEM detection evidence exists for VERITRACE",
                 "evidenceLevel": "UNEXECUTED_EXPERIMENT", "rerunHere": False}]
