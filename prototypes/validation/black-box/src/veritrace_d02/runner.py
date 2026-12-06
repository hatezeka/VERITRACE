"""Scenario runner: generate -> guard -> seal -> oracle self-check -> execute targets -> reveal ->
score -> metamorphic -> classify -> result record.

Expected answers are sealed (memory + commitment) during all target executions and revealed only
afterwards. Every case of every target stays in the inventory, including timeouts, target errors,
diagnostic and not-executed cases.
"""
from __future__ import annotations

import hashlib
import platform
import shutil
import sys
import tempfile
import time
from dataclasses import dataclass

from . import __version__
from .adapters import PRODUCT_TARGETS, Limits, Observation, make_adapter
from .catalog import canonical_mapping
from .digests import digest_of
from .generation import GENERATOR_VERSION, Gen
from .protocol import LeakageError, check_request, resolve_refs
from .scenarios.base import CaseDef, Scenario, ScenarioContext
from .sealing import SealedReferences
from .vocab import FAILING_VERDICTS, CaseVerdict, EvidenceLevel, Status, TargetKind, evidence_level_for


@dataclass
class Runtime:
    adapter: object
    doubles: object
    state_dir: str
    case_meta: dict

    def dep_handler(self, service, op, payload):
        if self.doubles is None:
            return {"error": "NO_DEPENDENCY_CONFIGURED"}
        return self.doubles.handler(service, op, payload)

    def restart(self) -> str:
        avail = self.adapter.restart()
        if avail == "AVAILABLE":
            o = self.adapter.begin_case({**self.case_meta, "stateDir": self.state_dir, "resume": True})
            return "AVAILABLE" if o.status == "OK" else "RESTART_FAILED"
        return avail


def execute_case(scenario: Scenario, adapter, cdef: CaseDef, scratch: str, timeout_s: float | None = None) -> tuple[list[dict], dict]:
    case = cdef.case
    state_dir = tempfile.mkdtemp(prefix=f"case-{case.token[:8]}-", dir=scratch)
    doubles = scenario.new_doubles()
    case_meta = {"stateDir": state_dir, "resume": False}
    rt = Runtime(adapter, doubles, state_dir, {k: v for k, v in case_meta.items() if k not in ("stateDir", "resume")})
    obs: list[dict] = []
    begin = adapter.begin_case(case_meta)
    halted = begin.status != "OK"
    halt_reason = begin.error
    for i, step in enumerate(case.steps):
        base = {"kind": step.kind, "step": i, "op": step.op}
        if halted:
            obs.append({**base, "status": "NOT_EXECUTED", "error": f"case halted: {halt_reason}"})
            continue
        if step.kind == "env":
            try:
                result = scenario.apply_env(step, rt)
                obs.append({**base, "status": "OK", "result": result})
                if result.get("restarted") not in (None, "AVAILABLE"):
                    halted, halt_reason = True, "restart failed"
            except Exception as exc:  # noqa: BLE001
                obs.append({**base, "status": "EVALUATOR_ERROR", "error": f"{type(exc).__name__}: {exc}"})
                halted, halt_reason = True, "environment action failed"
            continue
        payload = resolve_refs(step.payload, obs)
        meta = payload.pop("__meta__", {}) if isinstance(payload, dict) else {}
        req = {"scenario": scenario.ID, "case": case.token, "step": i, "op": step.op, "payload": payload, "meta": meta}
        try:
            check_request(req, case.sentinels)
        except LeakageError as exc:
            obs.append({**base, "status": "LEAK_BLOCKED", "error": str(exc)})
            halted, halt_reason = True, "leak guard"
            continue
        o: Observation = adapter.request(req, rt.dep_handler, timeout_s)
        rec = {**base, **o.to_dict(), "durationMs": round(o.duration_ms, 3),
               "depCallLog": [{"service": c["service"], "op": c["op"]} for c in o.dep_calls]}
        obs.append(rec)
        if o.status != "OK":
            halted, halt_reason = True, o.status
    extra = {"doubles": doubles.export() if doubles else None}
    shutil.rmtree(state_dir, ignore_errors=True)
    return obs, extra


def _counts(case_results: list[dict]) -> dict:
    c = {v.value: 0 for v in CaseVerdict}
    for r in case_results:
        c[r["verdict"]] += 1
    scored = sum(1 for r in case_results if r["verdict"] not in (CaseVerdict.CASE_DIAGNOSTIC, CaseVerdict.CASE_NOT_EXECUTED))
    return {"total": len(case_results), "scored": scored, **c}


def classify_target(case_results: list[dict], available: bool) -> Status:
    if not available:
        return Status.TARGET_UNAVAILABLE
    verdicts = [r["verdict"] for r in case_results]
    if any(v == CaseVerdict.CASE_EVALUATOR_ERROR for v in verdicts):
        return Status.INVALID_EVALUATION
    if any(v in FAILING_VERDICTS for v in verdicts):
        return Status.FAIL
    scored = [v for v in verdicts if v == CaseVerdict.CASE_PASS]
    if not scored:
        return Status.NOT_EXECUTED
    if any(v == CaseVerdict.CASE_NOT_EXECUTED for v in verdicts):
        return Status.PARTIAL
    return Status.PASS


def _strip_obs(obs: list[dict]) -> list[dict]:
    keep = ("kind", "step", "op", "status", "error", "outputDigest", "response", "result", "depCalls", "depCallLog")
    return [{k: o.get(k) for k in keep if k in o} for o in obs]


DURATION_LIMIT = "scenario duration limit reached before this case started"


def not_executed_run(cdef: CaseDef, reason: str) -> tuple[CaseDef, list[dict], dict]:
    obs = [{"kind": s.kind, "step": i, "op": s.op, "status": "NOT_EXECUTED", "error": reason}
           for i, s in enumerate(cdef.case.steps)]
    return cdef, obs, {"notExecuted": reason}


def run_target(scenario: Scenario, spec, cases: list[CaseDef], limits: Limits, scratch: str,
               observations_out: dict | None = None, deadline: float | None = None) -> dict:
    adapter = make_adapter(spec, limits)
    t0 = time.monotonic()
    avail = adapter.open()
    runs: list[tuple[CaseDef, list[dict], dict]] = []
    if avail == "AVAILABLE":
        for cdef in cases:
            if deadline is not None and time.monotonic() >= deadline:
                runs.append(not_executed_run(cdef, DURATION_LIMIT))
                continue
            c0 = time.monotonic()
            obs, extra = execute_case(scenario, adapter, cdef, scratch)
            extra["caseDurationMs"] = round((time.monotonic() - c0) * 1000, 3)
            runs.append((cdef, obs, extra))
    adapter.close()
    return {"spec": spec, "adapter": adapter.describe(), "available": avail == "AVAILABLE", "runs": runs,
            "durationS": round(time.monotonic() - t0, 3), "peakRssKb": getattr(adapter, "peak_rss_kb", None),
            "restarts": getattr(adapter, "restarts", 0)}


def score_target(scenario: Scenario, raw: dict, sealed: SealedReferences, *, keep_responses: bool) -> dict:
    spec = raw["spec"]
    case_results = []
    for cdef, obs, extra in raw["runs"]:
        ref = sealed.get(cdef.case.token)
        if extra.get("notExecuted"):
            verdict, reasons = CaseVerdict.CASE_NOT_EXECUTED, [extra["notExecuted"]]
        else:
            verdict, reasons = scenario.evaluate(cdef, ref, obs, extra)
        rec = {"case": cdef.case.token, "category": ref.get("category"), "scored": cdef.scored,
               "verdict": verdict.value, "reasons": reasons,
               "inputDigest": digest_of(cdef.case.public()), "referenceDigest": sealed.per_case_digest(cdef.case.token),
               "outputDigest": digest_of([o.get("outputDigest") for o in obs]),
               "steps": _strip_obs(obs) if keep_responses else [
                   {k: o.get(k) for k in ("step", "op", "status", "outputDigest")} for o in obs]}
        # section 32: execution duration and per-step exit status (outside resultDigest)
        rec["execution"] = {"durationMs": extra.get("caseDurationMs"),
                            "stepStatuses": [o.get("status") for o in obs]}
        if extra.get("doubles"):
            rec["dependencyObservations"] = extra["doubles"]
        if extra.get("measurements"):
            rec["measurements"] = extra["measurements"]  # timing/resource samples; excluded from resultDigest
        if extra.get("install"):
            rec["installation"] = extra["install"]
        case_results.append(rec)
    status = classify_target(case_results, raw["available"])
    out = {"target": spec.describe(), "adapter": raw["adapter"], "evidenceLevel": evidence_level_for(spec.kind).value,
           "status": status.value, "counts": _counts(case_results), "cases": case_results,
           "resources": {"durationS": raw["durationS"], "peakRssKb": raw["peakRssKb"], "restarts": raw["restarts"]}}
    if spec.kind is TargetKind.CONTROLLED_FAULT:
        failing = [r for r in case_results if r["verdict"] in FAILING_VERDICTS]
        out["detected"] = bool(failing) and status is Status.FAIL
        out["detectingCases"] = [r["case"] for r in failing]
    return out


def run_scenario(scenario: Scenario, *, seed: str, variants: int = 2, config: dict | None = None,
                 limits: Limits | None = None, keep_responses: bool = False, only_targets: list[str] | None = None,
                 only_cases: list[str] | None = None, include_reference_engines: bool = True) -> dict:
    config = config or {}
    limits = limits or Limits()
    ctx = ScenarioContext(seed=seed, variants=variants, config=config)
    gen = Gen(seed, scenario.ID)
    t0 = time.monotonic()
    cases = scenario.generate(gen, ctx)
    if len(cases) > limits.max_cases_per_scenario:
        raise InvalidEvaluation(f"{scenario.ID}: generated {len(cases)} cases, bound is {limits.max_cases_per_scenario}")
    deadline = t0 + limits.scenario_timeout_s
    if only_cases:
        cases = [c for c in cases if c.case.token in set(only_cases)]
    tokens = [c.case.token for c in cases]
    if len(set(tokens)) != len(tokens):
        raise RuntimeError("duplicate case tokens")
    # guard every public step before anything is executed
    guard_failures = []
    for c in cases:
        for i, s in enumerate(c.case.steps):
            if s.kind == "request":
                try:
                    check_request({"scenario": scenario.ID, "case": c.case.token, "step": i, "op": s.op,
                                   "payload": s.payload, "meta": {}}, c.case.sentinels)
                except LeakageError as exc:
                    guard_failures.append({"case": c.case.token, "step": i, "error": str(exc)})
    salt_key = hashlib.sha256(f"{GENERATOR_VERSION}|{seed}|salt".encode()).digest()
    sealed = SealedReferences({c.case.token: c.reference for c in cases}, salt_key)
    selfcheck = scenario.oracle_selfcheck()
    scratch = tempfile.mkdtemp(prefix=f"d02-{scenario.ID}-")
    try:
        specs = scenario.targets()
        if only_targets:
            specs = [s for s in specs if s.target_id in set(only_targets)]
        raw_runs = []
        if scenario.CUSTOM_EXECUTION:
            # custom drivers carry their own start/stop/request timeouts; the scenario deadline is checked per target
            raw_runs = []
            for spec in specs:
                if time.monotonic() >= deadline:
                    raw_runs.append({"spec": spec, "adapter": {"adapter": "custom", "skipped": DURATION_LIMIT},
                                     "available": True, "runs": [not_executed_run(c, DURATION_LIMIT) for c in cases],
                                     "durationS": 0.0, "peakRssKb": None, "restarts": 0})
                else:
                    raw_runs.append(scenario.custom_run(spec, cases, limits, scratch, ctx))
        else:
            raw_runs = [run_target(scenario, spec, cases, limits, scratch, deadline=deadline) for spec in specs]
        ref_raw = []
        if include_reference_engines and not only_targets:
            for spec, subset in scenario.reference_engine_targets(config):
                sel = [c for c in cases if subset(c)]
                ref_raw.append((spec, run_target(scenario, spec, sel, limits, scratch) if spec.extra_path else
                                {"spec": spec, "adapter": {"adapter": "none"}, "available": False, "runs": [],
                                 "durationS": 0, "peakRssKb": None, "restarts": 0}))
        product_raw = [] if only_targets else [run_target(scenario, spec, cases, limits, scratch) for spec in PRODUCT_TARGETS]
    finally:
        shutil.rmtree(scratch, ignore_errors=True)

    sealed.open(executions_complete=True)
    target_results = [score_target(scenario, r, sealed, keep_responses=keep_responses) for r in raw_runs]
    correct = next((t for t in target_results if t["target"]["kind"] == TargetKind.CONTROLLED_CORRECT.value), None)
    faults = [t for t in target_results if t["target"]["kind"] == TargetKind.CONTROLLED_FAULT.value]

    correct_obs = {}
    for r in raw_runs:
        if r["spec"].kind is TargetKind.CONTROLLED_CORRECT:
            correct_obs = {cdef.case.token: obs for cdef, obs, _ in r["runs"]}
    try:
        metamorphic = scenario.metamorphic(cases, correct_obs) if correct_obs else []
    except Exception as exc:  # noqa: BLE001
        metamorphic = [{"name": "metamorphic-evaluation", "ok": False, "detail": f"evaluator exception {exc!r}"}]

    reference_results = []
    for spec, raw in ref_raw:
        if not raw["available"]:
            reference_results.append({"target": spec.describe(), "status": Status.BLOCKED.value,
                                      "reason": spec.unavailable_reason or "reference engine extraction unavailable"})
            continue
        agree, disagree, rows = 0, 0, []
        for cdef, obs, _ in raw["runs"]:
            outcome, notes = scenario.check_reference(cdef.case, sealed.get(cdef.case.token), obs)
            rows.append({"case": cdef.case.token, "category": sealed.get(cdef.case.token).get("category"),
                         "comparison": outcome, "notes": notes})
            agree += outcome == "AGREE"
            disagree += outcome == "DISAGREE"
        reference_results.append({"target": spec.describe(), "evidenceLevel": EvidenceLevel.REFERENCE_ENGINE_EXECUTION.value,
                                  "agree": agree, "disagree": disagree, "compared": agree + disagree,
                                  "notComparable": len(rows) - agree - disagree, "cases": rows})

    product_results = [{"target": r["spec"].describe(), "status": Status.TARGET_UNAVAILABLE.value,
                        "casesExecuted": 0, "casesInInventory": len(cases),
                        "reason": r["spec"].unavailable_reason} for r in product_raw]

    selfcheck_ok = all(s["ok"] for s in selfcheck) and bool(selfcheck)
    meta_ok = all(m["ok"] for m in metamorphic)
    correct_ok = correct is not None and correct["status"] == Status.PASS.value
    survivors = [f["target"]["target_id"] for f in faults if not f.get("detected")]
    problems = []
    if guard_failures:
        problems.append("leakage guard rejected generated requests")
    if not selfcheck_ok:
        problems.append("oracle self-check failed or absent")
    if not correct_ok:
        problems.append(f"controlled correct target status {correct and correct['status']}")
    if survivors:
        problems.append(f"surviving incorrect targets: {survivors}")
    if not faults and not only_targets:
        problems.append("no negative controls")
    if not meta_ok:
        problems.append("metamorphic relation violated")
    harness = Status.PASS if not problems else Status.FAIL
    if only_targets or only_cases:
        harness = Status.NOT_VERIFIED  # partial replay never produces a harness verdict

    cases_public = [c.case.public() for c in cases]
    result = {
        "schema": "veritrace-d02-scenario-result/1",
        "scenario": scenario.ID,
        "canonicalMapping": canonical_mapping(scenario.ID),
        "contract": scenario.CONTRACT,
        "evaluator": {"name": "veritrace-d02", "version": __version__, "generatorVersion": GENERATOR_VERSION,
                      "python": platform.python_version(), "implementation": sys.implementation.name},
        "seedDisclosure": {"seed": seed, "class": "PUBLIC_DEVELOPMENT_SEED"} if not config.get("privateSeed") else
                          {"seedSha256": hashlib.sha256(seed.encode()).hexdigest(), "class": "EVALUATOR_PRIVATE"},
        "variantsPerCategory": variants,
        "inventory": {"cases": len(cases), "scoredCases": sum(1 for c in cases if c.scored),
                      "diagnosticCases": sum(1 for c in cases if not c.scored),
                      "categories": sorted({c.reference.get("category") for c in cases})},
        "inputDigest": digest_of(cases_public),
        "referenceDigest": sealed.reference_digest,
        "referenceCommitment": sealed.commitment,
        "referenceSalt": sealed.salt_hex(),
        "leakageGuard": {"requestsChecked": sum(1 for c in cases for s in c.case.steps if s.kind == "request"),
                         "failures": guard_failures},
        "oracleSelfCheck": selfcheck,
        "targets": target_results,
        "referenceEngineChecks": reference_results,
        "productTargets": product_results,
        "metamorphic": metamorphic,
        "mocks": scenario.MOCKS,
        "historicalEvidence": scenario.HISTORICAL,
        "scopeLimits": scenario.SCOPE_LIMITS,
        "harnessStatus": harness.value,
        "harnessProblems": problems,
        "survivingIncorrectTargets": survivors,
        "formalStatus": Status.BLOCKED.value,
        "formalPrerequisites": scenario.FORMAL_PREREQUISITES,
        "durationS": round(time.monotonic() - t0, 3),
    }
    result["resultDigest"] = result_digest(result)
    return result


class InvalidEvaluation(RuntimeError):
    """The evaluation itself is invalid (for example an inventory beyond the configured bound)."""


def result_digest(result: dict) -> str:
    """Digest over the reproducible parts of a result (excludes timings and resource samples)."""
    body = {
        "scenario": result["scenario"], "inputDigest": result["inputDigest"], "referenceDigest": result["referenceDigest"],
        "referenceCommitment": result["referenceCommitment"],
        "selfcheck": [(s["name"], s["ok"]) for s in result["oracleSelfCheck"]],
        "targets": [(t["target"]["target_id"], t["status"],
                     [(c["case"], c["verdict"], c["outputDigest"]) for c in t["cases"]]) for t in result["targets"]],
        "reference": [(r["target"]["target_id"], r.get("agree"), r.get("disagree")) for r in result["referenceEngineChecks"]],
        "metamorphic": [(m["name"], m["ok"]) for m in result["metamorphic"]],
        "harnessStatus": result["harnessStatus"], "formalStatus": result["formalStatus"],
    }
    return digest_of(body)
