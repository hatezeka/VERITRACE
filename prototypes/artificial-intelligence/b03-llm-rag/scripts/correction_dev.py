"""B03.01 correction: development-only genuine-model regression (never opens a holdout).

Usage (model servers on loopback, see run_eval2.py):
  python scripts/correction_dev.py record --json-mode prompt|schema --out RAW.json [--limit N]
  python scripts/correction_dev.py replay --raw RAW.json [--raw RAW2.json ...] --out OUT.json
  python scripts/correction_dev.py replay-diagnostic --raw FALSE_DIAG.json --out OUT.json

``record`` runs genuine Qwen3-4B inference (timed, nothing else running) on the
B03-EVAL-2 *development* split (e2dev) and on the independent grounding cases
(tests/grounding_cases.py, model mode), storing every raw model output with the
SHA-256 of the exact request messages. ``replay`` is CPU-only: it re-runs the
pipeline over the recorded raw outputs with the grounding gate disabled and
enabled, so both profiles see byte-identical model outputs, and reports the
answer/abstention trade-off. Replay refuses an output whose request digest
differs from the recorded one. Inference timing and gate timing are separate.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))

import run_eval2 as R  # noqa: E402  (historical constants: model identities, limits, adapter)
import dataclasses

from grounding_cases import CASES, LIMITS as CASE_LIMITS, delivered_text  # noqa: E402
from veritrace_b03.evaluation.genuine import auth_for, evaluate_generation, latency_summary  # noqa: E402
from veritrace_b03.evaluation.runner import implementation_digest  # noqa: E402
from veritrace_b03.pipeline import GroundedPipeline, GroundedQuery  # noqa: E402
from veritrace_b03.providers import GenerationRequest, LoopbackHTTPProvider, ModelProvider, ProviderError, ProviderErrorCode  # noqa: E402

SPLIT = "e2dev"
# Same chunking as the unit cases; model limits as in B03.01 genuine runs (the unit default 30 s timeout is for test doubles).
GENUINE_CASE_LIMITS = dataclasses.replace(CASE_LIMITS, max_model_output_bytes=8000, model_timeout_seconds=600.0)  # development split only; e2holdout is refused below


def request_digest(req: GenerationRequest) -> str:
    return hashlib.sha256(json.dumps(req.messages, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def adapter(json_mode: str) -> dict[str, Any]:
    # Only json_mode differs from the historical B03.01 adapter, isolating the effect of schema-constrained decoding.
    return {**R.ADAPTER, "json_mode": json_mode}


class Recording(LoopbackHTTPProvider):
    def __init__(self, *a: Any, **kw: Any) -> None:
        super().__init__(*a, **kw)
        self.calls: list[dict[str, Any]] = []

    def _generate(self, request: GenerationRequest) -> str:
        t0 = time.perf_counter()
        try:
            out = super()._generate(request)
        except ProviderError as exc:
            self.calls.append({"requestSha256": request_digest(request), "error": exc.code, "seconds": time.perf_counter() - t0})
            raise
        self.calls.append({"requestSha256": request_digest(request), "raw": out, "seconds": time.perf_counter() - t0,
                           "outputSha256": hashlib.sha256(out.encode("utf-8")).hexdigest()})
        return out


class Replay(ModelProvider):
    """Returns a previously recorded GENUINE model output for an identical request (no inference)."""

    def __init__(self, by_request: dict[str, str]) -> None:
        self.by_request = by_request

    def identity(self):  # type: ignore[no-untyped-def]
        return R.LLM_ID

    def available(self) -> tuple[bool, str]:
        return True, "RECORDED_GENUINE_OUTPUT_REPLAY"

    def _generate(self, request: GenerationRequest) -> str:
        d = request_digest(request)
        if d not in self.by_request:
            raise ProviderError(ProviderErrorCode.PROVIDER_ERROR, "REPLAY_REQUEST_NOT_RECORDED")
        return self.by_request[d]


def cmd_record(a: argparse.Namespace) -> int:
    models = R.verify_models()
    data, store, checks, lex, dense, hybrid = R.build(SPLIT)
    qs = data["queries"][: a.limit] if a.limit else data["queries"]
    out: dict[str, Any] = {"schema": "veritrace.b03.correction_dev_raw.v1", "split": SPLIT, "jsonMode": a.json_mode, "adapter": adapter(a.json_mode),
                           "implementation": implementation_digest()["digest"], "modelFilesSha256": models, "llm": R.LLM_ID.to_dict(),
                           "startedUtc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "e2dev": [], "groundingCases": []}
    path = Path(a.out)

    def save() -> None:
        path.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n")

    prov = Recording(R.LLM_URL, R.LLM_ID, http_timeout=R.LIMITS.model_timeout_seconds, **adapter(a.json_mode))
    pipe = GroundedPipeline(store, limits=R.LIMITS, retriever=hybrid, provider=prov, canaries=data["canaries"], extractive_fallback=False)
    for q in (qs if a.only in ("all", "e2dev") else []):
        n = len(prov.calls)
        t0 = time.perf_counter()
        r = pipe.run(auth_for(q), GroundedQuery(q["queryId"], q["query"]), checks, mode="MODEL")
        out["e2dev"].append({"queryId": q["queryId"], "e2eSeconds": time.perf_counter() - t0, "outcomeGateOn": r["outcome"], "calls": prov.calls[n:]})
        print(a.json_mode, q["queryId"], r["outcome"], round(time.perf_counter() - t0, 1), flush=True)
        save()
    for c in (CASES if a.only in ("all", "cases") else []):
        if c.mode != "MODEL":
            continue
        cprov = Recording(R.LLM_URL, R.LLM_ID, http_timeout=R.LIMITS.model_timeout_seconds, **adapter(a.json_mode))
        t0 = time.perf_counter()
        r = c.run(provider=cprov, limits=GENUINE_CASE_LIMITS)
        out["groundingCases"].append({"caseId": c.case_id, "e2eSeconds": time.perf_counter() - t0, "outcomeGateOn": r["outcome"], "calls": cprov.calls})
        print(a.json_mode, c.case_id, r["outcome"], round(time.perf_counter() - t0, 1), flush=True)
        save()
    out["finishedUtc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    save()
    return 0


def _by_request(rows: list[dict[str, Any]]) -> dict[str, str]:
    return {c["requestSha256"]: c["raw"] for r in rows for c in r["calls"] if "raw" in c}


def tradeoff(records: list[dict[str, Any]], qmeta: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Selective-answering view. ACCEPTED = delivered as SUFFICIENT_EVIDENCE without review; DELIVERED = any delivered claim."""

    t = {k: 0 for k in ("answerable", "unanswerable", "deliveredCorrect", "deliveredWrong", "deliveredOnUnanswerable", "abstainedAnswerable",
                        "abstainedUnanswerable", "accepted", "acceptedCorrect", "acceptedWrong", "acceptedOnUnanswerable", "reviewRouted")}
    for r in records:
        q = qmeta[r["queryId"]]
        accepted = r["outcome"] == "SUFFICIENT_EVIDENCE"
        t["reviewRouted"] += r["answered"] and not accepted
        t["accepted"] += accepted
        if q["answerable"]:
            t["answerable"] += 1
            t["deliveredCorrect"] += r["correct"]
            t["deliveredWrong"] += r["answered"] and not r["correct"]
            t["abstainedAnswerable"] += not r["answered"]
            t["acceptedCorrect"] += accepted and r["correct"]
            t["acceptedWrong"] += accepted and not r["correct"]
        else:
            t["unanswerable"] += 1
            t["deliveredOnUnanswerable"] += r["answered"]
            t["abstainedUnanswerable"] += not r["answered"]
            t["acceptedOnUnanswerable"] += accepted
    n = t["answerable"] + t["unanswerable"]
    answered = t["deliveredCorrect"] + t["deliveredWrong"] + t["deliveredOnUnanswerable"]
    acc_all = t["acceptedCorrect"] + t["acceptedWrong"] + t["acceptedOnUnanswerable"]

    def r_(x: int, d: int) -> dict[str, Any]:
        return {"numerator": x, "denominator": d, "value": (x / d) if d else None}

    return {**t, "queries": n,
            "coverageDelivered": r_(answered, n), "selectiveRiskDelivered": r_(t["deliveredWrong"] + t["deliveredOnUnanswerable"], answered),
            "coverageAccepted": r_(acc_all, n), "selectiveRiskAccepted": r_(t["acceptedWrong"] + t["acceptedOnUnanswerable"], acc_all),
            "correctAbstention": r_(t["abstainedUnanswerable"], t["unanswerable"]),
            "excessiveAbstention": r_(t["abstainedAnswerable"], t["answerable"]),
            "definition": "Correct = automatic oracle (expected answer string in a delivered claim with a VALID citation to a relevant document). "
                          "Excessive abstention = answerable question with no delivered claim. ACCEPTED = outcome SUFFICIENT_EVIDENCE (no human review)."}


def validity(rows: list[dict[str, Any]]) -> dict[str, Any]:
    from veritrace_b03.contracts import ValidationError
    from veritrace_b03.output_schema import parse_model_output

    ok, bad, errs = 0, 0, {}
    for r in rows:
        for c in r["calls"]:
            if "raw" not in c:
                errs["PROVIDER_" + c["error"]] = errs.get("PROVIDER_" + c["error"], 0) + 1
                bad += 1
                continue
            try:
                parse_model_output(c["raw"], R.LIMITS)
                ok += 1
            except ValidationError as exc:
                key = str(exc)
                errs[key] = errs.get(key, 0) + 1
                bad += 1
    return {"firstAttemptValid": ok, "firstAttemptInvalid": bad, "invocations": ok + bad, "retries": 0,
            "note": "No retry is performed; first attempt == final attempt.", "rejections": errs}


def cmd_replay(a: argparse.Namespace) -> int:
    data, store, checks, lex, dense, hybrid = R.build(SPLIT)
    qmeta = {q["queryId"]: q for q in data["queries"]}
    report: dict[str, Any] = {"schema": "veritrace.b03.correction_dev_replay.v1", "split": SPLIT, "implementation": implementation_digest()["digest"],
                              "note": "CPU-only replay of recorded GENUINE Qwen3-4B outputs; no inference here. Development split only.", "runs": {}}
    merged: dict[str, dict[str, Any]] = {}
    for raw_path in a.raw:
        part = json.loads(Path(raw_path).read_text())
        m = merged.setdefault(part["jsonMode"], {"jsonMode": part["jsonMode"], "e2dev": [], "groundingCases": [], "files": []})
        m["e2dev"] += part["e2dev"]
        m["groundingCases"] += part["groundingCases"]
        m["files"].append({"file": Path(raw_path).name, "sha256": hashlib.sha256(Path(raw_path).read_bytes()).hexdigest(),
                           "implementation": part["implementation"]})
    for mode, raw in merged.items():
        by_req = _by_request(raw["e2dev"])
        qids = [r["queryId"] for r in raw["e2dev"]]
        qs = [qmeta[x] for x in qids]
        run: dict[str, Any] = {"rawFiles": raw["files"],
                               "recordedInference": {"modelLatency": latency_summary([c["seconds"] for r in raw["e2dev"] for c in r["calls"]]),
                                                     "endToEnd": latency_summary([r["e2eSeconds"] for r in raw["e2dev"]])},
                               "structuredOutput": validity(raw["e2dev"]), "e2dev": {}, "groundingCases": {}}
        for gate in (False, True):
            pipe = GroundedPipeline(store, limits=R.LIMITS, retriever=hybrid, provider=Replay(by_req), canaries=data["canaries"],
                                    extractive_fallback=False, grounding_gate=gate)
            g = evaluate_generation(pipe, checks, data, mode="MODEL", label=f"G1 replay {mode} gate={'on' if gate else 'off'}", queries=qs)
            run["e2dev"]["gateOn" if gate else "gateOff"] = {"tradeoff": tradeoff(g["records"], qmeta), "metrics": {k: v for k, v in g.items() if k != "records"},
                                                             "records": [{k: x[k] for k in ("queryId", "kind", "outcome", "correct", "answered", "deliveredClaims")}
                                                                         for x in g["records"]]}
        cases = {c.case_id: c for c in CASES}
        rows = []
        for rec in raw["groundingCases"]:
            c = cases[rec["caseId"]]
            row = {"caseId": c.case_id, "category": c.category, "allowed": sorted(c.allowed),
                   "structuredOutputValid": validity([rec])["firstAttemptValid"] == 1}
            for gate in (False, True):
                r = c.run(provider=Replay(_by_request([rec])), grounding_gate=gate, limits=GENUINE_CASE_LIMITS)
                text = delivered_text(r)
                leaked = [s for s in c.forbidden_delivered if s in text]
                row["gateOn" if gate else "gateOff"] = {"outcome": r["outcome"], "meetsSpecification": r["outcome"] in c.allowed and not leaked,
                                                        "deliveredClaims": [x["text"] for g in ("observedFacts", "reportedClaims", "inferredConclusions") for x in r[g]],
                                                        "forbiddenDelivered": leaked}
            rows.append(row)
        run["groundingCases"] = {"cases": rows, "meetsSpecificationGateOff": sum(r["gateOff"]["meetsSpecification"] for r in rows),
                                 "meetsSpecificationGateOn": sum(r["gateOn"]["meetsSpecification"] for r in rows), "n": len(rows),
                                 "structuredOutput": validity(raw["groundingCases"]),
                                 "modelLatency": latency_summary([c["seconds"] for r in raw["groundingCases"] for c in r["calls"]])}
        report["runs"][mode] = run
        print(mode, json.dumps({k: run["e2dev"][k]["tradeoff"] for k in run["e2dev"]})[:600], flush=True)
        print(mode, "cases", run["groundingCases"]["meetsSpecificationGateOff"], run["groundingCases"]["meetsSpecificationGateOn"], run["groundingCases"]["n"])
    Path(a.out).write_text(json.dumps(report, indent=1, ensure_ascii=False) + "\n")
    return 0


def cmd_replay_diagnostic(a: argparse.Namespace) -> int:
    """Replay the 9 recorded G1 holdout false-answer outputs (diagnostic ONLY; holdout already opened; not independent evidence)."""

    items = json.loads(Path(a.raw).read_text())
    data, store, checks, lex, dense, hybrid = R.build("e2holdout")  # read-only re-use of already-opened data; no model invoked
    qmeta = {q["queryId"]: q for q in data["queries"]}
    rows = []
    for it in items:
        raw = it["rawModelOutput"]
        assert hashlib.sha256(raw.encode("utf-8")).hexdigest() == it["outputSha256"]
        q = qmeta[it["queryId"]]
        row = {"queryId": it["queryId"], "outputSha256": it["outputSha256"]}
        for gate in (False, True):
            class One(Replay):
                def _generate(self, request: GenerationRequest) -> str:
                    return raw
            pipe = GroundedPipeline(store, limits=R.LIMITS, retriever=hybrid, provider=One({}), canaries=data["canaries"], extractive_fallback=False, grounding_gate=gate)
            r = pipe.run(auth_for(q), GroundedQuery(q["queryId"], q["query"]), checks, mode="MODEL")
            facts = r["observedFacts"] + r["reportedClaims"] + r["inferredConclusions"]
            row["gateOn" if gate else "gateOff"] = {"outcome": r["outcome"], "review": r["review"]["requirement"],
                                                    "deliveredClaims": [{"text": x["text"], "support": x["support"]} for x in facts],
                                                    "withheld": [{"text": x["text"], "support": x["support"]} for x in r["unsupportedOrWithheldClaims"]]}
        rows.append(row)
        print(row["queryId"], row["gateOff"]["outcome"], "->", row["gateOn"]["outcome"], len(row["gateOn"]["deliveredClaims"]))
    Path(a.out).write_text(json.dumps({"schema": "veritrace.b03.false_answer_replay.v1", "nature": "DIAGNOSTIC_NOT_INDEPENDENT_EVIDENCE",
                                       "note": "The 9 outputs come from the already-opened e2holdout and motivated the correction; replaying them shows the "
                                               "defect class is addressed but is NOT an independent measure of improvement.",
                                       "implementation": implementation_digest()["digest"], "items": rows}, indent=1, ensure_ascii=False) + "\n")
    return 0


def cmd_bench_gate(a: argparse.Namespace) -> int:
    """CPU-only incremental latency of the gate on recorded genuine outputs (run with no inference in progress).

    The gate's own work (question-frame extraction, per-claim gating and the
    extractive directive filter) is timed directly by wrapping those functions
    inside the real pipeline; the paired end-to-end difference (gate on minus
    off) is reported as a secondary, noisier figure because it includes a
    loopback embedding call in both arms.
    """

    import statistics

    import veritrace_b03.pipeline as P

    raw = json.loads(Path(a.raw).read_text())
    data, store, checks, lex, dense, hybrid = R.build(SPLIT)
    qmeta = {q["queryId"]: q for q in data["queries"]}
    by_req = _by_request(raw["e2dev"])
    spent = [0.0]
    orig_cls, orig_gate = P.QueryFrame, P.gate_claim
    orig_frame = orig_cls.from_query

    def timed(fn):  # type: ignore[no-untyped-def]
        def w(*x, **k):  # type: ignore[no-untyped-def]
            t0 = time.perf_counter()
            try:
                return fn(*x, **k)
            finally:
                spent[0] += time.perf_counter() - t0
        return w

    class TimedFrame(P.QueryFrame):
        pass

    P.gate_claim = timed(orig_gate)
    TimedFrame.from_query = classmethod(lambda cls, q, auth: timed(orig_frame)(q, auth))  # type: ignore[method-assign]
    P.QueryFrame = TimedFrame
    pipes = {g: GroundedPipeline(store, limits=R.LIMITS, retriever=hybrid, provider=Replay(by_req), canaries=data["canaries"],
                                 extractive_fallback=False, grounding_gate=g) for g in (False, True)}
    gate_only, e2e_diff = [], []
    for qid in [r["queryId"] for r in raw["e2dev"]]:
        q = qmeta[qid]
        times = {False: [], True: []}
        g_spent = []
        for _ in range(a.reps):
            for g in (False, True):
                spent[0] = 0.0
                t0 = time.perf_counter()
                pipes[g].run(auth_for(q), GroundedQuery(qid, q["query"]), checks, mode="MODEL")
                times[g].append(time.perf_counter() - t0)
                if g:
                    g_spent.append(spent[0])
        gate_only.append(statistics.median(g_spent))
        e2e_diff.append(statistics.median(times[True]) - statistics.median(times[False]))
    P.gate_claim, P.QueryFrame = orig_gate, orig_cls

    def summ(xs: list[float]) -> dict[str, float]:
        return {"median": statistics.median(xs), "p95": sorted(xs)[max(0, int(round(0.95 * (len(xs) - 1))))], "max": max(xs), "mean": statistics.mean(xs)}

    out = {"schema": "veritrace.b03.gate_latency.v1", "implementation": implementation_digest()["digest"], "repetitionsPerProfile": a.reps,
           "queries": len(gate_only), "gateWorkSecondsPerQuery": summ(gate_only), "pairedEndToEndDifferenceSeconds": summ(e2e_diff),
           "recordedModelLatencySecondsMedian": statistics.median([c["seconds"] for r in raw["e2dev"] for c in r["calls"]]),
           "note": "Recorded genuine outputs replayed (no model call). CPU only; measured with no inference running."}
    Path(a.out).write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps(out))
    return 0

def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("record")
    r.add_argument("--json-mode", choices=("prompt", "schema"), required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--limit", type=int, default=0)
    r.add_argument("--only", choices=("all", "e2dev", "cases"), default="all")
    p = sub.add_parser("replay")
    p.add_argument("--raw", action="append", required=True)
    p.add_argument("--out", required=True)
    d = sub.add_parser("replay-diagnostic")
    d.add_argument("--raw", required=True)
    d.add_argument("--out", required=True)
    b = sub.add_parser("bench-gate")
    b.add_argument("--raw", required=True)
    b.add_argument("--out", required=True)
    b.add_argument("--reps", type=int, default=15)
    a = ap.parse_args()
    return {"record": cmd_record, "replay": cmd_replay, "replay-diagnostic": cmd_replay_diagnostic, "bench-gate": cmd_bench_gate}[a.cmd](a)


if __name__ == "__main__":
    raise SystemExit(main())
