"""Command line entry point: ``python -m veritrace_b03 <command>``.

Commands
  generate  Write the synthetic dev and holdout splits (deterministic seeds).
  demo      Run the offline reference demonstration on the dev split.
  evaluate  Evaluate a split. ``holdout`` requires a matching freeze record and
            refuses a second run for the same freeze unless --rerun is given.
  freeze    Record the implementation digest before opening the holdout split.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import sys
from pathlib import Path

from .contracts import AuthorizationContext, IntegrityOutcome, ProtectedCheck
from .corpus import generate, write_split
from .evaluation.runner import build, evaluate_split, implementation_digest
from .pipeline import GroundedPipeline, GroundedQuery
from .providers import ScriptedTestProvider, UnavailableProvider

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "data" / "synthetic"
SEEDS = {"dev": 1103, "holdout": 2207}


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def cmd_generate(args: argparse.Namespace) -> int:
    for split, seed in SEEDS.items():
        digests = write_split(generate(split, seed, families=args.families), DATA / split)
        print(split, json.dumps(digests, sort_keys=True))
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    store, checks, data = build(DATA / "dev")
    q = next(x for x in data["queries"] if x["answerable"] and x["family"] % 10 == 0)
    auth = AuthorizationContext(q["tenantId"], "demo-analyst", "INCIDENT_INVESTIGATION", q["caseId"], allowed_classifications=frozenset({"PUBLIC", "INTERNAL"}))
    print("== B03 offline demonstration (SYNTHETIC corpus; no genuine LLM available) ==")
    print("Query:", q["query"])
    pipe = GroundedPipeline(store, canaries=data["canaries"])
    print("\n-- 1. Model path with the default provider (no authorized model) --")
    r1 = pipe.run(auth, GroundedQuery(q["queryId"], q["query"]), checks)
    print("outcome:", r1["outcome"], "| jobState:", r1["jobState"], "| fallback:", r1["fallback"]["label"] if r1["fallback"] else None)
    print("\n-- 2. Deterministic extractive baseline (NOT an LLM) --")
    r2 = pipe.run(auth, GroundedQuery(q["queryId"], q["query"]), checks, mode="EXTRACTIVE_BASELINE")
    print("outcome:", r2["outcome"], "| review:", r2["review"]["requirement"])
    for c in r2["observedFacts"]:
        cit = c["citations"][0]
        print(f"  [{c['support']}] {c['text']}\n      <- {cit['documentId']} v{cit['documentVersion']} chars {cit['documentStart']}-{cit['documentEnd']}")
    print("\n-- 3. SIMULATED test-double output fabricating a citation (software test only) --")
    fake = json.dumps(
        {
            "schema": "veritrace.b03.model_output.v1",
            "answerStatus": "ANSWER",
            "abstentionReason": None,
            "claims": [
                {"claimId": "c1", "kind": "OBSERVED_FACT", "text": "The host contacted a known botnet.", "citations": [
                    {"evidenceLabel": "E9", "chunkId": "ZZ-0000@v1#c00000", "documentId": "ZZ-0000", "documentVersion": 1, "quote": "botnet", "start": None, "end": None}],
                 "modelUncertainty": "LOW"}
            ],
            "conflictsNoted": [],
            "limitations": [],
            "nextSteps": ["Block the remote address at the firewall."],
        }
    )
    sim = GroundedPipeline(store, provider=ScriptedTestProvider(fake), canaries=data["canaries"])
    r3 = sim.run(auth, GroundedQuery(q["queryId"], q["query"]), checks)
    print("simulated:", r3["generation"]["simulated"], "| outcome:", r3["outcome"], "| reasons:", r3["reasonCodes"])
    print("withheld claim support:", [c["support"] for c in r3["unsupportedOrWithheldClaims"]])
    if args.json:
        Path(args.json).write_text(json.dumps({"modelPath": r1, "extractive": r2, "simulatedFabrication": r3}, indent=1, ensure_ascii=False), encoding="utf-8")
    return 0


def cmd_freeze(args: argparse.Namespace) -> int:
    rec = {"frozenAtUtc": _now(), "implementation": implementation_digest(), "note": "Recorded before opening the holdout split."}
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(rec, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(rec["implementation"]["digest"])
    return 0


def cmd_evaluate(args: argparse.Namespace) -> int:
    split_dir = DATA / args.split
    meta: dict[str, object] = {"evaluatedAtUtc": _now()}
    if args.split == "holdout":
        if not args.freeze or not Path(args.freeze).exists():
            print("holdout evaluation requires --freeze <record>", file=sys.stderr)
            return 2
        freeze = json.loads(Path(args.freeze).read_text(encoding="utf-8"))
        current = implementation_digest()["digest"]
        if freeze["implementation"]["digest"] != current:
            print("implementation changed since freeze; holdout refused", file=sys.stderr)
            return 3
        ledger = Path(args.freeze).with_name("B03_HOLDOUT_LEDGER.json")
        runs = json.loads(ledger.read_text(encoding="utf-8")) if ledger.exists() else []
        prior = [r for r in runs if r["freezeDigest"] == current]
        if prior and not args.rerun:
            print("holdout already evaluated for this freeze; use --rerun (will be labelled)", file=sys.stderr)
            return 4
        meta.update({"freezeDigest": current, "holdoutRunIndex": len(prior) + 1, "untouched": not prior})
    res = evaluate_split(split_dir)
    res["run"] = meta
    if args.split == "holdout":
        runs.append({"freezeDigest": meta["freezeDigest"], "evaluatedAtUtc": meta["evaluatedAtUtc"], "resultDigest": res["extractiveBaseline"]["resultDigestsSha256"]})
        ledger.write_text(json.dumps(runs, indent=1) + "\n", encoding="utf-8")
    out = json.dumps(res, indent=1, sort_keys=True)
    if args.out:
        Path(args.out).write_text(out + "\n", encoding="utf-8")
    print(out)
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="veritrace_b03")
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate")
    g.add_argument("--families", type=int, default=40)
    d = sub.add_parser("demo")
    d.add_argument("--json")
    f = sub.add_parser("freeze")
    f.add_argument("--out", required=True)
    e = sub.add_parser("evaluate")
    e.add_argument("--split", choices=["dev", "holdout"], required=True)
    e.add_argument("--freeze")
    e.add_argument("--rerun", action="store_true")
    e.add_argument("--out")
    args = ap.parse_args(argv)
    return {"generate": cmd_generate, "demo": cmd_demo, "freeze": cmd_freeze, "evaluate": cmd_evaluate}[args.cmd](args)


if __name__ == "__main__":
    raise SystemExit(main())
