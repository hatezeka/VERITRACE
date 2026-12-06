"""Command-line interface. Exit codes: 0 success; 1 harness/verification failure or mismatch;
2 usage or configuration error; 3 refused or blocked (protocol protections, missing prerequisites)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import catalog, evidence, holdout, qualification, schema, selftest
from .adapters import Limits
from .runner import InvalidEvaluation, run_scenario
from .scenarios import get

DEFAULT_CONFIG = Path(__file__).resolve().parents[2] / "configs" / "default.json"


def _load_config(path: str | None) -> dict:
    cfg = json.loads(Path(path or DEFAULT_CONFIG).read_text(encoding="utf-8"))
    errs = schema.validate(cfg, schema.load("config.schema.json"))
    if errs:
        raise SystemExit(_fail(2, "configuration invalid: " + "; ".join(errs)))
    return cfg


def _fail(code: int, msg: str) -> int:
    print(msg, file=sys.stderr)
    return code


def _limits(cfg: dict) -> Limits:
    lm = cfg["limits"]
    return Limits(request_timeout_s=lm["requestTimeoutS"], startup_timeout_s=lm["startupTimeoutS"],
                  max_response_bytes=lm["maxResponseBytes"], address_space_bytes=lm["addressSpaceBytes"],
                  cpu_seconds=lm["cpuSeconds"], file_size_bytes=lm["fileSizeBytes"], open_files=lm["openFiles"],
                  scenario_timeout_s=lm["scenarioTimeoutS"], max_cases_per_scenario=lm["maxCasesPerScenario"])


def _scenarios(args, cfg) -> list[str]:
    if getattr(args, "scenario", None):
        return args.scenario
    return catalog.SCENARIO_IDS if cfg["scenarios"] == "all" else cfg["scenarios"]


def _run(ids, seed, variants, cfg, *, private=False, refs=True):
    out = []
    for sid in ids:
        r = run_scenario(get(sid), seed=seed, variants=variants, limits=_limits(cfg),
                         config={"scratchDir": cfg.get("scratchDir"), "privateSeed": private},
                         include_reference_engines=refs)
        print(f"{sid}: harness {r['harnessStatus']} formal {r['formalStatus']} ({r['durationS']}s)", file=sys.stderr)
        out.append(r)
    return out


def cmd_list(args) -> int:
    for sid in catalog.SCENARIO_IDS:
        bb = catalog.canonical_mapping(sid)
        sc = get(sid)
        print(f"{sid}  {bb['title']}  faults={len(sc.FAULTS)}  custom={sc.CUSTOM_EXECUTION}")
    return 0


def cmd_validate_config(args) -> int:
    _load_config(args.config)
    print("configuration valid")
    return 0


def cmd_verify_pins(args) -> int:
    r = catalog.verify_pins()
    print(json.dumps(r, indent=1))
    return 0 if r["ok"] else 1


def cmd_qualify(args) -> int:
    r = qualification.qualify()
    print(json.dumps(r, indent=1))
    return 0 if r["qualified"] else 1


def cmd_selftest(args) -> int:
    r = selftest.run()
    print(json.dumps({k: v for k, v in r.items() if k != "checks"} | {"checks": [(c["name"], c["ok"]) for c in r["checks"]]},
                     indent=1))
    return 0 if r["status"] == "PASS" else 1


def cmd_run(args) -> int:
    cfg = _load_config(args.config)
    seed, variants = args.seed or cfg["seed"], args.variants or cfg["variants"]
    ids = _scenarios(args, cfg)
    results = _run(ids, seed, variants, cfg, refs=not args.no_reference_engines and cfg.get("includeReferenceEngines", True))
    extra = {}
    if args.all_evidence:
        extra = {"harness-selftest": selftest.run(), "published-qualification": qualification.qualify(),
                 "source-pins": catalog.verify_pins()}
    evidence.write_run(results, Path(args.out), {"seed": seed, "variants": variants, "scenarios": ids}, extra)
    ok = all(r["harnessStatus"] == "PASS" for r in results) and all(
        v.get("status", "PASS") == "PASS" and v.get("ok", True) and v.get("qualified", True) for v in extra.values())
    print(f"evidence written to {args.out}", file=sys.stderr)
    return 0 if ok else 1


def cmd_run_all(args) -> int:
    args.scenario = None
    args.all_evidence = True
    return cmd_run(args)


def cmd_replay(args) -> int:
    stored = json.loads(Path(args.seed_from).read_text(encoding="utf-8"))
    disc = stored["seedDisclosure"]
    if disc.get("class") != "PUBLIC_DEVELOPMENT_SEED":
        return _fail(3, "refused: stored result used a private seed; replay through the holdout ledger")
    cfg = _load_config(args.config)
    partial = bool(args.target or args.case)
    r = run_scenario(get(stored["scenario"]), seed=disc["seed"], variants=args.variants or stored["variantsPerCategory"],
                     limits=_limits(cfg), config={"scratchDir": cfg.get("scratchDir")},
                     only_targets=args.target or None, only_cases=args.case or None)
    if not partial:
        same = r["resultDigest"] == stored["resultDigest"]
        print(json.dumps({"replay": "FULL", "storedDigest": stored["resultDigest"], "replayDigest": r["resultDigest"],
                          "match": same}, indent=1))
        return 0 if same else 1
    stored_cases = {(t["target"]["target_id"], c["case"]): (c["verdict"], c["outputDigest"])
                    for t in stored["targets"] for c in t["cases"]}
    rows, ok = [], True
    for t in r["targets"]:
        for c in t["cases"]:
            key = (t["target"]["target_id"], c["case"])
            match = stored_cases.get(key) == (c["verdict"], c["outputDigest"])
            ok &= match
            rows.append({"target": key[0], "case": key[1], "verdict": c["verdict"], "match": match})
    print(json.dumps({"replay": "PARTIAL", "harnessStatus": r["harnessStatus"], "cases": rows}, indent=1))
    return 0 if ok and rows else 1


def cmd_verify_manifest(args) -> int:
    r = evidence.verify_manifest(Path(args.dir))
    print(json.dumps(r, indent=1))
    return 0 if r["ok"] else 1


def cmd_report(args) -> int:
    d = Path(args.dir)
    results = [json.loads(p.read_text()) for p in sorted((d / "results").glob("BB-*.json"))]
    man = json.loads((d / "manifest.json").read_text())
    print(evidence.report_markdown(results, man["environment"], man["runArguments"]))
    return 0


def cmd_holdout(args) -> int:
    cfg = _load_config(args.config)
    try:
        if args.action == "prepare":
            e = holdout.prepare(seed_file=Path(args.seed_file), ledger_dir=Path(args.ledger),
                                candidate_digest=args.candidate_digest, scenarios=args.scenario or catalog.SCENARIO_IDS,
                                variants=args.variants or cfg["variants"])
        elif args.action == "run":
            def execute(seed, ids, variants, results_dir):
                res = _run(ids, seed, variants, cfg, private=True)
                evidence.write_run(res, results_dir, {"seedClass": "EVALUATOR_PRIVATE", "variants": variants, "scenarios": ids})
                return {r["scenario"]: r["resultDigest"] for r in res}
            e = holdout.run(seed_file=Path(args.seed_file), ledger_dir=Path(args.ledger),
                            candidate_digest=args.candidate_digest, execute=execute)
        elif args.action == "open":
            e = holdout.open_holdout(seed_file=Path(args.seed_file), ledger_dir=Path(args.ledger),
                                     authorized_by=args.authorized_by or "", decision_ref=args.decision_ref or "")
        else:
            e = holdout.status(Path(args.ledger))
    except holdout.HoldoutError as exc:
        return _fail(3, str(exc))
    print(json.dumps({k: v for k, v in e.items() if k != "revealedSeed"}, indent=1))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="veritrace_d02", description="VERITRACE D02 black-box evaluation harness (prototype)")
    p.add_argument("--config", default=None)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list").set_defaults(fn=cmd_list)
    sub.add_parser("validate-config").set_defaults(fn=cmd_validate_config)
    sub.add_parser("verify-pins").set_defaults(fn=cmd_verify_pins)
    sub.add_parser("qualify-published").set_defaults(fn=cmd_qualify)
    sub.add_parser("selftest").set_defaults(fn=cmd_selftest)
    for name, fn in (("run", cmd_run), ("run-all", cmd_run_all)):
        s = sub.add_parser(name)
        if name == "run":
            s.add_argument("--scenario", action="append", choices=catalog.SCENARIO_IDS)
            s.add_argument("--all-evidence", action="store_true")
        s.add_argument("--seed")
        s.add_argument("--variants", type=int)
        s.add_argument("--out", required=True)
        s.add_argument("--no-reference-engines", action="store_true")
        s.set_defaults(fn=fn)
    s = sub.add_parser("replay")
    s.add_argument("--scenario", required=False)
    s.add_argument("--seed-from", required=True)
    s.add_argument("--variants", type=int)
    s.add_argument("--target", action="append")
    s.add_argument("--case", action="append")
    s.set_defaults(fn=cmd_replay)
    s = sub.add_parser("verify-manifest")
    s.add_argument("dir")
    s.set_defaults(fn=cmd_verify_manifest)
    s = sub.add_parser("report")
    s.add_argument("dir")
    s.set_defaults(fn=cmd_report)
    s = sub.add_parser("holdout")
    s.add_argument("action", choices=["prepare", "run", "open", "status"])
    s.add_argument("--ledger", required=True)
    s.add_argument("--seed-file")
    s.add_argument("--candidate-digest")
    s.add_argument("--scenario", action="append", choices=catalog.SCENARIO_IDS)
    s.add_argument("--variants", type=int)
    s.add_argument("--authorized-by")
    s.add_argument("--decision-ref")
    s.set_defaults(fn=cmd_holdout)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except InvalidEvaluation as exc:
        return _fail(2, f"INVALID_EVALUATION: {exc}")
