"""Command line interface: ``python -m veritrace_d01 <command>``.

Exit codes: 0 success; 1 a harness run did not PASS or a check failed; 2 invalid
configuration or usage; 3 manifest or result validation found discrepancies.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import config as cfgmod
from . import qualification, reporting, runner
from .canonical import EXPERIMENT_IDS, load_catalog, verify_pins
from .experiments import registry


def _load(path: Path) -> dict:
    return json.loads(path.read_text())


def cmd_list(args) -> int:
    cat = load_catalog()
    for eid in EXPERIMENT_IDS:
        exp = registry.get(eid)
        print(f"{eid}  {cat[eid].title}  [canonical status {cat[eid].record['status']}]  harness: {exp.harness_scope}")
    return 0


def cmd_validate(args) -> int:
    rc = 0
    for p in args.configs:
        try:
            v = cfgmod.validate(_load(Path(p)))
            disp = "RUNNABLE (harness validation)" if v.runnable else f"BLOCKED: {v.blocked_reasons}"
            print(f"{p}: valid; {disp}")
        except (cfgmod.ConfigError, json.JSONDecodeError) as exc:
            print(f"{p}: INVALID: {exc}")
            rc = 2
    return rc


def _run(cfg_raw: dict, out: Path | None) -> dict:
    return runner.run_experiment(cfgmod.validate(cfg_raw), out)


def cmd_run(args) -> int:
    raw = _load(Path(args.config)) if args.config else cfgmod.default_config(args.experiment)
    if raw.get("experimentId") != args.experiment:
        print(f"configuration is for {raw.get('experimentId')}, not {args.experiment}")
        return 2
    try:
        res = _run(raw, Path(args.out) if args.out else None)
    except cfgmod.ConfigError as exc:
        print(f"INVALID configuration: {exc}")
        return 2
    s = reporting.summarize_result(res)
    print(json.dumps({k: s[k] for k in ("experimentId", "harnessStatus", "formalStatus", "cases",
                                        "referenceMismatches", "faultsDetected", "extraChecks", "resultDigest")},
                     indent=1))
    return 0 if res["harnessStatus"] in ("PASS", "BLOCKED") and not s["validationIssues"] else 1


def cmd_run_all(args) -> int:
    out = Path(args.out)
    results = []
    for eid in EXPERIMENT_IDS:
        p = Path(args.configs) / f"{eid}.json"
        raw = _load(p) if p.exists() else cfgmod.default_config(eid)
        res = _run(raw, out)
        results.append(res)
        print(f"{eid}: harness {res['harnessStatus']}, formal {res['formalStatus']}")
    rep = reporting.write_reports(results, out)
    bad = [s["experimentId"] for s in rep["summaries"] if s["harnessStatus"] != "PASS" or s["validationIssues"]]
    print(f"reports: {rep['files']}; not PASS or with issues: {bad or 'none'}")
    return 1 if bad else 0


def cmd_report(args) -> int:
    results = reporting.load_results(Path(args.runs))
    if not results:
        print("no EXP-*.result.json files found")
        return 2
    rep = reporting.write_reports(results, Path(args.out or args.runs))
    issues = [(s["experimentId"], s["validationIssues"]) for s in rep["summaries"] if s["validationIssues"]]
    print(json.dumps({"files": rep["files"], "validationIssues": issues}, indent=1))
    return 3 if issues else 0


def cmd_qualify(args) -> int:
    out = {"published": qualification.qualify_published(), "datasets": qualification.qualify_datasets(),
           "canonicalPins": verify_pins()}
    text = json.dumps(out, indent=1, default=str)
    if args.out:
        Path(args.out).write_text(text + "\n")
    else:
        print(text)
    ok = all(r["status"] == "PASS" for r in out["published"]) and all(v["match"] for v in out["canonicalPins"].values())
    return 0 if ok else 1


def cmd_verify(args) -> int:
    rc = 0
    for p in args.results:
        issues = reporting.validate_result(_load(Path(p)))
        print(f"{p}: {'OK' if not issues else issues}")
        rc = rc or (3 if issues else 0)
    return rc


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="veritrace_d01", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="list the twelve canonical experiments").set_defaults(fn=cmd_list)
    p = sub.add_parser("validate-config", help="validate configuration files")
    p.add_argument("configs", nargs="+")
    p.set_defaults(fn=cmd_validate)
    p = sub.add_parser("run", help="run one experiment harness")
    p.add_argument("experiment", choices=EXPERIMENT_IDS)
    p.add_argument("--config")
    p.add_argument("--out")
    p.set_defaults(fn=cmd_run)
    p = sub.add_parser("run-all", help="run all twelve harnesses and write reports")
    p.add_argument("--configs", default="configs")
    p.add_argument("--out", default="runs/latest")
    p.set_defaults(fn=cmd_run_all)
    p = sub.add_parser("report", help="regenerate JSON/CSV/Markdown reports from stored results")
    p.add_argument("--runs", required=True)
    p.add_argument("--out")
    p.set_defaults(fn=cmd_report)
    p = sub.add_parser("qualify-published", help="qualify published prototype evidence and datasets")
    p.add_argument("--out")
    p.set_defaults(fn=cmd_qualify)
    p = sub.add_parser("verify-manifest", help="re-derive digests and re-check stored results")
    p.add_argument("results", nargs="+")
    p.set_defaults(fn=cmd_verify)
    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
