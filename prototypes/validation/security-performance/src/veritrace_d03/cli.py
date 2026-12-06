"""D03 command line. Exit codes: 0 success, 1 harness/verification failure, 2 usage/config error, 3 blocked."""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

from . import catalog
from .bounded import Limits
from .controls import CONTROL_IDS, harness
from .framework import RunContext

CONFIG_KEYS = {"seed": int, "limits": dict, "bench": dict, "advisoryNetwork": bool, "controls": list}
LIMIT_KEYS = set(Limits().as_dict())


def validate_config(cfg: dict) -> list[str]:
    errs = []
    for k, v in cfg.items():
        if k not in CONFIG_KEYS:
            errs.append(f"unknown key {k}")
        elif not isinstance(v, CONFIG_KEYS[k]) or (CONFIG_KEYS[k] is int and isinstance(v, bool)):
            errs.append(f"{k}: wrong type")
    for k, v in cfg.get("limits", {}).items():
        if k not in LIMIT_KEYS:
            errs.append(f"limits.{k}: unknown")
        elif not isinstance(v, (int, float)) or isinstance(v, bool) or v <= 0:
            errs.append(f"limits.{k}: must be a positive number")
    for c in cfg.get("controls", []):
        if c not in CONTROL_IDS:
            errs.append(f"controls: unknown control {c}")
    b = cfg.get("bench", {})
    for k in b:
        if k not in ("warmup", "repetitions") or not isinstance(b[k], int) or isinstance(b[k], bool) or b[k] < (0 if k == "warmup" else 1):
            errs.append(f"bench.{k}: invalid")
    return errs


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="veritrace_d03")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    sub.add_parser("verify-pins")
    r = sub.add_parser("run-control"); r.add_argument("control"); r.add_argument("--seed", type=int, default=20261206)
    a = sub.add_parser("run-all"); a.add_argument("--out", required=True); a.add_argument("--config")
    a.add_argument("--advisory-network", action="store_true", help="targeted PyPI JSON advisory queries (public package names only)")
    v = sub.add_parser("verify-manifest"); v.add_argument("dir")
    rp = sub.add_parser("report"); rp.add_argument("dir")
    vc = sub.add_parser("validate-config"); vc.add_argument("path")
    sub.add_parser("product-target", help="integrated product adapter (unavailable)")
    args = ap.parse_args(argv)

    if args.cmd == "list":
        for c in catalog.security_controls():
            print(f"{c['id']}\t{c['title']}\tformal=BLOCKED")
        return 0
    if args.cmd == "verify-pins":
        res = catalog.verify_all_pins()
        print(json.dumps(res, indent=1))
        return 0 if all(x["ok"] for x in res.values()) else 1
    if args.cmd == "validate-config":
        try:
            cfg = json.loads(Path(args.path).read_text())
        except (OSError, json.JSONDecodeError) as e:
            print(f"config error: {e}", file=sys.stderr)
            return 2
        errs = validate_config(cfg) if isinstance(cfg, dict) else ["config must be an object"]
        print(json.dumps({"valid": not errs, "errors": errs}))
        return 0 if not errs else 2
    if args.cmd == "run-control":
        if args.control not in CONTROL_IDS:
            print("unknown control", file=sys.stderr)
            return 2
        with tempfile.TemporaryDirectory() as d:
            res = harness(args.control).run(RunContext(args.seed, Path(d), Limits()))
        print(json.dumps(res, indent=1, default=str))
        return 0 if res["harnessOutcome"] == "PASS" else 1
    if args.cmd == "run-all":
        from . import runner
        cfg = {}
        if args.config:
            cfg = json.loads(Path(args.config).read_text())
            errs = validate_config(cfg)
            if errs:
                print(json.dumps({"errors": errs}), file=sys.stderr)
                return 2
        if args.advisory_network:
            cfg["advisoryNetwork"] = True
        out = Path(args.out)
        if out.exists():
            print("output directory exists; refusing to overwrite", file=sys.stderr)
            return 2
        man = runner.run_all(out, cfg)
        cs = json.loads((out / "controls-summary.json").read_text())
        ok = all(v["harness"] == "PASS" for v in cs.values())
        print(json.dumps({"out": str(out), "controlsPass": ok, "deterministicOutputsDigest": man["deterministicOutputsDigest"]}))
        return 0 if ok else 1
    if args.cmd == "verify-manifest":
        from . import manifest
        res = manifest.verify(Path(args.dir))
        print(json.dumps(res, indent=1))
        return 0 if res["ok"] else 1
    if args.cmd == "report":
        from . import report
        print(report.render(Path(args.dir)))
        return 0
    if args.cmd == "product-target":
        print(json.dumps({"status": "BLOCKED", "reason": "No integrated VERITRACE product endpoint or approved adapter contract exists "
                          "(P34 not reached; IF-28..IF-32 unapproved; IF-26/IF-27 wire schemas not refined). D03 does not substitute test doubles for production services."}))
        return 3
    return 2  # pragma: no cover
