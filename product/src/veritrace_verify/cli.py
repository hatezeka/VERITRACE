"""Command line: ``python -m veritrace_verify verify PACKAGE --trust TRUST
[--profile anchored|simulated-anchor|legacy-v0|local-integrity] [--offline] [--format text|json] [--out FILE]``.

Exit codes (laboratory, P24 open): 0 VERIFIED, 1 FAILED, 2 INCONCLUSIVE, 3 trust configuration error,
4 VERIFIED_SIMULATED (only with --profile simulated-anchor: anchoring observed on a TEST DOUBLE network),
5 VERIFIED_LEGACY_SCOPE (only with --profile legacy-v0: a v0 package verified within its documented MEC03
scope, which carried no receipt, event or genesis evidence; never genuine anchoring), 64 usage.

Exit 0 under the default 'anchored' profile requires a v1 package, every anchoring network declared GENUINE
with pinned genesis, runtime and creation code, a successful receipt, exactly one bound commitment event,
matching Registry receipt routes and the network's approved confirmation policy. Packages accepted: v0
(``veritrace-lab.verification-package/v0``) and v1 (``.../v1``); trust: ``veritrace.verifier-trust/v0`` and v1.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .core import PROFILES, TrustError, build_report, render_text


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="veritrace-verify")
    sub = ap.add_subparsers(dest="cmd")
    v = sub.add_parser("verify")
    v.add_argument("package", type=Path)
    v.add_argument("--trust", type=Path, required=True)
    v.add_argument("--profile", choices=PROFILES, default="anchored")
    v.add_argument("--offline", action="store_true")
    v.add_argument("--format", choices=("text", "json"), default="text")
    v.add_argument("--out", type=Path)
    try:
        args = ap.parse_args(argv)
    except SystemExit as e:
        return 64 if e.code else 0
    if args.cmd != "verify":
        ap.print_help(sys.stderr)
        return 64
    if not args.package.is_file():
        print("package not found", file=sys.stderr)
        return 64
    try:
        report = build_report(args.package, args.trust, profile=args.profile, offline=args.offline)
    except (TrustError, OSError, ValueError, KeyError) as e:
        print(f"trust configuration error: {e}", file=sys.stderr)
        return 3
    text = json.dumps(report, indent=2, default=str) if args.format == "json" else render_text(report)
    if args.out:
        args.out.write_text(json.dumps(report, indent=2, default=str))
    print(text)
    return report["exit_code"]
