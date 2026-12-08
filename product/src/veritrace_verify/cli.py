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

Also ``custody-check --timeline FILE [--evidence FILE]`` (MEC05): internal consistency and digest binding of an
exported custody timeline; exit 1 FAILED, 2 INCONCLUSIVE (best possible: custody records are unsigned).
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
    c = sub.add_parser("verify-commitment", help="independently verify one Registry CREATE without a package")
    c.add_argument("--trust", type=Path, required=True)
    c.add_argument("--tar-id", required=True)
    c.add_argument("--registry-version", type=int, default=1)
    c.add_argument("--payload", type=Path, required=True, help="exact submitted payload bytes")
    c.add_argument("--write-response", type=Path, required=True, help="retained Registry write response (JSON)")
    c.add_argument("--profile", choices=("anchored", "simulated-anchor"), default="anchored")
    c.add_argument("--format", choices=("text", "json"), default="text")
    c.add_argument("--out", type=Path)
    k = sub.add_parser("custody-check", help="independently check an exported custody timeline (never VERIFIED)")
    k.add_argument("--timeline", type=Path, required=True)
    k.add_argument("--evidence", type=Path, help="exact original bytes of the evidence version")
    k.add_argument("--format", choices=("text", "json"), default="text")
    k.add_argument("--out", type=Path)
    try:
        args = ap.parse_args(argv)
    except SystemExit as e:
        return 64 if e.code else 0
    if args.cmd == "custody-check":
        from .custody import main_check
        return main_check(args.timeline, args.evidence, args.format, args.out)
    if args.cmd == "verify-commitment":
        return _verify_commitment(args)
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


def _verify_commitment(args) -> int:
    from .core import build_commitment_report
    if not args.payload.is_file() or not args.write_response.is_file():
        print("payload or write response not found", file=sys.stderr)
        return 64
    try:
        report = build_commitment_report(args.trust, tar_id=args.tar_id, version=args.registry_version,
                                         payload=args.payload.read_bytes(),
                                         write_response=json.loads(args.write_response.read_bytes()),
                                         profile=args.profile)
    except (TrustError, OSError, ValueError, KeyError) as e:
        print(f"trust configuration error: {e}", file=sys.stderr)
        return 3
    text = json.dumps(report, indent=2, default=str) if args.format == "json" else render_text(report)
    if args.out:
        args.out.write_text(json.dumps(report, indent=2, default=str))
    print(text)
    return report["exit_code"]
