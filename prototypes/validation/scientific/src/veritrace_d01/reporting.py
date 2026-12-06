"""Result validation and report generation (JSON, CSV, Markdown).

``validate_result`` re-checks a stored result against the harness rules instead of trusting
its status fields: a PASS that the recorded runs do not support is reported as an issue.
"""
from __future__ import annotations

import csv
import io
import json
from pathlib import Path

from .runner import verify_manifest
from .vocab import HARNESS_PRODUCIBLE, Availability, Status

REQUIRED = ("experimentId", "canonicalTitle", "harnessStatus", "formalStatus", "evidenceLevel", "resultDigest",
            "manifest")


def validate_result(result: dict) -> list[str]:
    issues = [f"missing field {k}" for k in REQUIRED if k not in result]
    if issues:
        return issues
    if result["formalStatus"] == Status.PASS:
        issues.append("formalStatus PASS is impossible without an integrated product and independent evaluator")
    if result["evidenceLevel"] not in {str(e) for e in HARNESS_PRODUCIBLE}:
        issues.append(f"evidence level {result['evidenceLevel']} cannot be produced by this harness")
    issues += verify_manifest(result)
    if result["harnessStatus"] == Status.PASS:
        runs = result.get("runs", [])
        ref = [r for r in runs if r["role"] == "reference"]
        faults = [r for r in runs if r["role"] == "fault"]
        if not result.get("oracleSelfCheck", {}).get("pass"):
            issues.append("PASS recorded but oracle self-check did not pass")
        if not ref or ref[0]["mismatches"] or ref[0]["summary"]["exitCode"] != 0:
            issues.append("PASS recorded but the harness reference run is missing or has mismatches")
        if not faults or not all(f.get("detected") for f in faults):
            issues.append("PASS recorded but not every deliberate fault was detected")
        if any(e.get("status") == Status.FAIL for e in result.get("extraChecks", [])):
            issues.append("PASS recorded but an extra check failed")
    for p in result.get("productTargets", []):
        if p["availability"] == Availability.AVAILABLE:
            issues.append(f"product target {p['adapter']} claims AVAILABLE; no product target exists for D01")
    return issues


def summarize_result(r: dict) -> dict:
    runs = r.get("runs", [])
    ref = next((x for x in runs if x["role"] == "reference"), None)
    faults = [x for x in runs if x["role"] == "fault"]
    engines = [x for x in runs if x["role"] == "engine"]
    return {
        "experimentId": r["experimentId"], "canonicalTitle": r["canonicalTitle"],
        "harnessStatus": str(r["harnessStatus"]), "formalStatus": str(r["formalStatus"]),
        "evidenceLevel": str(r["evidenceLevel"]),
        "cases": r.get("fixtures", {}).get("count"),
        "referenceMismatches": ref["mismatches"] if ref else None,
        "faultsDetected": f"{sum(1 for f in faults if f['detected'])}/{len(faults)}",
        "oracleSelfCheck": f"{sum(1 for c in r.get('oracleSelfCheck', {}).get('checks', []) if c.get('pass'))}/"
                           f"{len(r.get('oracleSelfCheck', {}).get('checks', []))}",
        "engineChecks": [{"adapter": e["summary"]["adapter"], "cases": e["cases"], "mismatches": e["mismatches"],
                          "agreement": str(e["agreement"])} for e in engines],
        "engineNotExecuted": [n for n in r.get("referenceEngines", []) if n.get("availability") != "AVAILABLE"],
        "extraChecks": [{"id": e["id"], "status": str(e["status"])} for e in r.get("extraChecks", [])],
        "productTargets": [{"adapter": p["adapter"], "availability": p["availability"]}
                           for p in r.get("productTargets", [])],
        "harnessProblems": r.get("harnessProblems", []),
        "resultDigest": r["resultDigest"],
        "implementationDigest": r["manifest"]["implementationDigest"],
        "seed": r["manifest"]["seed"],
        "validationIssues": validate_result(r),
    }


def metrics_csv(results: list[dict]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["experimentId", "adapter", "role", "evidenceLevel", "cases", "mismatches", "detectedOrAgreement",
                "exitCode", "caseErrors", "caseTimeouts", "wallSeconds", "maxRssKb"])
    for r in results:
        for x in r.get("runs", []):
            s = x["summary"]
            w.writerow([r["experimentId"], s["adapter"], x["role"], x["evidenceLevel"], x["cases"], x["mismatches"],
                        x.get("detected", x.get("agreement", "")), s["exitCode"], s["caseErrors"], s["caseTimeouts"],
                        s["wallSeconds"], s["maxRssKb"]])
    return buf.getvalue()


def markdown(results: list[dict], summaries: list[dict]) -> str:
    lines = ["# D01 harness run report", "",
             "Harness validation only. A harness PASS means the oracle passed its known answers, the harness "
             "reference implementation was scored correct and every deliberately wrong implementation was detected. "
             "It is not a P36 result: every formal status is BLOCKED or NOT_EXECUTED.", "",
             "| Experiment | Title | Harness | Formal | Cases | Ref. mismatches | Faults detected | Engine checks | "
             "Extra checks |", "|---|---|---|---|---|---|---|---|---|"]
    for s in summaries:
        eng = "; ".join(f"{e['adapter']} {e['agreement']} ({e['cases'] - e['mismatches']}/{e['cases']})"
                        for e in s["engineChecks"]) or "-"
        extra = "; ".join(f"{e['id']} {e['status']}" for e in s["extraChecks"]) or "-"
        lines.append(f"| {s['experimentId']} | {s['canonicalTitle']} | {s['harnessStatus']} | {s['formalStatus']} | "
                     f"{s['cases']} | {s['referenceMismatches']} | {s['faultsDetected']} | {eng} | {extra} |")
    lines += ["", "## Failures, disagreements and validation issues", ""]
    any_issue = False
    for r, s in zip(results, summaries):
        for p in s["harnessProblems"]:
            lines.append(f"- {s['experimentId']}: harness problem: {p}")
            any_issue = True
        for e in [x for x in r.get("runs", []) if x["role"] == "engine" and x["mismatches"]]:
            lines.append(f"- {s['experimentId']}: {e['summary']['adapter']} disagreed on {e['mismatches']} case(s): "
                         f"{json.dumps(e['mismatchSample'][:3])}")
            any_issue = True
        for v in s["validationIssues"]:
            lines.append(f"- {s['experimentId']}: result validation: {v}")
            any_issue = True
    if not any_issue:
        lines.append("- none")
    lines += ["", "## Reproduction", "",
              "```bash", "cd prototypes/validation/scientific",
              "python -m veritrace_d01 run-all --configs configs --out runs/latest", "```", "",
              "Each result carries a manifest with the source commit, implementation, configuration, dataset and "
              "reference-answer digests, dependency versions, runtime and seed. "
              "`python -m veritrace_d01 verify-manifest <result.json>` re-derives the result digest.", ""]
    return "\n".join(lines)


def write_reports(results: list[dict], out_dir: Path) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    summaries = [summarize_result(r) for r in results]
    (out_dir / "summary.json").write_text(json.dumps(summaries, indent=1, default=str) + "\n")
    (out_dir / "metrics.csv").write_text(metrics_csv(results))
    (out_dir / "report.md").write_text(markdown(results, summaries))
    return {"summaries": summaries, "files": sorted(p.name for p in out_dir.iterdir())}


def load_results(run_dir: Path) -> list[dict]:
    return [json.loads(p.read_text()) for p in sorted(run_dir.glob("EXP-*.result.json"))]
