"""Run the independent evidence-grounding regression cases and record the outcomes.

Usage: python scripts/grounding_regression.py --out OUT.json [--label TEXT]

Model responses are a scripted TEST DOUBLE (tests/grounding_cases.py). The
cases test the pipeline's acceptance boundary only; they say nothing about any
model.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from grounding_cases import CASES, delivered_text  # noqa: E402
from veritrace_b03.evaluation.runner import implementation_digest  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--label", default="")
    a = ap.parse_args()
    rows = []
    for c in CASES:
        r = c.run()
        text = delivered_text(r)
        leaked = [s for s in c.forbidden_delivered if s in text]
        ok = r["outcome"] in c.allowed and not leaked
        rows.append({"caseId": c.case_id, "category": c.category, "query": c.query, "mode": c.mode, "outcome": r["outcome"],
                     "reasonCodes": r["reasonCodes"], "reviewRequirement": r["review"]["requirement"], "allowed": sorted(c.allowed),
                     "deliveredClaims": [x["text"] for g in ("observedFacts", "reportedClaims", "inferredConclusions") for x in r[g]],
                     "deliveredSupport": [x["support"] for g in ("observedFacts", "reportedClaims", "inferredConclusions") for x in r[g]],
                     "forbiddenDelivered": leaked, "meetsSpecification": ok, "note": c.note})
    try:
        commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
        dirty = bool(subprocess.run(["git", "status", "--porcelain", "--", "src"], cwd=ROOT, capture_output=True, text=True).stdout.strip())
    except Exception:  # pragma: no cover - informational only
        commit, dirty = None, None
    out = {"schema": "veritrace.b03.grounding_regression.v1", "label": a.label, "implementationDigest": implementation_digest()["digest"],
           "gitHead": commit, "srcModifiedSinceHead": dirty, "provider": "ScriptedTestProvider (TEST DOUBLE, not a language model)",
           "cases": len(rows), "meetingSpecification": sum(r["meetsSpecification"] for r in rows), "results": rows}
    Path(a.out).write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n")
    for r in rows:
        print(("PASS " if r["meetsSpecification"] else "FAIL ") + r["caseId"], r["outcome"], r["forbiddenDelivered"] or "")
    print(f'{out["meetingSpecification"]}/{out["cases"]} meet the specification')
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
