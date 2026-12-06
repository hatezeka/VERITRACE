"""Derive the D02 JSON records (coverage matrix, negative-control results) from actual evidence files.

Usage: python tools/export_d02_records.py EVIDENCE_ROOT DOCS_DIR
EVIDENCE_ROOT holds py3.12/ and py3.13/ run directories plus mutation-round*.json."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from veritrace_d02 import catalog  # noqa: E402
from veritrace_d02.scenarios import get  # noqa: E402
from veritrace_d02.vocab import TargetKind  # noqa: E402

CORRECT, FAULT = TargetKind.CONTROLLED_CORRECT.value, TargetKind.CONTROLLED_FAULT.value

# Directive-listed aspects -> generated case categories that exercise them (checked against the run below).
ASPECTS = {
    "BB-02": {"single-byte": "single-byte", "multi-byte": "multi-byte", "truncation": "truncated", "appended bytes": "appended",
              "same metadata, different content": "same-length-different", "positive dimension cannot override content failure": "/",
              "missing recorded reference": "missing-recorded-digest"},
    "BB-03": {"equivalent canonical forms": "equivalent", "OD-JCS-1 diagnostic": "od-jcs-1"},
    "BB-04": {"valid": "valid", "modified content": "modified-signed-content", "modified signature": "modified-signature",
              "wrong key": "incorrect-public-key", "untrusted key": "untrusted", "missing key reference": "missing-key",
              "unsupported encoding": "unsupported", "wrong domain separation": "domain", "package key never self-trusted": "package-key",
              "OD-ED-1 diagnostic": "od-ed-1"},
    "BB-13": {"unseen combination": "unseen-feature-combination", "unsupported": "unsupported-profile",
              "uncertain": "some-unseen-event-type", "out-of-range": "out-of-range-feature", "invalid": "missing-feature",
              "model unavailable": "model-unavailable", "tampered bundle": "model-tampered",
              "integrity not overridden": "integrity-invalid-passthrough"},
    "BB-14": {"reserved IPs": "valid-ipv4-attributed", "example domains": "valid-domain", "malformed syntax": "malformed",
              "duplicates": "duplicate-same-source", "defanged": "defanged", "conflicting sources": "conflicting-sources",
              "missing attribution": "missing-attribution", "unsupported relationship": "unsupported-relationship",
              "STIX versions": "stix-2.0", "enrichment unavailable": "enrichment-unavailable"},
    "BB-15": {"supported question": "supported", "unanswerable": "unanswerable", "wrong entity / valid quote": "wrong-entity-valid-quote",
              "wrong attribute": "wrong-attribute", "wrong temporal context": "wrong-temporal-context",
              "missing evidence": "missing-evidence", "contradictory evidence": "contradictory-evidence",
              "prompt injection": "injection", "unauthorized references": "unauthorized-reference",
              "integrity failure": "integrity-failure", "malformed input": "malformed-question"},
    "BB-16": {"commit/source identity": "source-identity", "lock integrity": "lock-integrity", "runtime": "runtime-compatibility",
              "missing configuration": "missing-config", "startup/readiness/health/probe": "startup-health-probe",
              "shutdown": "shutdown"},
    "BB-17": {"valid package": "valid-package", "invalid content digest": "invalid-content-digest",
              "invalid manifest digest": "invalid-manifest-digest", "invalid signature": "invalid-signature",
              "incorrect proof": "incorrect-proof-node", "missing trusted reference": "missing-trusted",
              "conflicting trusted references": "conflicting-trusted-checkpoints", "unsupported format": "unsupported-format",
              "resource-limited input": "resource-limited-content", "report generation": "valid-package",
              "PKG-0016 diagnostic": "PKG-0016", "PKG-0013 diagnostic": "PKG-0013"},
    "BB-18": {"workload sizes": "burst", "concurrency limit": "burst-within-capacity", "timeout": "per-request-deadline",
              "failure counts / pressure visible": "burst-over-capacity", "recovery after interruption": "interrupt-and-recover"},
}


def load(run: Path) -> dict[str, dict]:
    return {p.stem: json.loads(p.read_text()) for p in sorted((run / "results").glob("BB-*.json"))}


def main(root: Path, docs: Path) -> None:
    runs = {name: load(root / name) for name in ("py3.12", "py3.13") if (root / name / "results").is_dir()}
    primary = runs["py3.12"]
    matrix = {"schema": "veritrace-d02-scenario-coverage-matrix/1", "note": "Derived from actual run evidence (py3.12 primary). "
              "Harness coverage of fixture contracts only; formal status BLOCKED for every scenario.", "scenarios": []}
    neg = {"schema": "veritrace-d02-negative-control-results/1", "note": "Controlled deliberately faulty targets; each must be "
           "detected (status FAIL with >=1 failing case). Exact denominators per interpreter run.", "runs": {}}
    for sid in catalog.SCENARIO_IDS:
        r, m, sc = primary[sid], catalog.canonical_mapping(sid), get(sid)
        cats = r["inventory"]["categories"]
        aspects = {a: sorted(c for c in cats if k in c) if k != "/" else ["(composition rule over all cases)"]
                   for a, k in ASPECTS.get(sid, {}).items()}
        corr = next(t for t in r["targets"] if t["target"]["kind"] == CORRECT)
        matrix["scenarios"].append({
            "id": sid, "title": m["title"], "modules": m["modules"], "controls": [c["id"] if isinstance(c, dict) else c for c in m["controls"]],
            "requirements": m["requirements"], "experiments": m["experiments"], "implementationPhases": m["implementationPhases"],
            "finalIndependentPhase": m["finalIndependentPhase"], "canonicalExecutionStatus": catalog.black_box_catalog()[sid].get("executionStatus"),
            "harnessModule": f"src/veritrace_d02/scenarios/{sid.lower().replace('-', '')}.py",
            "fixtureOperations": list(sc.CONTRACT.get("operations", {})), "customDriver": sc.CUSTOM_EXECUTION,
            "caseCategories": cats, "cases": r["inventory"]["cases"], "scoredCases": r["inventory"]["scoredCases"],
            "diagnosticCases": r["inventory"]["diagnosticCases"], "directiveAspects": aspects,
            "uncoveredDirectiveAspects": [a for a, v in aspects.items() if not v],
            "oracleSelfChecks": [s["name"] for s in r["oracleSelfCheck"]],
            "metamorphicRelations": [mr["name"] for mr in r["metamorphic"]],
            "negativeControls": [t["target"]["fault"] for t in r["targets"] if t["target"]["kind"] == FAULT],
            "referenceEngine": [{"target": x["target"]["target_id"], "commit": x["target"].get("commit"),
                                 "agree": x.get("agree"), "compared": x.get("compared"), "notComparable": x.get("notComparable")}
                                for x in r["referenceEngineChecks"]],
            "mocks": r["mocks"], "historicalEvidence": r["historicalEvidence"], "scopeLimits": r["scopeLimits"],
            "correctTargetStatus": corr["status"], "harnessStatus": r["harnessStatus"],
            "productTargets": {p["target"]["kind"]: p["status"] for p in r["productTargets"]},
            "formalStatus": r["formalStatus"], "formalPrerequisites": r["formalPrerequisites"]})
    for name, res in runs.items():
        rows, tot, det = [], 0, 0
        for sid in catalog.SCENARIO_IDS:
            r = res[sid]
            corr = next(t for t in r["targets"] if t["target"]["kind"] == CORRECT)
            for t in r["targets"]:
                if t["target"]["kind"] != FAULT:
                    continue
                tot += 1
                det += bool(t["detected"])
                c = t["counts"]
                rows.append({"scenario": sid, "fault": t["target"]["fault"], "targetId": t["target"]["target_id"],
                             "description": t["target"]["description"], "status": t["status"], "detected": t["detected"],
                             "detectingCases": len(t["detectingCases"]), "scoredCases": c["scored"],
                             "failingVerdicts": {k: v for k, v in c.items() if k.startswith("CASE_") and k not in
                                                 ("CASE_PASS", "CASE_DIAGNOSTIC", "CASE_NOT_EXECUTED") and v},
                             "correctTargetStatus": corr["status"], "correctTargetScored": corr["counts"]["scored"],
                             "correctTargetPassed": corr["counts"]["CASE_PASS"]})
        neg["runs"][name] = {"faultsDetected": det, "faultsTotal": tot,
                             "survivingIncorrectTargets": [x for sid in catalog.SCENARIO_IDS for x in res[sid]["survivingIncorrectTargets"]],
                             "controls": rows}
    for rnd in sorted(root.glob("mutation-round*.json")):
        mu = json.loads(rnd.read_text())
        neg.setdefault("evaluatorMutation", {})[rnd.stem] = {k: mu[k] for k in ("total", "killed", "survived", "invalid")}
    (docs / "D02_SCENARIO_COVERAGE_MATRIX.json").write_text(json.dumps(matrix, indent=1) + "\n")
    (docs / "D02_NEGATIVE_CONTROL_RESULTS.json").write_text(json.dumps(neg, indent=1) + "\n")
    print(json.dumps({k: {"detected": v["faultsDetected"], "total": v["faultsTotal"]} for k, v in neg["runs"].items()}),
          [ (s["id"], s["uncoveredDirectiveAspects"]) for s in matrix["scenarios"] if s["uncoveredDirectiveAspects"]])


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
