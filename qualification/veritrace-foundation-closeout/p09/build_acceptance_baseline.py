#!/usr/bin/env python3
"""Build the P09 observable-acceptance baseline from the canonical registers.

Standard library only; reads the repository, writes two files:
  P09_ACCEPTANCE_BASELINE.json   denominators, mandatory sets, per-requirement and
                                 per-story obligations, unresolved prerequisites
  P09_ACCEPTANCE_TRACEABILITY.csv one row per behavioral scenario (465)

Nothing here invents an acceptance criterion. Every obligation is copied or
derived by identifier join from an approved P01/P05/P07/P08 record, and every
row keeps the canonical execution status PLANNED_NOT_EXECUTED.

Usage: python3 -I build_acceptance_baseline.py --repo <checkout> --out-dir <dir>
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path

SOURCES = {
    "requirements": "docs/requirements/OFFICIAL_REQUIREMENTS_REGISTER.json",
    "stories": "docs/product/USER_STORY_REGISTER.json",
    "scenarios": "docs/product/STORY_BEHAVIORAL_SCENARIOS.json",
    "capabilities": "docs/product/PRODUCT_CAPABILITY_REGISTER.json",
    "controls": "docs/security/SECURITY_CONTROL_CATALOG.json",
    "blackbox": "docs/testing/BLACK_BOX_SCENARIO_CATALOG.json",
    "experiments": "docs/research/SCIENTIFIC_EXPERIMENT_CATALOG.json",
    "architecture": "docs/architecture/MASTER_ARCHITECTURE_V3.0.json",
    "roadmap": "docs/architecture/ENGINEERING_ROADMAP.json",
    "blocked": "docs/product/BLOCKED_STORIES_REGISTER.json",
    "graph": "docs/product/STORY_DEPENDENCY_GRAPH.json",
    "dor": "docs/product/DEFINITION_OF_READY.md",
    "dod": "docs/product/DEFINITION_OF_DONE.md",
}

DOD_DIMENSIONS = [
    "Functional conformance", "Unit and integration behavior", "Authorization, isolation and security",
    "Failure and recovery", "Genuine external effect", "Scientific, performance and independent evidence",
    "Trace and documentation",
]


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    ap.add_argument("--out-dir", required=True)
    a = ap.parse_args()
    repo = Path(a.repo)
    out = Path(a.out_dir)
    L = {k: json.loads((repo / v).read_text(encoding="utf-8")) for k, v in SOURCES.items() if v.endswith(".json")}

    reqs = L["requirements"]["requirements"]
    stories = L["stories"]["stories"]
    scen = L["scenarios"]["scenarios"]
    controls = L["controls"]["controls"]
    bbs = L["blackbox"]["scenarios"]
    exps = L["experiments"]["experiments"]
    gates = L["architecture"]["releaseGates"]
    blocked = L["blocked"]
    road = {p["id"]: p for p in L["roadmap"]["phases"]}

    story_by = {s["id"]: s for s in stories}
    scen_by_story = defaultdict(list)
    for x in scen:
        scen_by_story[x["storyId"]].append(x)

    # Requirement -> stories / scenarios / controls / black-box / experiments (identifier joins only).
    req_rows = []
    for r in reqs:
        rid = r["requirement_id"]
        st = [s["id"] for s in stories if rid in s["relatedRequirementIds"]]
        sc_ids = sorted({x["id"] for sid in st for x in scen_by_story[sid]})
        req_rows.append({
            "id": rid, "title": r["requirement_title"], "classification": r["classification"],
            "competitionMandatory": r["competition_mandatory"], "internalMandatory": r["internal_mandatory"],
            "priority": r["priority"], "source": f'{r["source_id"]} {r["source_version"]} {r["source_location"]}',
            "acceptanceCriterion": r["acceptance_criteria"], "validationMethod": r["validation_method"],
            "evidenceRequired": r["evidence_required"],
            "engineeringPhases": r["engineering_phases"],
            "stories": st, "scenarioCount": len(sc_ids),
            "controls": sorted(c["id"] for c in controls if rid in c.get("requirements", [])),
            "blackBox": sorted(b["id"] for b in bbs if rid in b.get("requirements", [])),
            "experiments": sorted(e["id"] for e in exps if rid in e.get("requirements", [])),
            "verificationStatus": r["verification_status"],
        })

    # Story obligations.
    issue_by = {i["id"]: i for i in blocked["issues"]}
    story_rows = []
    for s in stories:
        cats = Counter(x["category"] for x in scen_by_story[s["id"]])
        fe = s["requiredFutureEvidence"]
        story_rows.append({
            "id": s["id"], "epic": s["epicId"], "title": s["title"], "priority": s["priority"],
            "module": s["responsibleModule"], "readinessStatus": s["readinessStatus"],
            "implementationPhase": s["implementationPhase"], "validationPhases": s["validationPhases"],
            "requirements": s["relatedRequirementIds"], "capabilities": s["relatedCapabilityIds"],
            "scenarioIds": s["preliminaryScenarioIds"], "scenarioCategories": dict(sorted(cats.items())),
            "securityControls": sorted({o["controlId"] for o in s["securityObligations"] if "controlId" in o}),
            "blackBox": fe.get("blackBoxIds", []), "experiments": fe.get("experimentIds", []),
            "externalProofRequired": fe.get("externalProofRequired"), "evidenceSubject": fe.get("subject"),
            "evidenceArtifacts": fe.get("artifacts", []), "releaseGates": s["releaseGateIds"],
            "designDecisions": s["designDecisions"],
            "externalContracts": [{"id": c["id"], "requiredEvidence": c.get("requiredEvidence")} if isinstance(c, dict) else {"id": c} for c in s["externalContractDependencies"]],
            "otherPrerequisites": s["otherPrerequisites"],
            "canonicalPhasePrerequisites": s["canonicalPhasePrerequisites"],
            "inheritedExternalStoryDependencies": s["inheritedExternalStoryDependencies"],
        })

    # Scenario traceability rows.
    trace_rows = []
    for x in scen:
        s = story_by[x["storyId"]]
        fe = s["requiredFutureEvidence"]
        blockers = s["designDecisions"] + [c["id"] if isinstance(c, dict) else c for c in s["externalContractDependencies"]] + s["otherPrerequisites"]
        trace_rows.append({
            "scenario_id": x["id"], "story_id": s["id"], "category": x["category"],
            "category_meaning": L["scenarios"]["categories"][x["category"]], "story_priority": s["priority"],
            "module": s["responsibleModule"], "requirements": ";".join(s["relatedRequirementIds"]),
            "capabilities": ";".join(s["relatedCapabilityIds"]),
            "security_controls": ";".join(sorted({o["controlId"] for o in s["securityObligations"] if "controlId" in o})),
            "black_box": ";".join(fe.get("blackBoxIds", [])), "experiments": ";".join(fe.get("experimentIds", [])),
            "release_gates": ";".join(s["releaseGateIds"]), "evidence_items": len(x["evidence"]),
            "external_proof_required": fe.get("externalProofRequired"),
            "story_readiness": s["readinessStatus"], "blockers": ";".join(blockers),
            "phase_prerequisites": ";".join(s["canonicalPhasePrerequisites"]),
            "execution_status": x["executionStatus"],
        })

    # Prerequisites that prevent formal P09 acceptance.
    prereq = {
        "canonicalPhaseDependencies": {d: road[d]["status"] for d in road["P09"]["dependencies"]},
        "roadmapAcceptanceCriterion": road["P09"]["acceptanceCriteria"],
        "acceptanceIdentifierNamespace": "NONE APPROVED. No AC-P09-* identifiers exist in any canonical record; F02 records P09 acceptance identifiers as BLOCKED.",
        "gateContextFromP08": blocked["gateContext"],
        "blockingIssues": [
            {"id": i["id"], "kind": i["kind"], "title": i["title"], "status": i["status"],
             "directStories": len(i.get("directStoryIds", [])), "owningPhases": i.get("owningPhases")}
            for i in blocked["issues"]
        ],
        "storyReadiness": dict(Counter(s["readinessStatus"] for s in stories)),
    }

    mand_req = [r for r in reqs if r["competition_mandatory"] or r["internal_mandatory"]]
    baseline = {
        "record": "P09_OBSERVABLE_ACCEPTANCE_BASELINE",
        "status": "PREPARED — not a P09 acceptance decision; P09 remains NOT_READY on its canonical P04 prerequisite",
        "generatedBy": "qualification/veritrace-foundation-closeout/p09/build_acceptance_baseline.py",
        "sourceDigests": {k: sha256(repo / v) for k, v in SOURCES.items()},
        "denominators": {
            "requirements": len(reqs),
            "requirementsCompetitionMandatory": sum(1 for r in reqs if r["competition_mandatory"]),
            "requirementsInternalMandatory": sum(1 for r in reqs if r["internal_mandatory"]),
            "requirementsMandatoryEither": len(mand_req),
            "requirementsByClassification": dict(sorted(Counter(r["classification"] for r in reqs).items())),
            "stories": len(stories),
            "storiesByPriority": dict(sorted(Counter(s["priority"] for s in stories).items())),
            "scenarios": len(scen),
            "scenariosByCategory": dict(sorted(Counter(x["category"] for x in scen).items())),
            "scenarioCategoryMeaning": L["scenarios"]["categories"],
            "scenarioEvidenceItems": sum(len(x["evidence"]) for x in scen),
            "capabilities": len(L["capabilities"]["capabilities"]),
            "securityControls": len(controls),
            "blackBoxScenarios": len(bbs),
            "experiments": len(exps),
            "releaseGates": len(gates),
            "genuineIntegrations": L["architecture"]["requiredGenuineIntegrations"],
            "storiesRequiringExternalProof": sum(1 for s in stories if s["requiredFutureEvidence"].get("externalProofRequired")),
            "storiesWithBlackBox": sum(1 for s in stories if s["requiredFutureEvidence"].get("blackBoxIds")),
            "storiesWithExperiments": sum(1 for s in stories if s["requiredFutureEvidence"].get("experimentIds")),
            "definitionOfDoneDimensions": DOD_DIMENSIONS,
        },
        "coverage": {
            "requirementsWithoutStory": [r["id"] for r in req_rows if not r["stories"]],
            "mandatoryRequirementsWithoutStory": [r["id"] for r in req_rows if not r["stories"] and (r["competitionMandatory"] or r["internalMandatory"])],
            "storiesWithoutScenario": [s["id"] for s in stories if not scen_by_story[s["id"]]],
            "storiesMissingCategoryA_C_D": [s["id"] for s in stories if not {"A", "C", "D"} <= {x["category"] for x in scen_by_story[s["id"]]}],
            "controlsNotReferencedByStory": sorted({c["id"] for c in controls} - {c for s in story_rows for c in s["securityControls"]}),
            "blackBoxNotReferencedByStory": sorted({b["id"] for b in bbs} - {b for s in story_rows for b in s["blackBox"]}),
            "experimentsNotReferencedByStory": sorted({e["id"] for e in exps} - {e for s in story_rows for e in s["experiments"]}),
        },
        "releaseGates": gates,
        "unresolvedPrerequisites": prereq,
        "requirements": req_rows,
        "stories": story_rows,
    }
    out.mkdir(parents=True, exist_ok=True)
    (out / "P09_ACCEPTANCE_BASELINE.json").write_text(json.dumps(baseline, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    with open(out / "P09_ACCEPTANCE_TRACEABILITY.csv", "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(trace_rows[0].keys()), lineterminator="\n")
        w.writeheader()
        w.writerows(trace_rows)
    print(json.dumps({"denominators": {k: v for k, v in baseline["denominators"].items() if isinstance(v, int)},
                      "coverage": {k: len(v) for k, v in baseline["coverage"].items()}}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
