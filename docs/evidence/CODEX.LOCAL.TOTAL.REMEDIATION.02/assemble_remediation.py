"""Create the remediation evidence revision without altering sealed prior records."""

import ast
from collections import Counter
import json
from pathlib import Path

from candidate_checks import BASE, BRANCH, HERE, PRIOR, ROOT, digest, read, verify_seal


def write(name, value):
    (HERE / name).write_text(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
                             encoding="utf-8", newline="\n")


def markdown(name, lines):
    (HERE / name).write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def reference(name, directory=HERE):
    path = directory / name
    return {"path": (path.relative_to(ROOT).as_posix() if path.is_relative_to(ROOT) else str(path)),
            "sha256": digest(path.read_bytes())}


def location(file, symbol):
    path = ROOT / file
    if path.suffix == ".py":
        node = next(part for part in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
                    if isinstance(part, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and part.name == symbol)
        return {"file": file, "symbol": symbol, "lineRange": [node.lineno, node.end_lineno]}
    return {"file": file, "symbol": symbol,
            "lineRange": [i for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1) if symbol in line]}


APP = "product/src/veritrace/"
SOC = APP + "soc_detection.py"
AI = APP + "ai_execution.py"
FRONT = "FRONTEND_PUBLICATION_OBSERVATION.json"
PG = "PG_FINAL_OBSERVATION.json"
REF = "PG_REFERENCE_OBSERVATION.json"
BROWSE = "ACCESSIBILITY_PUBLICATION_REPLAY.json"
GENUINE = "GENUINE_READ_ONLY_OBSERVATION_2.json"

# Preserves the original class and cause in the prior problem register. Each
# entry here records the new scoped verification and the remaining acceptance.
CHANGES = {
    11: ("INTEGRATION_REQUIRED", "PENDING",
         "Existing login throttling passed regression. Product ML availability now uses the shared coordinator.",
         "Login failure accounting still has process scope. The real isolated NLP worker handshake under RL-08 and R7 is pending.",
         "Integrate shared login accounting and prove authorized NLP admission across workers including expiration and confirmed termination.",
         [(APP + "identity.py", "login"), (AI, "MLExecution")]),
    12: ("INTEGRATION_REQUIRED", "PARTIAL_VERIFIED",
         "The normal ML API charged one tenant byte budget, deduplicated submissions and rejected over-capacity work. A refused completion rolled back the job result and allowlisted audit.",
         "Shared admission for real model work and NLP still requires approved configuration and separate worker recovery evidence.",
         "Qualify the approved quota profile, real worker cancellation and drained capacity across hosts.",
         [(AI, "run_once"), (APP + "migrations/0010_shared_resource_admission.sql", "CREATE FUNCTION vt_adm.complete")]),
    13: ("INTEGRATION_REQUIRED", "PARTIAL_VERIFIED",
         "The API bound the exact published vault bytes, evidence version and canonical unit to a stored ML job and validated result. A contradictory unit failed before any durable admission.",
         "Inference features and the scored binding require a vetted executable model and authorized verification input.",
         "Run mandatory evidence and feature binding through a vetted ML model under the approved F02 profile.",
         [(APP + "ai_inputs.py", "prepare"), (AI, "submit")]),
    15: ("BLOCKED_POLICY", "BLOCKED_POLICY",
         "The retained encryption mechanism evidence remains applicable to its fixture profile. Production vault activation requires PD-04.",
         "Owner approval for key custody, recovery, rotation, revocation and activation is pending.",
         "Choose the owner-approved encryption profile and qualify legacy reads, key rotation, loss and application-consistent restore before enabling it.",
         [(APP + "storage.py", "ObjectStore")]),
    16: ("BLOCKED_POLICY", "BLOCKED_POLICY",
         "Engine I reference checks remain scoped to their approved inputs. The new ML outcome contains no inference decision.",
         "OD-I-8 and formal P32 authorization remain open.",
         "Obtain OD-I-8 and replay the original Engine I comparator protocol on approved bounded inputs.",
         []),
    17: ("MISSING_IMPLEMENTATION", "FIXED_AND_VERIFIED_SCOPED",
         "Engine H reconstructs the same classifications from PostgreSQL after restart and persists the resolved successor plus original confirmed lineage. Rollback and a foreign tenant were checked.",
         "Production collector enrolment, grace, heartbeat and capacity criteria await PD-03, PD-08 and independent original-protocol acceptance.",
         "Qualify the owner-approved observation sources and untouched gap ground truth at the P26 boundary.",
         [(APP + "soc_gaps.py", "DurableGaps"), (APP + "migrations/0011_soc_execution.sql", "CREATE TABLE vt.soc_gap_input")]),
    18: ("INTEGRATION_REQUIRED", "PARTIAL_VERIFIED",
         "PostgreSQL and normal HTTP cover event revision intake, separated rule approval, leased single-event evaluation, alert deduplication, incident creation and tenant-local CTI admission.",
         "Window evaluation, full incident review and handoff, CTI matching and source adjudication revisions are pending.",
         "Extend the qualified repository paths to coverage-bound evaluation, incident adjudication and CTI correlation under the published contracts.",
         [(SOC, "evaluate_claimed_event"), (APP + "soc_incidents.py", "open_incident"), (APP + "cti_records.py", "cti_operation")]),
    19: ("INTEGRATION_REQUIRED", "PARTIAL_VERIFIED",
         "The API persists exact model and evidence identifiers and produces an IN-06 validated MODEL_UNAVAILABLE result through shared admission and fenced completion.",
         "Real inference, model promotion, independent review, NLP runtime integration and genuine LLM remain open. PD-06 and PD-07 remain unresolved.",
         "Qualify a vetted ML model and review flow first. Keep NLP and LLM gates separate.",
         [(AI, "MLExecution"), (APP + "api_ai.py", "infer")]),
    21: ("BLOCKED_POLICY", "BLOCKED_POLICY",
         "Custody and signature regression passed under the existing laboratory interpretation.",
         "PD-02 and PD-04 remain open for attestation, signed custody, retention and authority.",
         "Obtain policy approval and check attestation, signer independence, chain continuity and controlled disclosure.",
         [(APP + "custody.py", "CustodyService")]),
    22: ("MISSING_IMPLEMENTATION", "PARTIAL_VERIFIED",
         "All sixteen dashboard sections were retained. The inventory now accurately describes the partial incident, SOC, CTI and ML APIs.",
         "Six live sections still need complete data interfaces and qualified UI bindings.",
         "Qualify list/query and result contracts first, then bind tenant-scoped dashboard views and replay browser assertions.",
         [("product/frontend/src/live/domain/inventory.ts", "export const INVENTORY")]),
    25: ("BLOCKED_RUNTIME", "PARTIAL_VERIFIED",
         "The hash-locked fixture recorded PyCA 51.0.1, wheel OpenSSL 4.1.1, and Ubuntu OpenSSL package 3.0.13-0ubuntu3.15.",
         "The owner-controlled deployment inventory and version-matched system-library qualification remain pending.",
         "Compare Ubuntu package revisions against the supported vendor patch level in a separately authorized deployment window.",
         []),
    26: ("BLOCKED_EXTERNAL", "BLOCKED_EXTERNAL",
         "The B03 research lock and historical benchmark evidence were retained. The active product contains no B03 cache activation.",
         "A vendor-supported replacement compatible with the frozen research protocol is required.",
         "Preserve the original comparator and qualify a separately versioned replacement and data-minimization profile.",
         []),
    27: ("BLOCKED_EXTERNAL", "BLOCKED_EXTERNAL",
         "The retained Compellio runtime was verified by hash for the read-only two-transaction restoration.",
         "Compellio must supply a supported Registry build with equivalent wire and byte contracts.",
         "Qualify the supplied upgrade against both exact raw routes, receipt JSON and historical preserved records in an isolated fixture.",
         []),
    30: ("BLOCKED_EXTERNAL", "BLOCKED_EXTERNAL",
         "The restored genuine CREATE at version 1 was VERIFIED. The baseline structured wrong-version regression passed.",
         "Supported genuine historical version and event semantics require a pinned upstream contract with authorized evidence.",
         "Retain fail-closed behavior while qualifying representative upstream historical versions and exact receipts.",
         [("product/src/veritrace_verify/mec04.py", "_registry_crosscheck")]),
    31: ("INTEGRATION_REQUIRED", "PARTIAL_VERIFIED",
         "The normal GET route returns durable BCBCTI observations and their upstream classification under tenant scope. The reference replay passed.",
         "Full intent, result reconciliation and approved genuine BCBCTI observation are pending.",
         "Connect the qualified tracker to exact pre-existing status IDs and read-only upstream access under the approved scope.",
         [(APP + "api_bcbcti.py", "tracking")]),
    32: ("INTEGRATION_REQUIRED", "PARTIAL_VERIFIED",
         "The cumulative checkpoint has an exact product tree and scoped backend, frontend, component and genuine standalone-verifier qualification.",
         "Original remaining integration, canonical phase dependencies and independent evaluation keep release readiness open.",
         "Close the remaining runtime contracts and freeze the resulting candidate for D01-D03 and P38 evaluators.",
         [(APP + "api.py", "create_app")]),
}


def test_counts(collected, executed=None, *, deselected=0):
    executed = collected if executed is None else executed
    return {"collected": collected, "executed": executed, "passed": executed, "failed": 0, "skipped": 0,
            "deselected": deselected, "blocked": 0, "notExecuted": collected - executed}


def assemble():
    gate = read("CANDIDATE_COMMITTED_QUALIFICATION.json")
    commit, tree = gate["candidate"], gate["productTree"]
    backend, frontend, browser, replay, genuine = (read(name) for name in (PG, FRONT, BROWSE, REF, GENUINE))
    original = read("TOTAL_PROBLEM_REGISTER.json", PRIOR)["records"]
    deployment = read("PUBLICATION_OBSERVATION.json") if (HERE / "PUBLICATION_OBSERVATION.json").is_file() else {}
    published = deployment.get("remoteCommit") == commit
    publication = "PUBLISHED_AND_REMOTE_VERIFIED" if published else "QUALIFIED_LOCAL_CHECKPOINT"
    candidate = {"commit": commit, "productTree": tree, "branch": BRANCH, "publication": publication}
    code = chr(96)
    assert len(original) == 32 and len(CHANGES) == 16
    cases = backend["results"]["cases"]
    old_ids = read("F05_AUDIT_ADMISSION_AFTER.json", PRIOR)["results"]["cases"].keys()
    assert old_ids <= cases.keys() and len(old_ids) == 536
    reference_cases = replay["results"]["cases"]
    assert set(reference_cases) == set(read("SOC_REFERENCE_REPLAY.json", PRIOR)["results"]["cases"])
    assert all(outcome == "PASS" for outcome in reference_cases.values()) and all(outcome == "PASS" for outcome in cases.values())
    browser_cases = browser["observedCases"]
    assert browser["status"] == "PASS" and len(browser_cases) == 25
    assert genuine["status"] == "PASS" and genuine["observation"]["report"]["disposition"] == "VERIFIED"
    results = {
        "backend": test_counts(len(cases)) | {"preservedCaseIds": len(old_ids), "newCaseIds": sorted(cases.keys() - old_ids),
                                             "versions": backend["versions"], "evidence": reference(PG)},
        "vitest": test_counts(657) | {"evidence": reference(FRONT)},
        "playwright": test_counts(740, len(browser_cases), deselected=740 - len(browser_cases))
                      | {"profile": "TARGETED_SYNTHETIC_DESKTOP", "evidence": reference(BROWSE)},
        "publishedReferenceProtocols": test_counts(len(reference_cases)) | {"evidence": reference(REF)},
    }
    write("INTEGRATED_REGRESSION_RESULTS.json", {
        "candidate": candidate, "resultsBySuite": results,
        "historicalAccessibility": {"passedPreviously": 310, "publishedProjectExclusions": 8, "baselineDenominator": 318,
                                    "latestTargetedReplay": 25, "replayAddsNoHistoricalPasses": True},
        "typescript": frontend["gates"]["typescript"]["status"], "productionBuild": frontend["gates"]["productionBuild"]["status"],
        "executionScope": "Synthetic PostgreSQL, controlled frontend and mapped component protocols were executed independently.",
        "genuineVerifier": reference(GENUINE), "independentP38Evidence": "NOT_EXECUTED",
    })
    before_lint = read("FRONTEND_LINT_FOLLOWUP.json", PRIOR)
    changes = {
        "src/app/AppContext.tsx": "Apply the fixture scenario in the committed lifecycle and retain the adapter instance.",
        "src/app/SearchPalette.tsx": "Bind asynchronous results and list selection to the active query.",
        "src/app/useView.ts": "Associate asynchronous data with the exact request identity during rendering.",
        "src/components/ui/Dialog.tsx": "Use the current dismissal callback and retain trigger focus restoration.",
        "src/data/canonical/canonical.generated.ts": "Remove the unused blanket lint directive from the generator and output.",
        "src/domain/a04/auditChain.ts": "Remove an assignment whose value is overwritten.",
        "src/domain/a04/verifier.ts": "Remove redundant initial assignments and preserve branch-specific validation.",
        "src/domain/provenanceGraph.ts": "Use explicit statements when mutating the traversal set.",
        "src/live/api/decode.ts": "Remove the redundant regular-expression escape.",
        "src/sections/AuditSection.tsx": "Derive the pending projection from the active request.",
        "src/sections/IndependentVerificationSection.tsx": "Bind verifier state to the chosen package and verification input.",
        "src/sections/ProvenanceSection.tsx": "Perform timing outside render and retain the accessible pending state.",
        "src/sections/SimulatedActionDialog.tsx": "Reset the controlled form at its dialog lifetime boundary.",
        "src/sections/sections.a02.test.tsx": "Remove an unused argument while preserving the renderer and test assertions.",
        "tools/session/build-unit.mjs": "Replace an unused conditional expression with explicit control flow.",
    }
    assert all(item["file"] in changes for item in before_lint["findings"])
    write("ESLINT_CORRECTION_RESULTS.json", {
        "candidate": candidate, "before": {"errors": before_lint["errors"], "warnings": before_lint["warnings"]},
        "after": frontend["lint"], "diagnostics": [item | {"correction": changes[item["file"]]} for item in before_lint["findings"]],
        "beforeEvidence": reference("FRONTEND_LINT_FOLLOWUP.json", PRIOR), "afterEvidence": reference(FRONT),
        "testEvidence": reference(BROWSE), "apiContractSha256": gate["activeFrontendContractSha256"],
    })
    soc_ids = [case for case in cases if "test_soc_persistence::" in case or "test_durable_soc_gaps::" in case]
    ai_ids = [case for case in cases if any(name in case for name in ("test_durable_ai_execution::",
              "test_ai_vault_binding::", "test_admission_persistence::"))]
    write("DURABLE_SOC_EXECUTION_RESULTS.json", {
        "candidate": candidate, "status": "PARTIAL_VERIFIED",
        "passed": ["Tenant-scoped event intake and history", "Restart-consistent Engine H and preserved gap lineage",
                   "Approved rule lifecycle and leased exact-event evaluation", "Alert deduplication", "Incident opening and read",
                   "Immutable local CTI version and quarantine receipt", "Retained BCBCTI status read"],
        "remaining": ["Window evaluation dispatch", "Complete incident review and transitions", "CTI match and staleness workers",
                      "Approved coverage and collector policies", "Complete BCBCTI reconciliation"],
        "caseIds": sorted(soc_ids), "backend": reference(PG), "reference": reference(REF), "genuineExternalWrites": 0,
    })
    write("DURABLE_AI_EXECUTION_RESULTS.json", {
        "candidate": candidate, "status": "PARTIAL_ML_AVAILABILITY_VERIFIED",
        "passed": ["Exact published evidence version and raw bytes", "Tenant and request-owner checks",
                   "Immutable model and configuration digests", "Shared byte and queue quotas with idempotent admission",
                   "Transactional lease, fenced completion, rollback and restart", "Validated MODEL_UNAVAILABLE envelope",
                   "Append-only job history and hash-chained audit"],
        "transition": ["REQUESTED", "QUEUED", "RUNNING", "UNAVAILABLE"], "caseIds": sorted(ai_ids),
        "unexecuted": ["Model inference and promotion", "Human review of model output", "Shared login admission",
                       "Isolated multi-process NLP", "Genuine LLM generation"],
        "ownerDecisions": ["PD-06", "PD-07", "OD-I-8"], "guard": ["RL-08", "R7"], "evidence": reference(PG),
    })
    findings = [
        {"id": "REMEDIATION02-01", "observation": "SOC outcomes violated the existing product audit vocabulary.",
         "correction": "Map canonical outcomes and keep the domain outcome in audit detail.",
         "before": reference("PG_SOC_OBSERVATION.json"), "after": reference(PG), "state": "VERIFIED"},
        {"id": "REMEDIATION02-02", "observation": "The first gap projection omitted the prior-to-successor lineage.",
         "correction": "Persist the original confirmed parent and its resolved successor.",
         "before": reference("PG_SOC_RETRY_OBSERVATION.json"), "after": reference(PG), "state": "VERIFIED"},
        {"id": "REMEDIATION02-03", "observation": "The fixture lacked authentication for the dedicated ML worker.",
         "correction": "Use a PostgreSQL host rule limited to the disposable test database and role.",
         "before": reference("PG_SOC_AI_OBSERVATION.json"), "after": reference(PG), "state": "VERIFIED"},
        {"id": "REMEDIATION02-04", "observation": "The SQL rule adapter sent JSON for PostgreSQL arrays and conflated two scan signatures.",
         "correction": "Use typed array binds and the existing service boundary between repository and transaction.",
         "before": [reference("PG_SOC_AI_RETRY_OBSERVATION.json"), reference("PG_SOC_AI_DEBUG_OBSERVATION.json")],
         "after": reference(PG), "state": "VERIFIED"},
        {"id": "REMEDIATION02-05", "observation": "The first read-only Registry copy lacked group traverse permission and returned 404.",
         "correction": "Restore the qualified group permission on the temporary directory. The copied records retain read-only modes.",
         "before": reference("GENUINE_READ_ONLY_OBSERVATION_1.json"), "after": reference(GENUINE), "state": "VERIFIED"},
        {"id": "REMEDIATION02-06", "observation": "The frontend inventory described newly mounted partial APIs as entirely absent.",
         "correction": "Identify the available operations and the dependencies of each live view.",
         "before": reference("FRONTEND_FINAL_OBSERVATION.json"), "after": reference(FRONT), "state": "VERIFIED"},
    ]
    baseline_dispositions = Counter(row["FINAL_DISPOSITION"] for row in original)
    preserved = [row["PROBLEM_ID"] for row in original if int(row["PROBLEM_ID"].split("-")[1]) not in CHANGES]
    assert len(preserved) == 16
    revised = []
    for item in original:
        number = int(item["PROBLEM_ID"].split("-")[1])
        if number not in CHANGES:
            continue
        category, disposition, actual, blocker, acceptance, symbols = CHANGES[number]
        coverage = [reference(PG)]
        if number in (22, 32):
            coverage.extend([reference(FRONT), reference(BROWSE)])
        if number in (27, 30, 32):
            coverage.append(reference(GENUINE))
        if number in (17, 18, 31):
            coverage.append(reference(REF))
        revised.append({
            "problemId": item["PROBLEM_ID"], "problem": item["PROBLEM_NAME"], "phases": item["AFFECTED_PHASE"],
            "requirements": item["REQUIREMENT_ID"], "classification": category, "priorDisposition": item["FINAL_DISPOSITION"],
            "priorLocation": {"file": item["FILE_PATH"], "symbol": item["FUNCTION_OR_CLASS"], "lineRange": item["LINE_RANGE"]},
            "rootCause": item["ROOT_CAUSE"], "before": item["ACTUAL_BEHAVIOR"],
            "locations": [location(*pair) for pair in symbols], "correctionAndAfter": actual,
            "regressionEvidence": coverage, "candidate": candidate, "integrationStatus": disposition,
            "remainingBlocker": blocker, "requiredDecisionOrEvidenceAndTest": acceptance,
            "responsibleOwner": item["RESPONSIBLE_OWNER"], "formalAcceptance": "RETAINED_CANONICAL_STATUS",
            "boundedAlternative": ("Retain the qualified synthetic or historical scope while the remaining approval is obtained."
                                   if category.startswith("BLOCKED") else
                                   "Retain the documented availability boundary for pending operations."),
        })
    write("REMAINING_16_PROBLEM_CLOSURE_MATRIX.json", {
        "candidate": candidate, "originalRegister": reference("TOTAL_PROBLEM_REGISTER.json", PRIOR),
        "prior32Dispositions": baseline_dispositions, "preservedProblemIds": preserved,
        "remaining16": revised, "newFindings": findings,
    })

    phases_name = "CANONICAL_P01_P40_VALIDATION_MATRIX.json"
    phase = read(phases_name, PRIOR)
    phase_evidence = {
        "P11": (PG, "Forward migrations 0011 and 0012 use the existing PostgreSQL migration owner and tenant context."),
        "P13": (PG, "The added API operations enforce tenant scope and current capability grants."),
        "P22": (GENUINE, "A read-only restore verified the existing genuine version-1 Registry binding."),
        "P24": (GENUINE, "Standalone anchored verification returned genuine VERIFIED, exit 0, on the retained package."),
        "P25": (PG, "Event revisions, rule lifecycle, alert correlation and initial incident state are durable in the fixture."),
        "P26": (PG, "Engine H restart, rollback, gap successor and tenant isolation passed in PostgreSQL."),
        "P27": (PG, "Local CTI intake, exact versions, restricted scope and quarantine passed via normal API."),
        "P28": (REF, "BCBCTI reference checks and tenant-scoped retained status reads passed. Full reconciliation is pending."),
        "P29": (PG, "Durable evidence-bound ML availability passed. Model execution, promotion and review remain pending."),
        "P33": (FRONT, "The supported frontend build, typecheck, ESLint and Vitest passed. The targeted browser replay passed."),
        "P34": (PG, "Normal product operations passed in the integrated synthetic scope."),
        "P35": (PG, "The regression used a fresh hash-locked Python environment and current synthetic role checks."),
        "P36": (REF, "The published Engine H, CTI and BCBCTI protocols were replayed. The full canonical experiments remain open."),
        "P38": (BROWSE, "The author-run browser regression is scoped engineering evidence. Independent human evaluation is pending."),
    }
    assert len(phase["phases"]) == 40 and phase["formallyAcceptedPhases"] == ["P01", "P05", "P07", "P08"]
    for row in phase["phases"]:
        pid = row["phaseId"]
        row["reviewedAgainst"] = candidate
        if pid in phase_evidence:
            file, explanation = phase_evidence[pid]
            row["remediationEvidence"] = reference(file)
            row["remediationObservation"] = explanation
        if pid in {"P25", "P26", "P27", "P28", "P29", "P33"}:
            row["implementationStatus"] = "INTEGRATED_SCOPED_IMPLEMENTATION"
            row["integrationStatus"] = "CONSOLIDATED_PRODUCT_SUBSET"
    phase["remediationCheckpoint"] = candidate | {"previous": reference(phases_name, PRIOR)}
    write(phases_name, phase)
    gates_name = "RELEASE_GATE_VALIDATION.json"
    gates = read(gates_name, PRIOR)
    gates["remediationCheckpoint"] = candidate | {"previous": reference(gates_name, PRIOR)}
    additions = {2: GENUINE, 3: REF, 4: PG, 5: PG, 6: BROWSE}
    for index, gate_row in enumerate(gates["gates"], 1):
        gate_row["candidateReview"] = candidate
        if index in additions:
            gate_row["currentScopedEvidence"] = reference(additions[index])
    assert gates["gatesPassed"] == 0 and len(gates["gates"]) == 7
    write(gates_name, gates)

    f05_name = "F05_CORRECTIVE_REQUIREMENTS_STATUS.json"
    f05 = read(f05_name, PRIOR)
    f05["candidateCommit"] = commit
    f05["productTree"] = tree
    f05["previous"] = reference(f05_name, PRIOR)
    f05_overlays = {
        "CR-01": ("PARTIAL", "The exact checkpoint includes new durable SOC and ML operations. Remaining module and canonical integration is pending.", PG),
        "CR-02": ("PASS", "New JSON routes use the strict parser. The CTI route tests exact TAXII media negotiation.", PG),
        "CR-03": ("PARTIAL", "Existing login guard retained. Shared ML admission passed. Distributed login accounting and RL-08/R7 remain open.", PG),
        "CR-04": ("PASS", "The integrated vault and restricted-role regressions passed.", PG),
        "CR-05": ("PASS", "The structured signature and trust negative regressions passed.", PG),
        "CR-06": ("PASS", "Scoped approval refusals remain durable and preserve 404 resource visibility.", PG),
        "CR-10": ("PARTIAL", "The exact runtime and frontend locks requalified. Deployment and supported upstream qualification remain open.", PG),
        "CR-12": ("BLOCKED_EXTERNAL", "The retained genuine package verified against the scoped restore. P38 still requires independent human evaluation.", GENUINE),
    }
    for row in f05["records"]:
        if row["id"] in f05_overlays:
            state, explanation, evidence = f05_overlays[row["id"]]
            row["status"], row["observation"] = state, explanation
            row["evidence"] = row["evidence"] + [reference(evidence)]
    assert len(f05["records"]) == 12 and f05["finalF05GatePassed"] is False
    write(f05_name, f05)

    prior_state = read("FINAL_PRESERVATION.json", PRIOR)
    prior_host = ROOT.parents[1]
    preservation = {}
    for label in ("retainedPortablePackage", "historicalWriteInventory", "originalInvalidObservationPreservation",
                  "block29Preservation"):
        item = prior_state[label]
        path = prior_host / item["path"]
        assert digest(path.read_bytes()) == item["sha256"], label
        preservation[label] = item
    official = prior_state["officialSourcesRehashed"]
    for record in official.values():
        assert digest((prior_host / record["path"]).read_bytes()) == record["sha256"]
    minima = [*(backend[key] for key in ("resourcesBefore", "resourcesAfterStartup", "resourcesAfter")),
              *(source[key] for source in (frontend, browser, genuine, replay)
                for key in ("resourcesBefore", "resourcesAfter")), gate["resources"]]
    free, ram = min(sample["diskCFreeBytes"] for sample in minima), min(sample["availablePhysicalBytes"] for sample in minima)
    assert free >= 30 * 2**30 and ram >= 5 * 2**30
    resources = {"status": "PASS_SAMPLED", "minimumDiskCFreeBytes": free, "minimumAvailablePhysicalBytes": ram,
                 "minimumDiskCFreeGiB": round(free / 2**30, 2), "minimumAvailablePhysicalGiB": round(ram / 2**30, 2)}
    original_invalid = json.loads((prior_host / preservation["originalInvalidObservationPreservation"]["path"]).read_bytes())
    published_counts = Counter(row["integrationStatus"] for row in revised)
    summary = {
        "BASELINE_COMMIT": BASE, "FINAL_CANDIDATE_COMMIT": commit, "FINAL_PRODUCT_TREE": tree,
        "ORIGINAL_32_PROBLEM_STATUS": {"originalDispositions": baseline_dispositions, "newDispositionCounts": published_counts,
                                       "scopedNewFix": "PROBLEM-17"},
        "PREVIOUS_16_CORRECTIONS_PRESERVED": preserved,
        "SIX_PENDING_INTEGRATIONS_STATUS": {row["problemId"]: row["integrationStatus"] for row in revised
                                             if row["priorDisposition"] == "FIXED_PENDING_INTEGRATION"},
        "TEN_OPEN_OR_BLOCKED_PROBLEMS_STATUS": {row["problemId"]: row["integrationStatus"] for row in revised
                                                if row["priorDisposition"] != "FIXED_PENDING_INTEGRATION"},
        "NEWLY_DISCOVERED_DEFECTS": findings,
        "REMAINING_TECHNICAL_DEFECTS": [row["remainingBlocker"] for row in revised
                                       if row["integrationStatus"] in ("PENDING", "PARTIAL_VERIFIED")],
        "POLICY_BLOCKERS": {"canonical": read("OPEN_POLICY_DECISIONS.json", PRIOR)["canonicalOpenCount"],
                            "additional": ["OD-I-8", "RL-08/R7 qualification"]},
        "EXTERNAL_BLOCKERS": [row["remainingBlocker"] for row in revised if row["integrationStatus"] == "BLOCKED_EXTERNAL"],
        "ESLINT_ERRORS_BEFORE_AFTER": [20, 0], "ESLINT_WARNINGS_BEFORE_AFTER": [1, 0],
        "TYPESCRIPT_STATUS": "PASS", "PRODUCTION_BUILD_STATUS": "PASS",
        "ACCESSIBILITY_STATUS": {"priorPasses": 310, "projectExclusions": 8, "replayedPasses": 25},
        "DURABLE_SOC_EXECUTION_STATUS": "PARTIAL_VERIFIED", "DURABLE_AI_EXECUTION_STATUS": "PARTIAL_ML_AVAILABILITY_VERIFIED",
        "ACTUAL_INTEGRATED_TEST_RESULTS": results,
        "GENUINE_READ_ONLY_QUALIFICATION": {"disposition": "VERIFIED", "exitCode": 0, "scope": "STANDALONE_EXISTING_PACKAGE",
                                            "evidence": reference(GENUINE)},
        "P01_P40_ACCEPTANCE_STATUS": phase["formallyAcceptedPhases"], "RELEASE_GATE_STATUS": "0/7 PASS",
        "TRACK_A_READINESS": "UNVERIFIED", "TRACK_B_READINESS": "UNVERIFIED",
        "GENUINE_EXTERNAL_WRITE_COUNT": 0, "RESOURCE_FLOORS_STATUS": resources, "PUBLICATION_STATUS": publication,
        "NEXT_EXECUTABLE_ACTION": "Qualify the real shared NLP worker handshake under RL-08 and R7 while pursuing P04 upstream and owner decisions.",
    }
    manifest = {"candidate": candidate, "baselineEvidenceSeal": verify_seal(PRIOR), "qualification": gate,
                "publicationObservation": deployment, "retainedState": preservation | {"originalCanonicalOutcome": original_invalid["originalOutcome"]},
                "officialSources": official, "formalScope": {"phases": 40, "modules": 24, "pillars": 5, "innovations": 6,
                  "requirements": 63, "capabilities": 67, "stories": 104, "scenarios": 465, "entities": 52,
                  "workflows": 25, "interfaces": 33, "stateMachines": 15, "dashboardSections": 16, "engines": 11,
                  "scientificExperiments": 12, "securityControls": 20, "blackBoxScenarios": 18, "releaseGates": 7},
                "finalSummary": summary}
    write("FINAL_CANDIDATE_MANIFEST.json", manifest)

    revisions = {
        "TOTAL_PROBLEM_REGISTER.json": ("REMAINING_16_PROBLEM_CLOSURE_MATRIX.json", "All 32 original identities were retained."),
        "ORIGINAL_32_PROBLEM_CLOSURE_MATRIX.json": ("REMAINING_16_PROBLEM_CLOSURE_MATRIX.json", "Engine H is corrected within the fixture scope. Six originally pending integrations remain staged by scope."),
        "TOTAL_REMEDIATION_LEDGER.json": ("FINAL_CANDIDATE_MANIFEST.json", "Checkpoint identity, prior dispositions and this campaign's write inventory were reconciled."),
        "TOTAL_REMEDIATION_ENGINEERING_REPORT.md": ("TOTAL_REMEDIATION_02_ENGINEERING_REPORT.md", "The earlier report remains the baseline for this candidate revision."),
        "REMAINING_ENGINEERING_ROADMAP.md": ("REMAINING_16_PROBLEM_CLOSURE_MATRIX.json", "Remaining technical work, independent checks, decisions, owners and acceptance tests are recorded."),
        "OPEN_POLICY_DECISIONS.json": ("REMAINING_16_PROBLEM_CLOSURE_MATRIX.json", "PD-01 to PD-08 and OD-I-8 retain their owner-controlled scope."),
        "REMAINING_EXTERNAL_BLOCKERS.json": ("REMAINING_16_PROBLEM_CLOSURE_MATRIX.json", "The candidate has scoped genuine verification. The supported upstream build, historical versions and independent evaluation remain open."),
        "DEPENDENCY_ASSESSMENT.json": ("INTEGRATED_REGRESSION_RESULTS.json", "The locked environment and Ubuntu package revision were observed. Prior advisories were matched to the retained frontend lock."),
        "BEFORE_AFTER_TEST_RESULTS.json": ("REMAINING_16_PROBLEM_CLOSURE_MATRIX.json", "The new defect reproductions and verified corrections point to their exact observations."),
        "NEWLY_DISCOVERED_DEFECTS.json": ("REMAINING_16_PROBLEM_CLOSURE_MATRIX.json", "Incidental fixture, adapter and copy defects were retained with their follow-up results."),
        "FILE_LEVEL_CORRECTION_INVENTORY.json": ("CANDIDATE_COMMITTED_QUALIFICATION.json", "The exact changed product paths and byte identity are recorded."),
        "INTEGRATED_SOURCE_MANIFEST.json": ("FINAL_CANDIDATE_MANIFEST.json", "The exact baseline, immutable sources and new candidate were sealed."),
        "INTEGRATED_REGRESSION_RESULTS.json": ("INTEGRATED_REGRESSION_RESULTS.json", "Suite-specific executed, passed and remaining counts were updated."),
        "QUALIFIED_PUBLICATION_MANIFEST.json": ("FINAL_CANDIDATE_MANIFEST.json", "Qualification and remote observation identify the cumulative product tree."),
        "REGRESSION_AND_MUTATION_RESULTS.json": ("INTEGRATED_REGRESSION_RESULTS.json", "The 536 earlier backend case identities passed. No new independent mutation protocol is claimed."),
        phases_name: (phases_name, "All 40 phases were reviewed under the original acceptance dependencies."),
        "CANONICAL_465_SCENARIO_STATUS.json": (phases_name, "The original 465 formal scenario dispositions remain in force. Scoped new observations are attached to the affected phases."),
        "CANONICAL_ENTITY_COVERAGE.json": ("DURABLE_SOC_EXECUTION_RESULTS.json", "Existing SOC/CTI entities gained a scoped durable path. The AI result scope is recorded separately."),
        "CANONICAL_INTERFACE_VALIDATION.json": ("INTEGRATED_REGRESSION_RESULTS.json", "The new normal HTTP and worker paths were checked inside the isolated product."),
        "CANONICAL_REQUIREMENT_TRACEABILITY.json": ("REMAINING_16_PROBLEM_CLOSURE_MATRIX.json", "The existing stable requirement and phase mappings were retained."),
        "CANONICAL_STATE_MACHINE_VALIDATION.json": ("DURABLE_AI_EXECUTION_RESULTS.json", "SM-12 and shared admission are scoped to unavailable ML. The SOC qualification records the partial lifecycle separately."),
        "CANONICAL_WORKFLOW_VALIDATION.json": ("INTEGRATED_REGRESSION_RESULTS.json", "Product fixture paths and the existing genuine package were observed separately."),
        "DASHBOARD_SECTION_VALIDATION.json": ("ESLINT_CORRECTION_RESULTS.json", "All sixteen sections were retained and unavailable live capabilities are described accurately."),
        "COMPETITION_MANDATORY_CRITERIA_MATRIX.json": (gates_name, "Track A remains unverified. Remaining P03 and P04 upstream criteria retain their original status."),
        "MATHEMATICAL_ENGINE_VALIDATION.json": ("DURABLE_SOC_EXECUTION_RESULTS.json", "Engine H gained a PostgreSQL restart and original-lineage check. The original A-K inventory was retained."),
        "PERFORMANCE_AND_RECOVERY_RESULTS.json": ("INTEGRATED_REGRESSION_RESULTS.json", "Fresh fixture setup, rollback and recovery regressions passed. Approved production capacity evidence is pending."),
        "EXP01_EXP12_SCIENTIFIC_VALIDATION.json": (phases_name, "All twelve methods and comparator decisions were retained. Canonical experiment completion remains open."),
        "SC01_SC20_SECURITY_VALIDATION.json": (f05_name, "All twenty controls retain their formal qualification. Scoped role, admission, audit and verification checks were refreshed."),
        "BB01_BB18_VALIDATION_STATUS.json": (f05_name, "The pre-freeze inventory was retained. Independent humans still own D01-D03 and P38 adjudication."),
        gates_name: (gates_name, "The seven original release criteria were reassessed and zero gates passed."),
    }
    assert len(revisions) == 30

    markdown("TOTAL_REMEDIATION_02_ENGINEERING_REPORT.md", [
        "# VERITRACE TOTAL.REMEDIATION.02",
        "",
        f"Qualified checkpoint {code}{commit}{code} with product tree {code}{tree}{code}. "
        f"The cumulative branch is {code}{BRANCH}{code}. Publication is {publication.lower().replace('_', ' ')}.",
        "",
        "All 536 earlier backend test identities were retained. The current suite passed all 541 cases. "
        "Vitest passed 657 cases and the separate published reference suite passed 80. The Chrome replay passed 25 "
        "selected desktop accessibility cases. The previous 310 accessibility passes and eight published exclusions are preserved.",
        "",
        "ESLint moved from 20 errors and one warning to zero errors and warnings. Strict TypeScript and the Vite production build passed. "
        "Playwright discovered 740 cases and the final campaign executed the selected 25. The dependency check is the retained audit for the exact unchanged lock.",
        "",
        "The standalone verifier returned genuine VERIFIED with exit 0 against the restored block-2 upstream and the original 7,350-byte package. "
        "Both raw routes returned 330 bytes with SHA-256 "
        f"{code}a11971bb2846be209585abf611b6a2a63ebccd12e2acad20d873ccbc02bbe68d{code}. "
        "The first restore returned HTTP 404 because its temporary store lacked group traverse permission. The corrected restore forwarded zero writes.",
        "",
        "## Problem and capability dispositions",
        "",
        "The sixteen previously corrected or reverified problem dispositions are preserved. Of the ten originally open items, "
        "PROBLEM-17 is corrected at the authenticated synthetic Engine H scope. The six originally pending integrations retain their remaining conditions.",
        "",
        "The backend now qualifies event normalization, durable Engine H history, rule activation, single-event correlation, alert deduplication, "
        "initial incident records, exact CTI admission and retained BCBCTI reads. Windowed evaluation, complete incident workflows, CTI correlation and complete "
        "BCBCTI reconciliation remain open.",
        "",
        "The ML API persists the original evidence digest, exact model and policy identity, admission decisions and a validated unavailable result. "
        "Model execution and promotion, human review, shared login accounting, isolated NLP execution and genuine LLM inference remain pending.",
        "",
        "| Problem | Current disposition | Required evidence or implementation |",
        "| --- | --- | --- |",
        *[f"| {entry['problemId']} | {entry['integrationStatus'].lower().replace('_', ' ')} | {entry['remainingBlocker']} |"
          for entry in revised],
        "",
        "## Formal status and preserved evidence",
        "",
        "P01, P05, P07 and P08 retain formal acceptance. The other 36 phases retain their original prerequisites and acceptance obligations. "
        "The release assessment remains 0/7, and readiness is unverified for Track A and Track B. F05 CR-01 through CR-12 were reconciled. "
        "The full original experiment protocols, independent human evaluations and owner decisions remain open as recorded in the phase and gate matrices.",
        "",
        "The earlier 102-file evidence seal, package, historical Windows preservation record and original INVALID observation rehashed correctly. "
        "PostgreSQL remained stopped during genuine verification. Both genuine TAR allowances remain exhausted. There were zero new Registry writes, "
        "chain transactions or STIX submissions.",
        "",
        f"The recorded qualification samples bottomed out at {resources['minimumDiskCFreeGiB']:.2f} GiB free on C "
        f"and {resources['minimumAvailablePhysicalGiB']:.2f} GiB available RAM. Both campaign WSL distributions were stopped at closeout.",
        "",
        "The complete required summary fields, exact candidate checks and publication observation are in the "
        "[candidate manifest](FINAL_CANDIDATE_MANIFEST.json).",
    ])
    markdown("CODEX_LOCAL_READ_ONLY_HANDOFF.md", [
        "# VERITRACE read-only handoff",
        "",
        f"Use checkpoint {code}{commit}{code} with product tree {code}{tree}{code} and the existing VERITRACE-LAB laboratory. "
        "This qualification covers the retained workflow under the standalone anchored verifier.",
        "",
        f"The package has 7,350 bytes and SHA-256 {code}{genuine['packageSha256']}{code}. "
        f"The independently retained public trust configuration has SHA-256 {code}{genuine['trustSha256']}{code}.",
        "",
        "The original closeout inventories identify the chain through block 2, three Registry storage files, the two successful transactions and the original INVALID observation. "
        "The read-only runner rechecks those seals and the pinned Anvil, .NET and Compellio binary identities before any verification traffic.",
        "",
        "Use a fresh isolated process and network namespace with a temporary Registry copy and the original /srv mount read-only. "
        "Keep PostgreSQL stopped and pass only the public trust configuration into the verifier. The independent boundary authorizes only Registry GET and allowlisted blockchain reads.",
        "",
        "The observed result is VERIFIED, exit 0. Begin any follow-up by checking the same package, both raw-route bytes, canonical blocks and unchanged inventories. "
        "Both write allowances are exhausted, and release and F05 adjudication remain pending.",
        "",
        "The [read-only runner](genuine_readonly_qa.py), [passing observation](GENUINE_READ_ONLY_OBSERVATION_2.json) "
        "and [qualification report](TOTAL_REMEDIATION_02_ENGINEERING_REPORT.md) are local evidence.",
    ])
    write("ENGINEERING_RECORD_REVISIONS.json", {
        "candidate": candidate, "previousEvidenceSeal": verify_seal(PRIOR), "revisedRecordCount": len(revisions),
        "records": [{"record": name, "prior": reference(name, PRIOR), "update": reference(file), "assessment": observation}
                    for name, (file, observation) in revisions.items()],
    })
    files = sorted(path for path in HERE.iterdir() if path.is_file() and path.name != "SHA256SUMS")
    (HERE / "SHA256SUMS").write_text("".join(f"{digest(path.read_bytes())}  {path.name}\n" for path in files),
                                    encoding="utf-8", newline="\n")
    seal = verify_seal(HERE)
    assert seal["entries"] == len(files)
    print(json.dumps({"candidate": candidate, "localEvidenceChecksums": seal["entries"], "recordRevisions": len(revisions),
                      "resources": resources, "newDispositions": dict(published_counts), "genuineVerifier": "VERIFIED / 0"}))


if __name__ == "__main__":
    assemble()
