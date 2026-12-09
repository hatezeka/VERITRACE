"""Render a checkpoint from the retained evidence without changing historical dispositions."""

import ast
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
import json
import re

from run_fixture import CHECKOUT, EVIDENCE, git, resources


ROOT = CHECKOUT.parents[1]
PRIOR = ROOT / "docs/evidence/CODEX.LOCAL.PHASE.VALIDATION.01"
CORE = "be8b5cb55f4e9713b118793ccd2cd6e24264faa4"
FRONTEND = "ee3a219baf37e1c86c1a7df722dc70cc2ca56e28"
FIXED = "FIXED_AND_VERIFIED"
REUSED = "ALREADY_FIXED_AND_VERIFIED"
PENDING = "FIXED_PENDING_INTEGRATION"
POLICY = "BLOCKED_POLICY"
EXTERNAL = "BLOCKED_EXTERNAL"
OPEN = "UNRESOLVED"
REQUIREMENTS = (
    "CMP-03 INN-04", "INN-04", "SEC-02", "SEC-02", "SEC-02", "SEC-01 SEC-02", "SEC-02", "SEC-02",
    "SEC-02", "SEC-02", "SEC-02 INN-06", "SEC-02 INN-06", "SEC-02 INN-06", "SEC-01 SEC-02",
    "SEC-02", "INN-01 INN-06", "INN-03", "OFF-01 INN-03", "INN-06", "ARCH-03 SEC-02",
    "INN-02 SEC-02", "OFF-01", "OFF-01", "EVAL-01", "SEC-02", "SEC-02", "OFF-02 CMP-01", "SEC-02",
    "SEC-02", "CMP-04 CMP-05", "ARCH-07 BCB-01 BCB-02 BCB-03 BCB-04 BCB-05 BCB-06 BCB-07",
    "OFF-01 ARCH-01 ARCH-03 ARCH-04 ARCH-07",
)
TEST_NAMES = {
    1: ("test_independent_verifier_returns_structured_verdict_for_registry_404",),
    2: ("test_verifier_distinguishes_bad_manifest_signature_encodings",),
    3: ("test_full_api_flow_with_producer_hosted_verification",),
    4: ("INVALID_UNICODE", "INVALID_UTF8"),
    5: ("DUPLICATE_KEY",),
    6: ("test_login_rejects_duplicate_identity_before_credential_processing",),
    7: ("TOO_DEEP", "NON_FINITE_NUMBER"),
    8: ("test_package_self_approval_http_denial", "test_authenticated_package_approval_refusals"),
    9: ("test_forensic_run_audits_refused_symlink", "test_forensic_input_is_bounded"),
    10: ("test_examination_digest_mutant_is_killed",),
    11: ("test_resource_admission_has_no_default_budget", "test_wrong_password_uniform_and_throttled"),
    12: ("test_resource_admission_has_no_default_budget", "test_admission_routine_role_grants"),
    13: ("tests.test_ai_vault_binding::",),
    14: ("test_producer_signs_in_each_tenant", "test_package_signing_requires"),
    18: ("test_persisted_soc_event_uses_published_projection", "test_soc_schema_upgrades"),
    20: ("test_collector_vault_forward_migration", "tests.test_mec06_integration::"),
    21: ("test_custody_and_provenance_over_http", "test_custody_rejects_"),
    29: ("test_launchers_disable_proxy_header_middleware",),
    30: ("test_independent_verifier_returns_structured_verdict_for_registry_404",),
}
PHASES = (
    "22 24 35", "16 24", "24 33 35", "15 16 35", "12 15 16 35", "12 13 35", "15 16 35", "13 21 23 35",
    "18 19 20 35", "19 36 38", "12 30 31 35", "13 30 31 35", "29 30 31 32", "13 16 21 24", "18 35",
    "32", "25 26 37", "25 26 27 28", "29 30 31 32", "11 14 15 18", "21 24", "25 26 27 28 29 30 31 32 33 34",
    "33", "33 38", "35", "31 35", "03 22 35", "10 35", "35", "22 23 24", "28",
    " ".join(f"{n:02}" for n in range(11, 41)),
)


def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def save(name, data):
    (EVIDENCE / name).write_text(json.dumps(data, indent=2, ensure_ascii=False, sort_keys=True) + "\n",
                                 encoding="utf-8", newline="\n")


def reference(name, base=EVIDENCE):
    path = base / name
    return {"path": path.relative_to(CHECKOUT if base == EVIDENCE else ROOT).as_posix(), "sha256": digest(path)}


def case_results(name):
    path = EVIDENCE / name
    return (read(path).get("results") or {}).get("cases", {}) if path.exists() else {}


def case_counts(name):
    return Counter(v if isinstance(v, str) else v["status"] for v in case_results(name).values())


def existing(*names):
    return tuple(name for name in names if (EVIDENCE / name).is_file())


def source_lines(file, symbols):
    path = CHECKOUT / file
    if not path.is_file() or path.suffix != ".py":
        return {}
    choices = {symbol.split(".")[-1].strip() for symbol in symbols.split(",")}
    return {node.name: [node.lineno, node.end_lineno] for node in ast.walk(ast.parse(path.read_bytes()))
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name in choices}


def write_register(head, locked, frontend, encrypted, publication):
    verifier = "product/src/veritrace_verify/core.py"
    packages = "product/src/veritrace/packages.py"
    json_api = "product/src/veritrace/strictjson.py"
    before, after = "R01_R02_BEFORE.json", "R01_R02_AFTER.json"
    observations = (
        ("Registry 404 verifier handling", verifier, "Report.add", FIXED,
         "Registry version diagnostics named reason collided with the report reason argument.",
         "The version-2 command now returns structured FAILED. Version-1 HTTP 404 and valid fixture cases retain their proper results.",
         "Corrected candidate still needs genuine read-only runtime evidence.", (before, after)),
        ("Malformed signature representation", verifier, "verify_package, _hex_bytes", FIXED,
         "The package hex decoder raised an error handled as a trust-file problem.",
         "Malformed and wrong signatures return FAILED exit 1. Malformed trust still exits 3.",
         None, (before, after)),
        ("Server filesystem path exposure", packages, "PackageService.verify", FIXED,
         "The producer forwarded the local verifier path and raw stderr.",
         "The HTTP report contains the digest and safe structured diagnostics. Unreadable verifier output renders a failed diagnostic.",
         None, (before, after, "FRONTEND_FINAL_QUALIFICATION.json")),
        ("Lone Unicode surrogate", json_api, "loads_object", REUSED,
         "The historical plain JSON decoder admitted a lone surrogate into later string handling.",
         "The recovered strict parser returns INVALID_UNICODE, with no persistence. Valid Unicode still succeeds.",
         None, (before, after)),
        ("Duplicate JSON fields", json_api, "_pairs", REUSED, "The historical decoder used last-value semantics.",
         "Custody returns DUPLICATE_KEY before persistence.", None, (before, after)),
        ("Duplicate username authentication", "product/src/veritrace/api.py", "login, json_body", REUSED,
         "The historical credential route accepted contradictory identity fields.",
         "Duplicate usernames are rejected before a session can be issued. Standard login passes.",
         None, (before, after)),
        ("Nonfinite numbers and structured-depth admission", json_api, "loads, _float, _check", REUSED,
         "Historical JSON admission accepted nonfinite numbers and unbounded nesting.",
         "Bounded custody checks rejected nonfinite, overflowing and over-depth bodies before persistence.",
         "Retain the existing mathematical numeric policy pending OD-JCS-1.", (before, after)),
        ("Durable audit of refused package approval", packages, "audit_refused_approval", FIXED,
         "The HTTP role guard concealed the denial before the service's existing audit transaction.",
         "The same custodian request returns 404, creates a durable denial, and leaves the package pending. "
         "The follow-up covers other authenticated approval refusals in their tenant audit chains.",
         None, (before, after) + existing("F05_AUDIT_ADMISSION_BEFORE.json", "F05_AUDIT_ADMISSION_AFTER.json")),
        ("Bounded vault access", "product/src/veritrace/storage.py", "_open_regular, ObjectStore.open_original",
         FIXED if locked else OPEN, "The earlier F04 opener protected only the final path component.",
         "The product uses published MEC06 directory-descriptor checks for original and package reads.",
         None if locked else "Complete integrated product regression.",
         ("MEC06_COMPONENT.json",) + ((locked,) if locked else ())),
        ("Intermittent examination mutation check", "product/tests/test_mec05_mutation.py",
         "inv_tamper_detected_by_examination", FIXED, "The fixed replacement byte could equal the original random byte.",
         "Flip one bit at a constant length. The examination mutation check passed.",
         None, ("CORE_REGRESSION.json",)),
        ("Shared authentication and NLP resources", "product/src/veritrace/api.py", "Services.__init__", PENDING,
         "Product login and standalone NLP resource controls have separate process scope.",
         "The product constructs the shared PostgreSQL admission client. The existing bounded login remains active.",
         "Authentication and NLP jobs still need the shared coordinator at their normal entry points.",
         existing("F04_01_SOURCE_INTAKE.json", "LOCKED_FINAL_REGRESSION_RETRY.json")),
        ("Tenant quotas and fenced worker completion", "product/src/veritrace/migrations/0010_shared_resource_admission.sql",
         "vt_adm.submit, vt_adm.lease, vt_adm.complete", PENDING,
         "The recovered product lacked the coordinator database schema and job runtime wiring.",
         "Migration 0010 integrates quotas, idempotency and tenant-scoped status. App and worker EXECUTE grants were checked for every function.",
         "The actual product job routes, worker lifecycle and owner-approved configured quotas remain pending.",
         existing("F04_01_SOURCE_INTAKE.json", "LOCKED_FINAL_REGRESSION.json", "LOCKED_FINAL_REGRESSION_RETRY.json")),
        ("Mandatory AI evidence binding", "product/src/veritrace/ai_inputs.py", "VaultMLInputs", PENDING,
         "Integrated jobs lack a normal admission path enforcing server-owned evidence binding.",
         "The qualified exact-version reference adapter reads authorized published bytes and checks the stored digest against the required F02 profile.",
         "Connect actual job admission and persisted model/configuration identities. Historical evaluation profile remains available.",
         existing("F02_01_SOURCE_INTAKE.json", "LOCKED_FINAL_REGRESSION_RETRY.json")),
        ("Tenant signing keys", "product/src/veritrace/keys.py", "Keyring.require_registered", FIXED,
         "Two laboratory tenants formerly used the same signing identities.",
         "Migration 0007 binds distinct laboratory keys by tenant and purpose under FORCE RLS.",
         "Production key lifecycle is governed by PD-04.", ("R03_BEFORE.json", "CORE_REGRESSION.json", "CORE_KECCAK.json")),
        ("Evidence encryption at rest", "security/f04_02/src/vt_deploy/keyprovider.py", "VTE2 envelope", POLICY,
         "The active vault stores cleartext under the retained PD-04 limitation.",
         "Eight isolated envelope and historical-format checks support the laboratory mechanism." if encrypted else
         "Published VTE2 mechanism staged for qualification.",
         "Owner decisions for PD-04 key custody, recovery, rotation, and activation.", encrypted),
        ("Engine I real AI input policy", "F01 OD-I-8 recommendation", "Options A, B, and C", POLICY,
         "The reference evaluator refuses genuine model input. Option C is a recommendation.",
         "A excludes observations, B mixes them into the assessment digest, and C binds them separately.",
         "OD-I-8 owner decision and P32 authorization.", ()),
        ("Durable Engine H state", "product/src/veritrace_soc/missing.py", "MissingEvidenceBoundary", OPEN,
         "The detector and observation history are process-local.",
         "MEC06 persists source observations. Migration 0009 adds the published SOC storage schema.",
         "Enable restart-consistent detector persistence within applicable PD-03 and PD-08 scope.",
         existing("SOC_CTI_SOURCE_INTAKE.json", "SOC_REFERENCE_REPLAY.json")),
        ("SOC and CTI database and API", "product/src/veritrace/api_soc.py", "event_detail", PENDING,
         "Reference SOC components held their data outside the product and supplied no mounted product route.",
         "Migration 0009 integrates 30 tenant tables. The authenticated and audited product event route reads stored SOC event revisions.",
         "Remaining event intake, detection, review, CTI and incident repository/worker paths need qualification.",
         existing("SOC_CTI_SOURCE_INTAKE.json", "LOCKED_APPLICATION_QA.json", "SOC_REFERENCE_REPLAY.json")),
        ("AI persistence and API", "product/src/veritrace/api.py", "Services.__init__", PENDING,
         "The product job persistence and shared guard are absent.",
         "The F02.01 source, evidence adapter and F04.01 admission schema are integrated under a synthetic profile.",
         "Integrate actual job and review persistence and independently qualify ML and NLP. Genuine LLM requires PD-06 and PD-07.",
         existing("F02_01_SOURCE_INTAKE.json", "LOCKED_FINAL_REGRESSION_RETRY.json")),
        ("MEC06 collectors, assets, and vault", "product/src/vt_mec06", "Mec06, create_app",
         FIXED if locked else "FIXED_PENDING_INTEGRATION",
         "The recovered candidate did not mount the published component.",
         "The product uses migration 0008 and mounts 17 routes using the existing intake, RLS context, and vault.",
         "OD-MEC06-01 through OD-MEC06-08 remain owner decisions.",
         ("MEC06_SOURCE_INTAKE.json", "MEC06_COMPONENT.json") + ((locked,) if locked else ())),
        ("Custody attestation and signatures", "product/src/veritrace_verify/custody.py", "custody-check", POLICY,
         "Structural custody integrity lacks mandatory trusted attestation.",
         "The independent check retains INCONCLUSIVE where evidence is unavailable.",
         "PD-02 and PD-04 receipt, retention, and signer authority.", ()),
        ("Unavailable dashboard sections", "product/frontend/src/live/domain/inventory.ts", "integrationCounts", OPEN,
         "Six sections lack their owning backends.",
         "The React source retains explicit availability for all sixteen sections.",
         "Qualify the respective list/query and evidence contracts. MEC06 alias resolution and exact SOC event lookup are available in the API.",
         (frontend, "LOCKED_APPLICATION_QA.json")),
        ("Strict frontend toolchain", "product/frontend", "TypeScript and Vitest", FIXED,
         "Strict indexed access and generic inference failed. A consistency-vector check assumed Unix path separators.",
         "Added type-safe fixture assertions and preserved the exact vector exception on Windows. The standard build passes.",
         None, ("FRONTEND_QUALIFICATION.json", frontend)),
        ("Remaining accessibility checks", "product/frontend/e2e", "Playwright and axe", FIXED,
         "The earlier browser run expired during scheduling.",
         "217 historical passes and 93 new passes. Eight published mobile and tablet variants are explicitly out of scope.",
         "Whole-product and human accessibility acceptance retain their separate evidence scope.",
         ("FRONTEND_ACCESSIBILITY_REMAINING.json", "FRONTEND_ACCESSIBILITY_FOLLOWUP.json")),
        ("OpenSSL and cryptography dependencies", "product/requirements.lock; Ubuntu OpenSSL", "deployment prerequisites", OPEN,
         "The historical PyCA wheel bundled OpenSSL 4.0.2. The separate system runtime needs its vendor patch.",
         "The hash-locked Linux product exercised PyCA 51.0.1 and wheel OpenSSL 4.1.1. Its stdlib still reports system OpenSSL 3.0.13.",
         "Qualify the Ubuntu vendor patch in an approved maintenance window and recheck each deployed runtime.", (locked,) if locked else ()),
        ("Frozen B03 diskcache", "frozen B03 lock", "optional persistent cache", EXTERNAL,
         "Retained diskcache 5.6.3 matches published advisories.",
         "Frozen research artifacts are preserved and genuine LLM and persistent model cache stayed disabled.",
         "Qualify a vendor-supported replacement or approve a bounded deployment profile.", ()),
        ("Compellio Registry .NET runtime", "retained native Registry", ".NET 8", EXTERNAL,
         "Microsoft ended .NET 8 support on 10 November 2026.",
         "The historical runtime and evidence are preserved.",
         "Obtain the upstream supported Registry build and qualify its wire and byte contracts.", ()),
        ("Dependency lock reproducibility", "F04.02 runtime and test lock", "hash-verified installation",
         FIXED if locked else OPEN, "Earlier product dependencies were documented as installed versions.",
         "A clean frontend npm ci and a fresh hash-locked Linux Python installation passed their integrated regressions.",
         None if locked else "Run a clean offline Linux installation and integrated regression.", ((locked,) if locked else ()) + (frontend,)),
        ("Proxy configuration regression", "product/tests/test_proxy_configuration.py", "approved launcher and product CLI", FIXED,
         "An F04.02 proxy mutant survived its historical suite.",
         "The focused test checks the resulting Uvicorn config and ASGI wrapping with proxy headers disabled.",
         "Deployment topology and any future trusted-proxy activation require separate qualification.", ("LOCKED_APPLICATION_QA.json",)),
        ("Historical Registry versions", "product/src/veritrace_verify/mec04.py", "_registry_crosscheck", EXTERNAL,
         "The independently qualified verification scope is CREATE version 1.",
         "Unsupported versions fail closed with structured reasons.",
         "Approve and qualify the precise historical Registry and event representation.", (after,)),
        ("BCBCTI product adapter", "product/src/veritrace_soc/bcbcti.py", "local admission and intent", PENDING,
         "The published adapter requires normal product integration and unresolved upstream qualification.",
         "Published adapter and schema are present. The genuine lab has no new STIX submissions.",
         "Connect durable intent/receipt stores and bounded reconciliation to the approved normal product path. Genuine actions require authority.",
         existing("SOC_CTI_SOURCE_INTAKE.json", "SOC_REFERENCE_REPLAY.json")),
        ("Consolidated product", "integration/veritrace-total-remediation", "release candidate", OPEN,
         "Distinct publications still have outstanding runtime and integration obligations.",
         "The integrated candidate includes all qualified core, React, MEC06, SOC and admission changes traced in the file inventory.",
         "Complete the remaining runtime integrations, formal phase prerequisites, and independent release checks.",
         existing("CHECKPOINT_COMMITTED_QUALIFICATION.json")),
    )
    items = []
    official = {r["requirement_id"]: r["requirement_title"] for r in
                read(CHECKOUT / "docs/requirements/OFFICIAL_REQUIREMENTS_REGISTER.json")["requirements"]}
    qualified_cases = case_results(locked)
    for i, (value, phases, requirement_ids) in enumerate(zip(observations, PHASES, REQUIREMENTS, strict=True), 1):
        name, file, function, state, root_cause, observed, blocker, artifacts = value
        refs = [reference(n) for n in artifacts]
        requirements = {key: official[key] for key in requirement_ids.split()}
        local = (CORE if i in (*range(1, 9), 10, 14) else FRONTEND if i in (23, 24) else
                 head if i in (9, 11, 12, 13, 17, 18, 19, 20, 22, 25, 28, 29, 31, 32) else None)
        items.append({
            "PROBLEM_ID": f"PROBLEM-{i:02}", "PROBLEM_NAME": name, "ORIGINAL_FINDING_REFERENCE": f"Master problem {i:02}",
            "SOURCE_REPORT": "CODEX.LOCAL.PHASE.VALIDATION.01", "AFFECTED_PHASE": ["P" + p for p in phases.split()],
            "REQUIREMENT_ID": list(requirements), "ORIGINAL_REQUIREMENTS": requirements,
            "USER_STORY_ID": None, "SCENARIO_ID": None, "MODULE_ID": None,
            "CANDIDATE_IDENTITY": head, "SEVERITY": None, "PRIORITY": None, "FILE_PATH": file,
            "FUNCTION_OR_CLASS": function, "LINE_RANGE": source_lines(file, function) or None, "ROOT_CAUSE": root_cause,
            "REPRODUCTION_COMMAND": "See evidence runners and attributed test cases.", "EXPECTED_BEHAVIOR": name,
            "ACTUAL_BEHAVIOR": observed, "CORRECTION_DESCRIPTION": observed if state in (FIXED, REUSED, PENDING) else None,
            "ACTUAL_CHANGED_FILES": [file] if state in (FIXED, PENDING) and (CHECKOUT / file).is_file() else [],
            "REGRESSION_TEST_ID": [case for case, status in qualified_cases.items() if status == "PASS" and
                                   any(hint in case for hint in TEST_NAMES.get(i, ()))],
            "BEFORE_FIX_RESULT": artifacts[0] if artifacts else None,
            "AFTER_FIX_RESULT": observed, "REGRESSION_RESULT": state if refs else "NOT_VERIFIED",
            "EVIDENCE_PATH": [ref["path"] for ref in refs], "EVIDENCE_SHA256": [ref["sha256"] for ref in refs],
            "LOCAL_CHECKPOINT": local, "PUBLICATION_COMMIT": publication if local else None,
            "INTEGRATION_STATUS": "PARTIAL" if state == PENDING else "SCOPED_LOCAL" if refs else "PENDING",
            "VALIDATION_STATUS": "SCOPED_EVIDENCE" if refs else "NOT_VERIFIED",
            "ACCEPTANCE_RECOMMENDATION": "RETAIN_FORMAL_STATUS", "REMAINING_BLOCKER": blocker,
            "RESPONSIBLE_OWNER": "Project owner" if state in (POLICY, EXTERNAL) else "Master Engineering",
            "FINAL_DISPOSITION": state,
        })
    save("TOTAL_PROBLEM_REGISTER.json", {"originalProblemCount": 32, "records": items})
    save("ORIGINAL_32_PROBLEM_CLOSURE_MATRIX.json", {"authoritativeRegister": "TOTAL_PROBLEM_REGISTER.json",
         "problems": [{k: row[k] for k in ("PROBLEM_ID", "PROBLEM_NAME", "AFFECTED_PHASE", "FINAL_DISPOSITION",
                                            "LOCAL_CHECKPOINT", "REMAINING_BLOCKER", "EVIDENCE_PATH")} for row in items]})
    return items


def main():
    phase_name, scenario_name = "CANONICAL_P01_P40_VALIDATION_MATRIX.json", "CANONICAL_465_SCENARIO_STATUS.json"
    phase, scenarios = read(PRIOR / phase_name), read(PRIOR / scenario_name)
    assert len(phase["phases"]) == 40 and len(scenarios["scenarios"]) == 465
    head = git("rev-parse", "HEAD").decode().strip()
    core_names = ("CORE_REGRESSION.json", "CORE_KECCAK.json")
    core = case_results(core_names[0]) | case_results(core_names[1])
    assert len(core) == 524 and all(value == "PASS" for value in core.values())
    assert len({read(EVIDENCE / n)["productFingerprintSha256"] for n in core_names}) == 1
    committed_name = existing("LIVE_SCOPE_COMMITTED_QUALIFICATION.json", "FOLLOWUP_COMMITTED_QUALIFICATION.json",
                              "CHECKPOINT_COMMITTED_QUALIFICATION.json")[0]
    committed = read(EVIDENCE / committed_name)
    assert committed["status"] == "PASS" and committed["commit"] == head
    locked, frontend = committed["backend"], committed["frontend"]
    assert case_counts(locked) == {"PASS": committed["backendCases"]["PASS"]}
    encrypted = existing("ENCRYPTION_MECHANISM_REGRESSION.json", "ENCRYPTION_MECHANISM_FOLLOWUP.json")
    soc = existing("SOC_REFERENCE_REPLAY.json")
    publications = existing("LIVE_SCOPE_PUBLICATION_OBSERVATION.json", "FOLLOWUP_PUBLICATION_OBSERVATION.json",
                            "PUBLICATION_OBSERVATION.json")
    public = head if any(read(EVIDENCE / n)["verifiedRemoteCommit"] == head for n in publications) else None
    items = write_register(head, locked, frontend, encrypted, public)
    product_sources = ("F03_01_FRONTEND_SOURCE_INTAKE.json", "MEC06_SOURCE_INTAKE.json",
                       "F01_ENGINE_SOURCE_INTAKE.json", "F04_02_SOURCE_INTAKE.json",
                       "SOC_CTI_SOURCE_INTAKE.json", "F04_01_SOURCE_INTAKE.json", "F02_01_SOURCE_INTAKE.json")
    current_ed = {
        "checkpointCommit": head, "committedProductTree": git("rev-parse", "HEAD:product").decode().strip(),
        "branch": git("branch", "--show-current").decode().strip(), "resources": resources(),
        "priorValidationEvidence": reference("SHA256SUMS", PRIOR),
        "productWorktreeChanges": git("status", "--porcelain=v1", "--untracked-files=all", "--", "product").decode().splitlines(),
        "sourcePublications": [reference(n) for n in product_sources],
        "genuineExternalWritesByCampaign": 0, "observedUtc": datetime.now(timezone.utc).isoformat(),
        "publication": [reference(n) for n in publications], "qualifiedSource": reference(committed_name),
    }
    save("INTEGRATED_SOURCE_MANIFEST.json", current_ed)
    save("FILE_LEVEL_CORRECTION_INVENTORY.json", {
        "changesAtCheckpoint": git("diff", "--name-status", "ce489385145c542d5632a876d0c9be9d9988379d", "HEAD",
                                   "--", "product").decode().splitlines(),
        "worktreeChanges": current_ed["productWorktreeChanges"],
    })
    save("INTEGRATED_REGRESSION_RESULTS.json", {
        "core524": [reference(name) for name in core_names],
        "backendLocked": {"evidence": reference(locked), "cases": case_counts(locked),
                           "versions": read(EVIDENCE / locked)["versions"]},
        "mec06Component": {"cases": case_counts("MEC06_COMPONENT.json"),
                           "ledgerTestReplacedInProduct": 1, "evidence": reference("MEC06_COMPONENT.json")},
        "frontend": reference(frontend),
        "frontendLint": [reference(n) for n in existing("FRONTEND_LINT_DIAGNOSTIC.json", "FRONTEND_LINT_FOLLOWUP.json")],
        "frontendAdvisories": reference("FRONTEND_DEPENDENCY_ADVISORIES.json"),
        "supplementalSOCReferences": [{"evidence": reference(n), "cases": case_counts(n)} for n in soc],
        "envelopeMechanism": [{"evidence": reference(n), "cases": case_counts(n)} for n in encrypted],
        "applicationQA": {"evidence": reference("LOCKED_APPLICATION_QA.json"), "cases": case_counts("LOCKED_APPLICATION_QA.json")},
        "accessibility": {"historicalPassed": 217, "newPassed": 93, "publishedProjectExclusions": 8,
                          "evidence": [reference(n) for n in ("FRONTEND_ACCESSIBILITY_REMAINING.json",
                                                              "FRONTEND_ACCESSIBILITY_FOLLOWUP.json")]},
    })
    save("QUALIFIED_PUBLICATION_MANIFEST.json", {
        "candidateCommit": head, "productTree": current_ed["committedProductTree"], "targetBranch": current_ed["branch"],
        "verifiedRemoteCommit": public, "candidateQualification": reference(committed_name),
        "componentInputs": current_ed["sourcePublications"], "remoteEvidence": current_ed["publication"],
        "publicationScope": "Reviewed product contents and the source-matched F02 notice",
        "releaseOrPhaseAcceptance": False,
    })
    save("REGRESSION_AND_MUTATION_RESULTS.json", {
        "integratedRegression": reference("INTEGRATED_REGRESSION_RESULTS.json"),
        "lockedMutationCases": {key: value for key, value in case_results(locked).items() if "mutat" in key},
        "proxyRegression": reference("LOCKED_APPLICATION_QA.json"),
        "admissionPrivilegeBefore": reference("LOCKED_FINAL_REGRESSION.json"),
        "admissionPrivilegeAfter": reference(locked),
        "casePreservation": preserve_case_ids(locked),
    })
    campaign = {"checkpoint": head, "formalStatusChanges": [],
                "runtimeEvidence": reference("INTEGRATED_REGRESSION_RESULTS.json")}
    phase_observations = {
        "P03": "The original 25/36 evidence is retained. The current run qualifies the synthetic verifier's structured 404 handling.",
        "P04": "The original 4 pass, 10 fail, 1 partial and 1 unexecuted evidence is retained. The new BCBCTI reference replay used retained read fixtures.",
        "P06": "The historical 31/32 evidence is retained. Backend and frontend integration now have an exact tested product commit.",
        "P09": "Prepared. P04 and explicit phase authorization remain decisive.",
        "P10": "Current engineering checks ran in existing scoped fixtures. Formal advancement still requires accepted prerequisites.",
        "P14": "MEC06 collector routes exercised the product intake path with synthetic evidence.",
        "P18": "Migration 0008 and the shared safe opener were exercised against the isolated product vault.",
        "P19": "The product supports server-side examination evidence filtering while enforcing examiner visibility.",
        "P20": "The graph route applies an inclusive receipt-time scope before traversal. Cross-request snapshot continuation remains open.",
        "P21": "The product evidence custody summary and durable refusal audit were exercised in synthetic conformance.",
        "P26": "The separate Engine H reference replay qualified classifications for retained fixtures. Durable restart integration is open.",
        "P27": "The CTI component replay passed. Full product CTI repository and execution wiring is open.",
        "P28": "The BCBCTI replay used loopback fixtures and retained evidence. Product Registry/BCBCTI coordination and genuine scope remain open.",
        "P31": "The common AI source, vault input adapter and admission schema are present. Genuine model and job qualification remains open.",
        "P35": "The current hash-locked Python and React checks passed in their isolated environments.",
        "P36": "Mathematical and technical fixture evidence was retained and extended. The preregistered canonical experiments remain open.",
        "P38": "This campaign produced same-author engineering observations. Independent human evaluation remains open.",
    }
    for row in phase["phases"]:
        if row["phaseId"] in phase_observations:
            row["remediationObservation"] = phase_observations[row["phaseId"]]
            row["remediationEvidence"] = campaign["runtimeEvidence"]
    for name, doc in ((phase_name, phase), (scenario_name, scenarios)):
        doc["remediationCheckpoint"] = campaign | {"baseline": reference(name, PRIOR)}
        save(name, doc)
    doc = read(PRIOR / "RELEASE_GATE_VALIDATION.json")
    doc["remediationCheckpoint"] = campaign
    save("RELEASE_GATE_VALIDATION.json", doc)
    for name in ("MATHEMATICAL_ENGINE_VALIDATION.json", "PERFORMANCE_AND_RECOVERY_RESULTS.json",
                 "COMPETITION_MANDATORY_CRITERIA_MATRIX.json", "EXP01_EXP12_SCIENTIFIC_VALIDATION.json",
                 "CANONICAL_REQUIREMENT_TRACEABILITY.json", "CANONICAL_ENTITY_COVERAGE.json",
                 "CANONICAL_WORKFLOW_VALIDATION.json", "CANONICAL_INTERFACE_VALIDATION.json",
                 "CANONICAL_STATE_MACHINE_VALIDATION.json", "DASHBOARD_SECTION_VALIDATION.json",
                 "SC01_SC20_SECURITY_VALIDATION.json", "BB01_BB18_VALIDATION_STATUS.json"):
        copy = read(PRIOR / name)
        copy["remediationCheckpoint"] = campaign | {"baseline": reference(name, PRIOR)}
        save(name, copy)
    save("OPEN_POLICY_DECISIONS.json", read(PRIOR / "POLICY_DECISION_BLOCKER_REGISTER.json") |
         {"remediationCheckpoint": campaign})
    save("REMAINING_EXTERNAL_BLOCKERS.json", {"records": [
        {"problemId": row["PROBLEM_ID"], "owner": row["RESPONSIBLE_OWNER"], "remaining": row["REMAINING_BLOCKER"]}
        for row in items if row["FINAL_DISPOSITION"] in (POLICY, EXTERNAL)
    ]})
    security = ROOT / "docs/evidence/CODEX.LOCAL.SECURITY.01/DEPENDENCY_SECURITY_ASSESSMENT.json"
    historical = read(security)
    save("DEPENDENCY_ASSESSMENT.json", {
        "sourceEvidence": {"path": security.relative_to(ROOT).as_posix(), "sha256": digest(security)},
        "sourceCandidate": historical["candidateCommit"], "exactCoordinates": historical["osv"]["exactCoordinates"],
        "matchedAdvisoryRecords": historical["osv"]["versionMatchedAdvisoryRecords"],
        "affectedCoordinates": historical["osv"]["recordsWithVersionMatches"], "priorFindings": historical["findings"],
        "observedBackendLock": reference(locked),
        "frontendLockAdvisories": reference("FRONTEND_DEPENDENCY_ADVISORIES.json"),
        "upstreamReferences": ["https://pypi.org/project/cryptography/51.0.1/",
                               "https://ubuntu.com/security/notices/USN-9466-1",
                               "https://dotnet.microsoft.com/en-us/platform/support/policy"],
    })
    save("BEFORE_AFTER_TEST_RESULTS.json", {
        "verifierAndHttp": [reference(n) for n in ("R01_R02_BEFORE.json", "R01_R02_AFTER.json")],
        "tenantSigning": [reference("R03_BEFORE.json"), reference("CORE_REGRESSION.json")],
        "mutationFixture": {"unchangedBytesBefore": [63], "unchangedBytesAfter": [], "possibleLastBytes": 256},
        "admissionPrivileges": [reference("LOCKED_FINAL_REGRESSION.json"), reference(locked)],
        "provenanceReceiptScope": [reference(n) for n in existing("PROVENANCE_RECEIPT_SCOPE_BEFORE.json",
                                                                 "PROVENANCE_RECEIPT_SCOPE_AFTER.json")],
        "f05AdmissionAndApproval": [reference(n) for n in existing("F05_AUDIT_ADMISSION_BEFORE.json",
                                                                  "F05_AUDIT_ADMISSION_AFTER.json")],
        "frontendLiveResultScope": [reference(n) for n in existing("FRONTEND_LIVE_SCOPE_BEFORE.json",
                                                                   "FRONTEND_LIVE_SCOPE_QUALIFICATION.json",
                                                                   "FRONTEND_LIVE_SCOPE_RETRY.json")],
    })
    new_defects = [
        {"id": "TR-NEW-01", "finding": "The producer-hosted verifier reassigned trusted tenant scopes.",
         "disposition": FIXED, "evidence": [reference("R01_R02_AFTER.json")]},
        {"id": "TR-NEW-02", "finding": "Migration 0010 attempted PUBLIC revocations after transferring routine ownership.",
         "disposition": FIXED, "evidence": [reference("LOCKED_FINAL_REGRESSION.json"), reference(locked)]},
        {"id": "TR-QA-01", "finding": "The initial transfer omitted canonical and retained Keccak reference files.",
         "disposition": FIXED, "evidence": [reference(n) for n in core_names]},
    ]
    for identifier, title, filenames in (
        ("TR-NEW-03", "The graph ignored the caller's receipt-time scope and projected paths through out-of-scope edges.",
         ("PROVENANCE_RECEIPT_SCOPE_BEFORE.json", "PROVENANCE_RECEIPT_SCOPE_AFTER.json")),
        ("TR-NEW-04", "JSON media-type refusals lacked a structured reason and ordinary package-approval denials left no audit entry.",
         ("F05_AUDIT_ADMISSION_BEFORE.json", "F05_AUDIT_ADMISSION_AFTER.json")),
    ):
        if all((EVIDENCE / n).is_file() and (i == 0 or read(EVIDENCE / n)["status"] == "PASS")
               for i, n in enumerate(filenames)):
            new_defects.append({"id": identifier, "finding": title, "disposition": FIXED,
                                "evidence": [reference(n) for n in filenames]})
    if frontend == "FRONTEND_LIVE_SCOPE_RETRY.json":
        new_defects.extend([
            {"id": "TR-NEW-05", "finding": "The React live data hook carried a result through a render after its "
             "query or session scope changed.", "disposition": FIXED,
             "evidence": [reference(n) for n in ("FRONTEND_LIVE_SCOPE_BEFORE.json", frontend)]},
            {"id": "TR-QA-02", "finding": "The frontend route parity manifest pinned the API before the receipt-scope correction. "
             "Publication qualification now explicitly checks the tested frontend/backend mapping.",
             "disposition": FIXED, "evidence": [reference(n) for n in ("FRONTEND_LIVE_SCOPE_QUALIFICATION.json",
                                                                      frontend, committed_name)]},
        ])
    save("NEWLY_DISCOVERED_DEFECTS.json", {"records": new_defects, "canonicalDenominatorChange": 0})
    save("TOTAL_REMEDIATION_LEDGER.json", {
        "authoritativeRegister": reference("TOTAL_PROBLEM_REGISTER.json"),
        "originalProblems": len(items), "newFindings": len(new_defects),
        "dispositions": Counter(row["FINAL_DISPOSITION"] for row in items),
        "qualification": reference("INTEGRATED_REGRESSION_RESULTS.json"),
        "formallyAcceptedPhases": ["P01", "P05", "P07", "P08"], "newFormalAcceptances": 0,
        "genuineEffectsByCampaign": 0, "candidate": head, "publishedCommit": public,
    })
    genuine = ROOT / "docs/evidence/CODEX.LOCAL.GENUINE.04.EXECUTE"
    bundle = genuine / "GENUINE_WORKFLOW_PACKAGE.zip"
    retained = digest(bundle)
    assert retained == "ec26fb329b7f6cb0bd660662282d48c721d8ea32f8071a81b34f0c4b8ff47ed3"
    validation_hashes = (PRIOR / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    for line in validation_hashes:
        expected, name = line.split("  ", 1)
        assert digest(PRIOR / name) == expected, name
    official_records = read(ROOT / "docs/requirements/OFFICIAL_REQUIREMENTS_REGISTER.json")
    official_sources = {}
    for source_id, source in official_records["sources"].items():
        if source["file"]:
            path = ROOT / source["file"]
            observed = digest(path)
            assert observed == source["sha256"].lower(), path
            official_sources[source_id] = {"path": source["file"], "version": source["version"], "sha256": observed}
    save("FINAL_PRESERVATION.json", {
        "previousValidationFilesRehashed": len(validation_hashes), "previousSeal": reference("SHA256SUMS", PRIOR),
        "officialSourcesRehashed": official_sources, "officialRequirementCount": len(official_records["requirements"]),
        "retainedPortablePackage": {"path": bundle.relative_to(ROOT).as_posix(),
                                    "sha256": retained, "bytes": bundle.stat().st_size},
        "historicalWriteInventory": reference("CUMULATIVE_WRITE_INVENTORY.json", genuine),
        "originalInvalidObservationPreservation": reference("ORIGINAL_INVALID_PRESERVATION.json", genuine),
        "block29Preservation": reference("HISTORICAL_BLOCK29_PRESERVATION.json", genuine),
        "writeInventoryScope": "Historical sealed observation. The campaign did not connect to the genuine environment.",
        "genuineEffectsByCampaign": 0, "stixSubmissionsByCampaign": 0,
        "lastObservedDistroStates": read(EVIDENCE / locked)["wslAfter"],
        "resources": current_ed["resources"],
    })
    if (EVIDENCE / "F05_OBLIGATION_INTAKE.json").is_file():
        f05_source = read(EVIDENCE / "F05_OBLIGATION_INTAKE.json")
        adopted = locked == "F05_AUDIT_ADMISSION_AFTER.json"
        assessments = (
            ("PARTIAL", "Common source checkpoint verified. MEC04.03 publication, remaining F02 job and SOC/CTI runtime paths still open.",
             (committed_name,)),
            ("PASS" if adopted else "PARTIAL", "Normal mounted JSON routes use one parser. The current tests exercise strict key, Unicode, "
             "depth, numeric and media-type handling with stable reasons.", (locked,)),
            ("PARTIAL", "The in-process limiter and KDF memory bound passed. Shared login resource admission is pending.", (locked,)),
            ("PASS", "The integrated vault opener rejects unsupported types and linked ancestors. The actual forensic read regression passed.",
             ("MEC06_COMPONENT.json", locked)),
            ("PASS", "Malformed package signatures produce structured package verification failures. Exit 3 remains for operator trust problems.",
             ("R01_R02_BEFORE.json", "R01_R02_AFTER.json", locked)),
            ("PASS" if adopted else "PARTIAL", "Authenticate and audit scoped self-approval, absent resources, role denial and invalid state. "
             "The HTTP response keeps the resource visibility policy.", (locked,)),
            ("BLOCKED_POLICY", "Select the canonical manifest profile and record its owner disposition for BB-03.", ()),
            ("BLOCKED_POLICY", "The structured package verdict is fixed. The P24 canonical malformed-length vocabulary awaits approval.",
             ("R01_R02_AFTER.json",)),
            ("BLOCKED_POLICY", "PD-04 activation remains pending. The isolated VTE2 mechanism and historical format were checked.", encrypted),
            ("PARTIAL", "The current fixture used PostgreSQL 16.16, only the required runtime dependencies, and a hash-locked installation. "
             "Fleet deployment qualification is pending.", (locked,)),
            ("BLOCKED_POLICY", "Owner-approved quotas, latency limits, RPO/RTO, and experiment preregistration remain pending.", ()),
            ("BLOCKED_EXTERNAL", "The prior genuine workflow is preserved. The final candidate requires authorized read-only evidence and "
             "P38 human evaluators and adjudicators.", ("FINAL_PRESERVATION.json",)),
        )
        obligations = f05_source["reports"]["F05_RELEASE_CANDIDATE_ASSESSMENT.md"]["obligations"]
        save("F05_CORRECTIVE_REQUIREMENTS_STATUS.json", {
            "source": reference("F05_OBLIGATION_INTAKE.json"),
            "historicalEvaluation": {"total": 1457, "PASS": 1426, "FAIL": 16, "BLOCKED": 14, "NOT_VERIFIED": 1},
            "candidateCommit": head, "sameAuthorRemediation": True, "finalF05GatePassed": False,
            "records": [{"id": key, "requirement": obligations[key], "status": state, "observation": reason,
                         "evidence": [reference(name) for name in names]}
                        for key, (state, reason, names) in zip(sorted(obligations), assessments, strict=True)],
        })
    save("F0301_BACKEND_REQUIREMENTS_STATUS.json", {
        "candidateCommit": head,
        "evidence": [reference(n) for n in existing("LOCKED_APPLICATION_QA.json", "PROVENANCE_RECEIPT_SCOPE_BEFORE.json",
                                                    "PROVENANCE_RECEIPT_SCOPE_AFTER.json")],
        "records": {
            "BR-F03-04": "PASS. Producer reports expose the package digest while retaining the standalone verifier's local path.",
            "BR-F0301-01": "PARTIAL. Receipt-time bounds are applied before traversal in one database snapshot. "
                            "The product needs a continuation token for the same snapshot across requests.",
            "BR-F0301-02": "NOT_VERIFIED. A list of stored projections still needs a contract or owner decision.",
            "BR-F0301-03": "PASS. The examination list checks evidence links before limiting and enforces examiner visibility.",
            "BR-F0301-04": "PASS. Per-evidence custody summaries report action totals and a head from a single snapshot.",
            "BR-F0301-05": "PARTIAL. The hash-chained metadata includes purpose and policy version on the qualified read paths. "
                            "Historical and other entries can omit the fields.",
            "BR-F0301-06": "PASS. The refusal reason is LAST_EXAMINER.",
            "BR-F0301-T1": "PARTIAL. A pinned ESLint 10 diagnostic ran on Node 24 with the TypeScript and React Hooks presets. "
                            "The remaining findings and Node compatibility need qualification before adding a default lint gate. "
                            "ESLint 10 requires Node 22.13 or later on the 22 line. The frontend declares Node 22.12.",
        },
        "lintCompatibilityReferences": [
            "https://eslint.org/docs/latest/use/migrate-to-10.0.0",
            "https://eslint.org/version-support/",
        ],
        "lintEvidence": [reference(n) for n in existing("FRONTEND_LINT_DIAGNOSTIC.json", "FRONTEND_LINT_FOLLOWUP.json")],
    })
    output = "\n".join(read(EVIDENCE / frontend)["gates"]["vitest"]["stdoutTail"])
    frontend_passed = int(re.search(r"Tests\s+(\d+) passed", output).group(1))
    rows = ["# VERITRACE total remediation checkpoint", "",
            f"Candidate `{head}` has committed product tree `{current_ed['committedProductTree']}`.",
            "Formal acceptance remains P01, P05, P07 and P08. The campaign performed zero genuine operations.", "",
            f"The isolated Linux run passed {committed['backendCases']['PASS']} backend cases. The React run passed strict TypeScript, "
            f"the production build and {frontend_passed} Vitest tests. The unchanged frontend lock has a verified clean offline npm install.",
            "The Engine H, CTI and BCBCTI reference replay covered 80 cases in isolation. The current product SOC route exercises stored event reads.",
            "The frontend fixture accessibility evidence records 217 retained passes, another 93 passes and eight published project exclusions.",
            "The latest npm advisory response reported zero matches for the exact lock.", "",
            "The full frontend regression checked the API source digest as well as the React source. The retained before-and-after "
            "evidence includes the earlier digest mismatch and the corrected active contract.",
            "ESLint 10 ran separately using a hash-locked diagnostic installation. The follow-up recorded 20 errors and one warning. "
            "The product's declared frontend Node range and runtime lock were preserved.", "",
            f"Publication status is {public or 'qualified locally and pending remote verification'}.", "",
            "## Individual problem dispositions", "",
            "| Problem | File and symbol | Root cause and baseline | Correction or observation | Evidence status | Disposition | Required action |",
            "| --- | --- | --- | --- | --- | --- | --- |"]
    for row in items:
        values = (row["PROBLEM_ID"] + " " + row["PROBLEM_NAME"], row["FILE_PATH"] + " · " + row["FUNCTION_OR_CLASS"],
                  row["ROOT_CAUSE"], row["ACTUAL_BEHAVIOR"], row["VALIDATION_STATUS"],
                  row["FINAL_DISPOSITION"], row["REMAINING_BLOCKER"])
        rows.append("| " + " | ".join((v or "—").replace("|", "\\|") for v in values) + " |")
    rows += ["", "## Canonical phase checkpoints", "",
             "| Phase | Name | Formal status | Implementation | Integration | Criteria | Mandatory | Pass | Partial | Fail | Blocked | Unverified |",
             "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for row in phase["phases"]:
        counts = row["criterionCounts"] or {}
        values = [row[k] for k in ("phaseId", "name", "formalStatus", "implementationStatus", "integrationStatus",
                                   "totalApprovedCriteria", "mandatoryCriteriaCount")]
        values.extend(counts.get(k) for k in ("PASS", "PARTIAL", "FAIL", "BLOCKED", "NOT_VERIFIED"))
        rows.append("| " + " | ".join(str(v) if v is not None else "—" for v in values) + " |")
    rows += ["", "## Release readiness", "",
             "The candidate has zero of seven release gates passed. Competition readiness remains unverified. "
             "The retained P03 evidence is 25/36. P04 records 4 pass, 10 fail, 1 partial and 1 unexecuted. "
             "P06 retains 31/32. P09 is prepared subject to P04 and explicit authorization.", ""]
    for file, body in (
        ("TOTAL_REMEDIATION_ENGINEERING_REPORT.md", "\n".join(rows)),
        ("ROOT_CAUSE_ANALYSIS.md", "\n".join(["# Root causes", ""] + [
            f"- {row['PROBLEM_ID']} {row['ROOT_CAUSE']}" for row in items
            if row["FINAL_DISPOSITION"] in (FIXED, REUSED, PENDING)] +
            [f"- {row['id']} {row['finding']}" for row in new_defects] + [""])),
        ("REMAINING_ENGINEERING_ROADMAP.md", "\n".join([
            "# Remaining engineering work", "",
            "The canonical dependencies and owning phases remain in the [40-phase matrix](CANONICAL_P01_P40_VALIDATION_MATRIX.json).",
            "The [retained roadmap](../../../../../docs/evidence/CODEX.LOCAL.PHASE.VALIDATION.01/REMAINING_ENGINEERING_ROADMAP.md) records the earlier qualification.",
            "",
        ] + [f"- {row['PROBLEM_ID']} {row['REMAINING_BLOCKER']}" for row in items if row["REMAINING_BLOCKER"]] + [""])),
    ):
        (EVIDENCE / file).write_text(body, encoding="utf-8", newline="\n")
    names = sorted(p for p in EVIDENCE.iterdir() if p.is_file() and p.name != "SHA256SUMS")
    (EVIDENCE / "SHA256SUMS").write_text("".join(f"{digest(p)}  {p.name}\n" for p in names),
                                       encoding="utf-8", newline="\n")
    print(json.dumps({"checkpoint": head, "problemDispositions": Counter(row["FINAL_DISPOSITION"] for row in items),
                      "evidenceFiles": len(names)}))


def preserve_case_ids(locked):
    prior = set(case_results("LOCKED_FINAL_REGRESSION_RETRY.json"))
    current = set(case_results(locked))
    prefix = "tests.test_mec05_http::test_custody_rejects_unsupported_json_before_persistence"
    alias = {f"{prefix}[body4-TOO_DEEP]": f"{prefix}[body5-TOO_DEEP]"} if locked == "F05_AUDIT_ADMISSION_AFTER.json" else {}
    mapped = {alias.get(case, case) for case in prior}
    assert mapped <= current
    return {"previousCases": len(prior), "retainedCases": len(mapped), "addedCases": sorted(current - mapped),
            "changedPytestDisplayIds": alias}


if __name__ == "__main__":
    main()
