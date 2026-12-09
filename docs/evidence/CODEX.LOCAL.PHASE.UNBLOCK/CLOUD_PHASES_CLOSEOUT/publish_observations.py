from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import subprocess


LOCAL = Path(__file__).resolve().parent
ROOT = LOCAL.parents[5]
REPO = ROOT / ".cache/veritrace-cloud-closeout"
OUT = REPO / "docs/evidence/CLOUD_CLOSEOUT"
QUALIFIED = LOCAL / "qualified"
OUT.mkdir(exist_ok=True)


def read(path):
    return json.loads(path.read_bytes())


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def emit(name, value):
    (OUT / name).write_text(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")


def git(*args):
    return subprocess.check_output(["git", "-c", f"safe.directory={REPO.as_posix()}", "-C", str(REPO), *args],
                                   timeout=30).decode().strip()


def cases(path):
    return read(path)["results"]["cases"]


def counts(result, unexecuted=0):
    by_status = Counter(value if isinstance(value, str) else value["status"] for value in result.values())
    return {"collected": len(result) + unexecuted, "executed": len(result) - by_status["SKIP"],
            "passed": by_status["PASS"], "failed": by_status["FAIL"], "skipped": by_status["SKIP"],
            "unexecuted": unexecuted}


plain_path = QUALIFIED / "PG_P33_FULL_OBSERVATION.json"
encrypted_path = QUALIFIED / "PG_CONTINUE_INTEGRATED_OBSERVATION.json"
plain, encrypted = cases(plain_path), cases(encrypted_path)
assert len(plain) == 647 and plain == encrypted and set(plain.values()) == {"PASS"}
baseline = cases(LOCAL.parent / "PG_P33_FULL_OBSERVATION.json")
assert len(baseline) == 607 and baseline.keys() <= plain.keys()
added = {name for name in plain if any(label in name for label in (
    "test_f01_integer_value_admission_checks_fraction_and_exponent_spellings",
    "test_throttle_inflight_counts_against_limit", "test_throttle_state_is_bounded_and_expires",
    "test_preauth_accounting_uses_restricted_shared_admission_boundary", "test_worker_exit_preserves_encrypted_staging"))}
assert len(added) == 6
f04_path = QUALIFIED / "PG_P35_FULL_OBSERVATION.json"
reference_path = QUALIFIED / "PG_REFERENCE_OBSERVATION.json"
f04 = cases(f04_path) if f04_path.exists() else cases(LOCAL / f04_path.name)
reference = cases(reference_path) if reference_path.exists() else None
assert len(f04) == 43 and set(f04.values()) == {"PASS"}

vitest_path = LOCAL / "REACT_VITEST_VERIFIED.json"
browser_path = LOCAL / "REACT_BROWSER_VERIFIED.json"
lint_path = LOCAL / "REACT_ESLINT_VERIFIED.json"
fixture_browser = LOCAL / "REACT_FIXTURE_BROWSER_HOST_CHROME.json"
vitest = read(vitest_path)
browser = read(browser_path)["stats"]
lint = read(lint_path)
assert vitest["numPassedTests"] == 661 and browser["expected"] == 2
assert sum(row["errorCount"] + row["warningCount"] for row in lint) == 0
source = read(LOCAL / "SOURCE_OBSERVATION.json")
emit("SOURCE_OBSERVATION.json", source)
emit("REGRESSION.json", {
    "productCommit": git("rev-parse", "HEAD"), "productTree": git("rev-parse", "HEAD:product"),
    "migrationHead": "0016_harden_shared_login_accounting.sql",
    "migrationSha256": digest(REPO / "product/src/veritrace/migrations/0016_harden_shared_login_accounting.sql"),
    "backend": {"keylessLab": counts(plain), "encryptedLab": counts(encrypted), "caseIds": sorted(plain),
                "retainedFrom607": len(baseline), "inferredIncomingCloudCaseIds": sorted(plain.keys() - added),
                "cloudCaseReconciliation": "Cloud published aggregate counts. The 641-case identity set is inferred from the exact test-source delta containing six added cases.",
                "newCaseIds": sorted(added), "evidenceSha256": [digest(plain_path), digest(encrypted_path)],
                "initialHarnessFailure": "The pilot preregistration seal and traces were absent from the isolated bundle. Exact incoming files were supplied to both reruns.",
                "initialFailureEvidenceSha256": [digest(LOCAL / plain_path.name), digest(LOCAL / encrypted_path.name)]},
    "f04": {"historical": {"passed": 40, "failed": 4, "collected": 44}, "current": counts(f04, 1),
            "caseIds": sorted(f04), "excludedScope": "One direct vulnerability reproduction case was deselected.",
            "sourceCommit": "8dd8114a4f86de2c3372a22775e127b529de1d2e",
            "evidenceSha256": digest(f04_path if f04_path.exists() else LOCAL / f04_path.name)},
    "reference": {"current": counts(reference), "caseIds": sorted(reference), "evidenceSha256": digest(reference_path)}
                 if reference is not None else {"current": "PENDING", "lastQualified": 80},
    "frontend": {"TypeScript": "PASS", "Vite": "PASS", "Vitest": vitest["numPassedTests"],
                 "ESLint": {"files": len(lint), "errors": 0, "warnings": 0},
                 "incidentBrowser": {"passed": browser["expected"], "axeViolations": 0, "api": "synthetic fixture"},
                 "fixtureBrowser": read(fixture_browser)["stats"] if fixture_browser.exists() else "HOST_CHROME_RUN_IN_PROGRESS",
                 "fixtureBrowserInitialLaunch": "The pinned Chromium executable was absent. Retried using the established F03_CHROME setting.",
                 "evidenceSha256": [digest(path) for path in (vitest_path, browser_path, lint_path, fixture_browser) if path.exists()],
                 "apiContractSha256": digest(REPO / "product/frontend/src/live/api/__contract__/incidents-manifest.json")},
})

updates = {
    "PROBLEM-06": "Shared per-identity throttling and distinct tenant authentication retained. NEW-P1-12 exercised against PostgreSQL.",
    "PROBLEM-07": "F01 exact integer-valued numeric admission now covers exponent and fraction spellings. OD-JCS-1 remains open.",
    "PROBLEM-11": "Shared authentication accounting qualified through migration 0016. Durable NLP and product two-process R7/RL-08 remain open.",
    "PROBLEM-12": "Shared admission and fencing retained. Durable NLP queue and lease lifecycle require product qualification.",
    "PROBLEM-13": "Existing evidence-binding and child-lease fixtures pass. Durable NLP evidence/version and completion transaction are open.",
    "PROBLEM-15": "PRB-CL-24 qualifies upload staging and interrupted-process behavior under LAB_ONLY_NOT_PD04. PD-04 stays open.",
    "PROBLEM-17": "Integrated durable restart and tenant tests pass. EXP-05 produced bounded synthetic results, with no production grace decision.",
    "PROBLEM-18": "PRB-CL-01–11 and 16–20 exercise P25/P27 in the isolated product. TLP:RED and complete projection coverage remain open.",
    "PROBLEM-19": "ML and NLP remain distinct. Product NLP exposure and product two-process resource qualification remain open.",
    "PROBLEM-22": "DASH-05 handoff and linked custody are integrated. Other Cloud route and dashboard bindings remain open.",
    "PROBLEM-23": "TypeScript, Vite, ESLint and Vitest pass. Corrected the Windows fixture preview URL and isolated the live incident browser suite.",
    "PROBLEM-24": "Incident action and separate custody flows pass axe assertions in Chromium. Broader coverage is tracked by suite.",
    "PROBLEM-31": "PRB-CL-12, 13 and 21 qualified using a TEST DOUBLE. Genuine historical 404 and current upstream qualification remain open.",
    "PROBLEM-32": "Cloud and cumulative histories consolidated and laboratory regression qualified. Formal release gates remain open.",
}
previous_register = LOCAL.parent / "TOTAL_PROBLEM_REGISTER_PHASE_UNBLOCK.json"
original = read(previous_register)
assert original["originalProblemCount"] == len(original["records"]) == 32
for row in original["records"]:
    if row["PROBLEM_ID"] in updates:
        row["CLOUD_CLOSEOUT_OBSERVATION"] = updates[row["PROBLEM_ID"]]
(LOCAL / "ORIGINAL_32_UPDATED.json").write_text(json.dumps(original, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
cloud = read(REPO / "docs/problems/CLOUD_PROBLEM_REGISTER.json")["problems"]
assert len(cloud) == 25
for row in cloud:
    if row["id"] == "PRB-CL-25":
        row["integrationDisposition"] = "FOUR_REPORTED_FAILURES_CORRECTED_43_DEFENSIVE_CASES_PASS_ONE_UNEXECUTED"
    elif row["id"] == "PRB-CL-24":
        row["integrationDisposition"] = "BOTH_ENCRYPTED_STAGING_PATHS_QUALIFIED_WITH_ACTUAL_WORKER_EXIT_LAB_ONLY_NOT_PD04"
    elif row["id"] == "PRB-CL-18":
        row["integrationDisposition"] = "BLOCKED_PENDING_ORIGINAL_SOURCE_AND_AUDIENCE_CONTRACT_OWNER_DECISION"
    else:
        row["integrationDisposition"] = row["status"]
emit("PROBLEM_RECONCILIATION.json", {
    "originalCount": 32, "previousRegisterSha256": digest(previous_register),
    "originalIssues": [{"id": row["PROBLEM_ID"], "title": row["PROBLEM_NAME"],
                        "priorDisposition": row["FINAL_DISPOSITION"], "observation": updates.get(row["PROBLEM_ID"])}
                       for row in original["records"]],
    "cloudIssues": [{name: row.get(name) for name in ("id", "phase", "requirement", "reproduction", "status",
                                                      "limitation", "integrationDisposition")} for row in cloud],
    "duplicateFindings": {"PRB-CL-25": ["NEW-P1-10", "NEW-P1-11", "NEW-P1-12", "PROBLEM-11"],
                          "NEW-P1-12": ["PROBLEM-06", "PROBLEM-11"], "PRB-CL-24": ["PROBLEM-15"],
                          "PRB-CL-12/13/21": ["PROBLEM-31"]},
    "newIssues": {"CLOUD-CLOSEOUT-01": "Windows preview-server default filesystem path used a file URL pathname. Fixed via fileURLToPath.",
                  "CLOUD-CLOSEOUT-02": "Live-incident browser spec matched fixture-only config. Scoped to its dedicated live-preview config.",
                  "CLOUD-CLOSEOUT-03": "The private backend bundle omitted two sealed EXP-05 inputs. Both reruns pass after bundling the exact files.",
                  "CLOUD-CLOSEOUT-04": "Earlier JCS lexical checks allowed rounding of integral decimal or exponent spellings. F01 admission and the original package member digests were checked."},
})

previous_matrix = read(LOCAL.parent / "CANONICAL_PHASE_MATRIX_CONTINUATION.json")
roadmap = read(REPO / "docs/architecture/ENGINEERING_ROADMAP.json")["phases"]
assert len(roadmap) == 40
phase_updates = {"P12": "Shared login accounting verified with real PostgreSQL contention, expiry and bucket bounds.",
                 "P18": updates["PROBLEM-15"], "P25": updates["PROBLEM-18"], "P26": updates["PROBLEM-17"],
                 "P27": updates["PROBLEM-18"], "P28": updates["PROBLEM-31"], "P30": updates["PROBLEM-11"],
                 "P32": updates["PROBLEM-07"], "P33": updates["PROBLEM-22"],
                 "P35": "40/44 historical F04. All 43 applicable defensive cases passed. One direct vulnerability reproduction case stays unexecuted.",
                 "P24": "Historic C0 anchored result preserved. Every archived JSON member retained its canonical digest in the corrected candidate."}
gates = {"GATE-01": "P09 prerequisite and pending contract or requirements decisions",
         "GATE-02": "Genuine Registry and BCBCTI qualification on cumulative candidate",
         "GATE-03": "Complete product demonstration of required engines and AI capabilities",
         "GATE-04": "Genuine end-to-end Registry, BCBCTI and Asset Explorer integration",
         "GATE-05": "Production security, recovery, performance and scientific requirements",
         "GATE-06": "Independent execution of BB-01–18 and required human evaluations",
         "GATE-07": "Approved competition report, repository, demonstration and submission readiness"}
emit("PHASES_AND_GATES.json", {
    "denominators": {"phases": 40, "modules": 24, "pillars": 5, "innovations": 6, "requirements": 63,
                     "capabilities": 67, "stories": 104, "scenarios": 465, "entities": 52, "workflows": 25,
                     "interfaces": 33, "stateMachines": 15, "dashboards": 16, "mathematicalEngines": 11,
                     "experiments": 12, "securityControls": 20, "blackBoxScenarios": 18, "releaseGates": 7},
    "phases": [{**row, "formallyAccepted": row["id"] in previous_matrix["formallyAcceptedPhases"],
                "observation": phase_updates.get(row["id"], previous_matrix["evidenceChanges"].get(row["id"]))}
               for row in roadmap],
    "gates": {name: {"disposition": "NOT_PASSED", "remaining": remaining} for name, remaining in gates.items()},
    "auth01": {"conditionallyGranted": 2, "consumed": 0, "remaining": 2, "genuineServicesStarted": False,
               "c6": "NOT_AUTHORIZED"},
})

checks = sorted(path for path in OUT.iterdir() if path.is_file() and path.name != "SHA256SUMS")
(OUT / "SHA256SUMS").write_text("".join(f"{digest(path)}  {path.name}\n" for path in checks), encoding="utf-8")
