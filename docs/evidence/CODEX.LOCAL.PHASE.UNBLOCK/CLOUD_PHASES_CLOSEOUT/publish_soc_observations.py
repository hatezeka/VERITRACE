from hashlib import sha256
import json
from pathlib import Path


LOCAL = Path(__file__).resolve().parent
ROOT = LOCAL.parents[5]
OUT = ROOT / ".cache/veritrace-cloud-closeout/docs/evidence/CLOUD_CLOSEOUT"


def read(path):
    return json.loads(path.read_bytes())


def write(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


reports = {"plain": LOCAL / "soc/PG_P33_FULL_OBSERVATION.json",
           "encrypted": LOCAL / "soc/PG_CONTINUE_INTEGRATED_OBSERVATION.json",
           "browserInBrowserFixture": LOCAL / "SOC_BROWSER.json", "vitest": LOCAL / "SOC_VITEST_RETRY.json",
           "lint": LOCAL / "SOC_ESLINT.json", "priorFixtureBrowser": LOCAL / "REACT_FIXTURE_BROWSER_HOST_CHROME.json"}
base = read(OUT / "REGRESSION.json")
for mode in ("plain", "encrypted"):
    backend = read(reports[mode])
    assert backend["status"] == "PASS" and set(backend["results"]["cases"].values()) == {"PASS"}
    assert sorted(backend["results"]["cases"]) == base["backend"]["caseIds"]
lint = read(reports["lint"])
assert len(lint) == 204 and sum(row["errorCount"] + row["warningCount"] for row in lint) == 0
assert read(reports["vitest"])["numPassedTests"] == 661
browser = read(reports["browserInBrowserFixture"])["stats"]
fixture_browser = read(reports["priorFixtureBrowser"])["stats"]
assert browser["expected"] == 3 and browser["unexpected"] == 0
assert fixture_browser["expected"] == 461 and fixture_browser["unexpected"] == 0
manifest = ROOT / ".cache/veritrace-cloud-closeout/product/frontend/src/live/api/__contract__/incidents-manifest.json"
write(OUT / "SOC_REGRESSION.json", {
    "productCommit": "a62e63e64c6b9ffc7688c9be521179304fe79727",
    "productTree": "161e56be95968a89b5d9f2bca8930e5b4d8b9ff6",
    "before": "DASH-06 was unconnected and authenticated principals were not told their SOC console grants.",
    "after": "DASH-06 lists and reads exact event revisions, lists and filters alerts, and submits authorized versioned alert actions.",
    "apiContractSha256": digest(manifest),
    "backend": {"keylessLab": base["backend"]["keylessLab"], "encryptedLab": base["backend"]["encryptedLab"],
                "authorizationCase": "tests.test_cloud_p25_alerts::test_prb_cl_02_alerts_can_be_listed",
                "caseIdentitySource": "REGRESSION.json"},
    "frontend": {"typescript": "PASS", "vite": "PASS", "vitestPassed": 661, "lintFiles": len(lint),
                 "lintWarnings": 0, "lintErrors": 0, "browserPassed": 3, "axeViolations": 0,
                 "fixtureBrowserOnPriorPreviewCheckpoint": {"passed": fixture_browser["expected"], "skipped": fixture_browser["skipped"],
                                                              "failed": fixture_browser["unexpected"]}},
    "coveredOperations": ["soc.event.read", "soc.alert.read", "soc.alert.triage"],
    "limitations": ["Rule-window submission, coverage and closing an escalated alert with an incident disposition remain API-only.",
                    "CTI and BCBCTI console bindings are still pending."],
    "evidenceSha256": {name: digest(path) for name, path in reports.items()},
})
phase = read(OUT / "PHASES_AND_GATES.json")
for row in phase["phases"]:
    if row["id"] == "P25":
        row["observation"] += " DASH-06 now lists events and alerts and submits authorized alert lifecycle requests."
    elif row["id"] == "P33":
        row["observation"] = "DASH-05 incident custody and DASH-06 event and alert paths are connected. CTI and BCBCTI views remain open."
write(OUT / "PHASES_AND_GATES.json", phase)
register = read(OUT / "PROBLEM_RECONCILIATION.json")
for row in register["originalIssues"]:
    if row["id"] == "PROBLEM-22":
        row["observation"] = "DASH-05 custody and DASH-06 event and alert workflows are integrated. CTI and BCBCTI bindings remain open."
write(OUT / "PROBLEM_RECONCILIATION.json", register)
local_register = read(LOCAL / "ORIGINAL_32_UPDATED.json")
problem22 = next(row for row in local_register["records"] if row["PROBLEM_ID"] == "PROBLEM-22")
problem22["CLOUD_CLOSEOUT_OBSERVATION"] = next(row["observation"] for row in register["originalIssues"] if row["id"] == "PROBLEM-22")
write(LOCAL / "ORIGINAL_32_UPDATED.json", local_register)
checks = sorted(path for path in OUT.iterdir() if path.is_file() and path.name != "SHA256SUMS")
(OUT / "SHA256SUMS").write_text("".join(f"{digest(path)}  {path.name}\n" for path in checks), encoding="utf-8")
