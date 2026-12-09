import csv
from hashlib import sha256
import json
from pathlib import Path
import subprocess


LOCAL = Path(__file__).resolve().parent
PROJECT = LOCAL.parents[5] / ".cache/veritrace-cloud-closeout"
OUT = PROJECT / "docs/evidence/CLOUD_CLOSEOUT"


def read(path):
    return json.loads(path.read_bytes())


def write(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def git(*args):
    return subprocess.check_output(["git", "-c", f"safe.directory={PROJECT.as_posix()}", "-C", str(PROJECT), *args],
                                   timeout=30).decode().strip()


def qualification(path, expected, *, unexecuted=0):
    observed = read(path)
    assert observed["status"] == "PASS", path.name
    cases = observed["results"]["cases"]
    assert len(cases) == expected and set(cases.values()) == {"PASS"}, path.name
    for name, checksum in observed["productFileDigests"].items():
        assert digest(PROJECT / name) == checksum, (path.name, name)
    return {"collected": expected + unexecuted, "executed": expected, "passed": expected, "failed": 0,
            "skipped": 0, "unexecuted": unexecuted, "cases": sorted(cases), "sha256": digest(path)}


final = LOCAL / "projection"
retained = LOCAL / "queue"
plain = qualification(final / "PG_P33_FULL_OBSERVATION.json", 651)
encrypted = qualification(retained / "PG_CONTINUE_INTEGRATED_OBSERVATION.json", 651)
assert plain["cases"] == encrypted["cases"]
prior = read(OUT / "REGRESSION.json")
assert set(prior["backend"]["caseIds"]) <= set(plain["cases"])
additional = sorted(set(plain["cases"]) - set(prior["backend"]["caseIds"]))
assert len(additional) == 4
f04 = qualification(retained / "PG_P35_FULL_OBSERVATION.json", 43, unexecuted=1)
reference = qualification(retained / "PG_REFERENCE_OBSERVATION.json", 80)

sources = {"auditRaceBefore": LOCAL / "audit/PG_CONTINUE_FULL_OBSERVATION.json",
           "auditRaceAfter": LOCAL / "audit/PG_P33_RETRY_OBSERVATION.json",
           "auditPrivacyBefore": final / "PG_CONTINUE_FULL_OBSERVATION.json",
           "auditPrivacyAfter": final / "PG_P33_RETRY_OBSERVATION.json",
           "nlpQueueTargeted": LOCAL / "queue/PG_P33_RETRY_OBSERVATION.json",
           "broaderBrowser": LOCAL / "FINAL_FIXTURE_BROWSER.json", "liveBrowser": LOCAL / "FINAL_LIVE_BROWSER.json",
           "vitest": LOCAL / "CONSOLIDATED_VITEST.json", "eslint": LOCAL / "FINAL_ESLINT.json"}
assert read(sources["auditRaceBefore"])["status"] == read(sources["auditPrivacyBefore"])["status"] == "FAIL"
assert read(sources["auditRaceAfter"])["status"] == read(sources["auditPrivacyAfter"])["status"] == "PASS"
frontend = read(sources["broaderBrowser"])["stats"]
live = read(sources["liveBrowser"])["stats"]
lint = read(sources["eslint"])
assert live["expected"] == 4 and live["unexpected"] == 0
assert read(sources["vitest"])["numPassedTests"] == 661
assert sum(row["errorCount"] + row["warningCount"] for row in lint) == 0
manifest = PROJECT / "product/frontend/src/live/api/__contract__/incidents-manifest.json"
published = read(OUT / "SOURCE_OBSERVATION.json")
worker_operations = {"CAP-13-02": set(), "CAP-16-03": set()}
with (PROJECT / "product/src/veritrace/data/ROLE_CAPABILITY_MATRIX.csv").open(encoding="utf-8", newline="") as matrix:
    for row in csv.DictReader(matrix):
        if row["capability_id"] in worker_operations and row["operation"] == "execute":
            worker_operations[row["capability_id"]].add(row["actor_id"])
assert all(roles == {"ACT-WORKER"} for roles in worker_operations.values())
write(OUT / "CONSOLIDATED_REGRESSION.json", {
    "productCommit": git("rev-parse", "HEAD"), "productTree": git("rev-parse", "HEAD:product"),
    "migrationHead": "0017_nlp_job_admission.sql",
    "migrationSha256": digest(PROJECT / "product/src/veritrace/migrations/0017_nlp_job_admission.sql"),
    "apiContractSha256": digest(manifest), "incomingCloudCommit": published["incoming"],
    "backend": {"keylessLab": plain, "encryptedLab": {key: value for key, value in encrypted.items() if key != "cases"},
                "addedAfterFirstConsolidation": additional},
    "f04": f04, "reference": reference,
    "frontend": {"TypeScript": "PASS", "Vite": "PASS", "Vitest": 661, "ESLintFiles": len(lint),
                 "ESLintErrors": 0, "ESLintWarnings": 0, "liveBrowser": {"passed": 4, "axeViolations": 0},
                 "fixtureBrowser": {"passed": frontend["expected"], "skipped": frontend["skipped"],
                                    "failed": frontend["unexpected"], "flaky": frontend["flaky"]},
                 "newCloudRoutesConnected": 12, "workerOnlyRouteCapabilities": {cap: sorted(roles) for cap, roles in worker_operations.items()}},
    "nlp": {"durable": ["exact vault bytes and digest", "idempotent SM-12 job record", "shared PostgreSQL admission",
                        "cross-process quota and replay", "queued cancellation", "audit history"],
            "notQualified": ["durable worker leasing and heartbeat", "running-job cancellation and recovery",
                             "fenced result persistence and review", "two-process product route R7/RL-08"],
            "publicRoute": "DISABLED"},
    "auditRaceRootCause": "23505 at audit append after a concurrent writer committed beyond the report snapshot.",
    "auditProjection": "CTI metadata withheld before resource filters and immediately reevaluated after grant revocation. Underlying evidence and complete chain verification are retained.",
    "evidenceSha256": {name: digest(path) for name, path in sources.items()},
})
register = read(OUT / "PROBLEM_RECONCILIATION.json")
register["newIssues"].update({
    "CLOUD-CLOSEOUT-06": "Repeatable-read SOC and CTI views could append audit against a stale sequence. Audited reads now use the current chain before returning.",
    "CLOUD-CLOSEOUT-07": "Broad audit projections disclosed restricted CTI identifiers. Product audit metadata now uses the current CTI audience; resource filters cannot reveal withheld identifiers.",
    "CLOUD-CLOSEOUT-08": "An explicitly empty classification set expanded to default permissions. It stays empty and the NLP gate refuses protected input before probing the child.",
})
updates = {
    "PROBLEM-11": "Shared login and durable vault-bound NLP admission qualified. Product execution and two-process R7/RL-08 remain open.",
    "PROBLEM-12": "Two independent product service processes shared an admission and enforced the same quota. The public-route R7/RL-08 campaign remains open.",
    "PROBLEM-13": "NLP jobs bind exact verified vault bytes, digest, tenant, grant, purpose and case. Durable result binding remains open.",
    "PROBLEM-18": "P25/P27 application reads, audit ordering and current CTI audience projections qualified in both vault profiles. TLP:RED owner policy remains open.",
    "PROBLEM-19": "Durable SM-12 request, replay, admission, queued cancellation and audit implemented. Worker completion, recovery and review remain open.",
    "PROBLEM-22": "DASH-05, DASH-06 and DASH-07 use authenticated product routes. Two Cloud execution routes remain limited to ACT-WORKER.",
    "PROBLEM-31": "Read-only BCBCTI status and exact reconciliation are connected in DASH-07 and qualified with TEST_DOUBLE. The retained genuine 404 and original assurance limits remain.",
    "PROBLEM-32": "Laboratory integration and cumulative qualification updated. Formal release gates and current genuine integration remain open.",
}
for row in register["originalIssues"]:
    row["observation"] = updates.get(row["id"], row["observation"])
write(OUT / "PROBLEM_RECONCILIATION.json", register)
original = read(LOCAL / "ORIGINAL_32_UPDATED.json")
for row in original["records"]:
    if row["PROBLEM_ID"] in updates:
        row["CLOUD_CLOSEOUT_OBSERVATION"] = updates[row["PROBLEM_ID"]]
write(LOCAL / "ORIGINAL_32_UPDATED.json", original)
phase = read(OUT / "PHASES_AND_GATES.json")
for row in phase["phases"]:
    updated = {"P25": updates["PROBLEM-18"], "P27": updates["PROBLEM-18"], "P28": updates["PROBLEM-31"],
               "P30": updates["PROBLEM-19"], "P33": updates["PROBLEM-22"], "P35": "43 applicable defensive F04 tests passed on migration head 0017. One direct reproduction remains unexecuted."}
    if row["id"] in updated:
        row["observation"] = updated[row["id"]]
write(OUT / "PHASES_AND_GATES.json", phase)
checks = sorted(path for path in OUT.iterdir() if path.is_file() and path.name != "SHA256SUMS")
(OUT / "SHA256SUMS").write_text("".join(f"{digest(path)}  {path.name}\n" for path in checks), encoding="utf-8")
