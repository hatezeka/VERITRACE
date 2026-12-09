from hashlib import sha256
import json
from pathlib import Path


LOCAL = Path(__file__).resolve().parent
OUT = LOCAL.parents[5] / ".cache/veritrace-cloud-closeout/docs/evidence/CLOUD_CLOSEOUT"


def read(path):
    return json.loads(path.read_bytes())


def write(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


before = LOCAL / "nlp/PG_CONTINUE_FULL_OBSERVATION.json"
after = LOCAL / "nlp/PG_P33_RETRY_OBSERVATION.json"
plain = LOCAL / "nlp/PG_P33_FULL_OBSERVATION.json"
encrypted = LOCAL / "nlp/PG_CONTINUE_INTEGRATED_OBSERVATION.json"
case = "tests.test_nlp_worker_binding::test_real_child_waits_for_postgresql_lease"
assert read(before)["results"]["cases"][case]["status"] == "FAIL"
assert len(read(after)["results"]["cases"]) == 7 and set(read(after)["results"]["cases"].values()) == {"PASS"}
for path in (plain, encrypted):
    run = read(path)
    assert run["status"] == "PASS" and len(run["results"]["cases"]) == 647
    assert set(run["results"]["cases"].values()) == {"PASS"}
write(OUT / "NLP_WORKER_REGRESSION.json", {
    "productCommit": "d50b4827832b87326db2a09606d918bc8da23f74",
    "productTree": "b27cd7b1d8673b715aef11ea62c0ff3c10de892a",
    "case": case, "source": "product/src/veritrace_ai/nlp/worker.py",
    "before": "The worker process could see request.json in its private work directory before the parent granted its PostgreSQL-backed lease.",
    "after": "No named payload file was present while the actual child waited for its lease. The worker received its input from an anonymous descriptor and returned a bounded result through a separate descriptor. Fenced completion passed.",
    "targeted": {"collected": 7, "executed": 7, "passed": 7, "failed": 0, "skipped": 0, "unexecuted": 0},
    "fullPlainPassed": 647, "fullEncryptedPassed": 647,
    "evidenceSha256": {"before": digest(before), "after": digest(after), "fullPlain": digest(plain), "fullEncrypted": digest(encrypted)},
    "scope": "NLP isolated worker protection in synthetic Linux and PostgreSQL fixtures. Persistent product jobs, review and two-process R7/RL-08 remain unqualified. The product NLP route remains disabled.",
})
register = read(OUT / "PROBLEM_RECONCILIATION.json")
register["newIssues"]["CLOUD-CLOSEOUT-05"] = "The NLP gateway staged protected text in a named request file before child admission. Request and result now use anonymous memory-backed descriptors."
write(OUT / "PROBLEM_RECONCILIATION.json", register)
phase = read(OUT / "PHASES_AND_GATES.json")
for row in phase["phases"]:
    if row["id"] == "P30":
        row["observation"] = "Anonymous worker request and result transfer passed real child lease tests. Durable product NLP, review and two-process R7/RL-08 remain unqualified."
write(OUT / "PHASES_AND_GATES.json", phase)
checks = sorted(path for path in OUT.iterdir() if path.is_file() and path.name != "SHA256SUMS")
(OUT / "SHA256SUMS").write_text("".join(f"{digest(path)}  {path.name}\n" for path in checks), encoding="utf-8")
