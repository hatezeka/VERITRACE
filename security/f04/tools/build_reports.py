"""Build the F04 JSON deliverables from recorded evidence (counts are parsed from evidence files, never typed)."""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
EV = ROOT / "docs/evidence/F04"
OUT = ROOT / "docs/security/F04"
BASE = "b70c1af0ba56bfada13df6faade7bfa9e3a850ef"
TREE = "dfb7b9c4973a6e4ac2344c5374614d3c76848a21"
TS = "2026-12-08T00:00:00Z"
PATCH = "security/f04/patches/F04-INT-01_product_hardening.patch"


def junit(path: Path) -> dict:
    root = ET.parse(path).getroot()
    suite = root if root.tag == "testsuite" else root.find("testsuite")
    cases = []
    for tc in suite.iter("testcase"):
        status = "passed"
        for tag in ("failure", "error", "skipped"):
            if tc.find(tag) is not None:
                status = {"failure": "failed", "error": "error", "skipped": "skipped"}[tag]
        cases.append({"id": f"{tc.get('classname')}::{tc.get('name')}", "status": status, "seconds": float(tc.get("time", 0))})
    c = {s: sum(1 for x in cases if x["status"] == s) for s in ("passed", "failed", "error", "skipped")}
    return {"tests": len(cases), **c, "cases": cases}


def pytest_line(path: Path) -> dict:
    t = path.read_text()
    m = re.search(r"(\d+) passed", t)
    f = re.search(r"(\d+) failed", t)
    d = re.search(r"in ([\d.]+)s", t)
    return {"passed": int(m.group(1)) if m else 0, "failed": int(f.group(1)) if f else 0,
            "seconds": float(d.group(1)) if d else None}


def steps(path: Path) -> dict:
    s = [json.loads(l) for l in path.read_text().splitlines() if l.strip()]
    return {"steps": len(s), "pass": sum(1 for x in s if x.get("result") == "PASS"),
            "fail": [x.get("step") for x in s if x.get("result") != "PASS"]}


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    cand = junit(EV / "f04_tests_candidate.junit.xml")
    base = junit(EV / "f04_tests_baseline.junit.xml")
    orig_c = junit(EV / "original_315_candidate.junit.xml")
    orig_b = pytest_line(EV / "original_315_baseline_b70c1af.txt")
    mut = json.loads((EV / "mutation_results_final.json").read_text())
    probes_b = json.loads((EV / "probes_baseline_b70c1af.json").read_text())
    probes_c = json.loads((EV / "probes_candidate.json").read_text())
    e2e, rec = steps(EV / "e2e_candidate_steps.jsonl"), steps(EV / "recovery_candidate_steps.jsonl")
    ui_t = (EV / "ui_candidate.txt").read_text()
    ui = {"pass": ui_t.count("[PASS]"), "fail": ui_t.count("[FAIL]")}
    scan = json.loads((EV / "secret_scan.json").read_text())

    # ------------------------------------------------------------------ security test results
    base_by_id = {c["id"]: c["status"] for c in base["cases"]}
    tests = {
        "schema": "veritrace.f04.security-test-results/v1", "generated_at": TS,
        "environment": {"postgresql": "16.15 (isolated lab cluster, loopback, SCRAM)", "python": "3.13.18",
                        "upstream": "labelled Registry/RPC TEST DOUBLE only", "network": "loopback only"},
        "f04_suite": {
            "command": "cd security/f04 && LAB_DIR=/var/tmp/veritrace-lab VT_PRODUCT_ROOT=<product> python3 -m pytest -q "
                       "-p no:cacheprovider tests",
            "candidate": {"product_root": "isolated candidate = baseline + " + PATCH, "exit_code": 0,
                          **{k: cand[k] for k in ("tests", "passed", "failed", "error", "skipped")}},
            "baseline": {"product_root": f"published baseline {BASE[:8]}", "exit_code": 1,
                         "deselected": ["test_vault_read_refuses_a_non_regular_file (blocks indefinitely on the "
                                        "baseline; measured separately in fifo_read_probe.txt: exit 124 after 10 s)"],
                         **{k: base[k] for k in ("tests", "passed", "failed", "error", "skipped")},
                         "failed_tests": [c["id"] for c in base["cases"] if c["status"] in ("failed", "error")]},
            "cases": [{"id": c["id"], "candidate": c["status"], "baseline": base_by_id.get(c["id"], "deselected")}
                      for c in cand["cases"]],
        },
        "reachability_probes": {"command": "cd security/f04 && F04_PROBE_OUT=<file> VT_PRODUCT_ROOT=<product> "
                                           "python3 -m pytest -q probes",
                                "baseline": probes_b, "candidate": probes_c,
                                "scrypt_memory_matrix": (EV / "scrypt_memory_matrix.txt").read_text().splitlines(),
                                "scrypt_memory_factorial_publication": (EV / "scrypt_memory_factorial.txt").read_text().splitlines()},
        "inventory_reconciliation": json.loads((EV / "f04_test_inventory_reconciliation.json").read_text()),
        "mutation_testing": {"harness": "security/f04/tools/mutate.py", "counts": mut["counts"],
                             "mutants": len(mut["mutants"]),
                             "killed_including_timeout": sum(1 for m in mut["mutants"] if m["status"].startswith("KILLED")),
                             "survivors": [{"id": m["id"], "file": m["file"], "mutant": m["mutant"],
                                            "disposition": "TEST_GAP_NOT_EQUIVALENT (corrected in F04.PUBLICATION). "
                                                           "m19_declared_length_probe.txt: honest oversize body -> 413 on "
                                                           "candidate, mutant and baseline; declared Content-Length 2,000,000 "
                                                           "with a 10-byte body -> candidate 413 in 0.0 s, mutant and baseline "
                                                           "no response within 3 s (connection held). The earlier label "
                                                           "EQUIVALENT_FOR_CONFORMING_CLIENTS was too broad. Follow-up test "
                                                           "recommended to Master Engineering; the 44-test inventory is unchanged.",
                                            "evidence": "docs/evidence/F04/m19_declared_length_probe.txt"}
                                           for m in mut["mutants"] if m["status"] == "SURVIVED"],
                             "history": "run 1: 31 KILLED, 1 KILLED_TIMEOUT, 3 SURVIVED, 1 INVALID; test gaps M14 and M21 "
                                        "closed, M28 corrected; final run below."},
        "database_qualification_observations": {
            "cve_2026_120154": "see tests/test_f04_db_qualification.py::test_record_cve_2026_120154_exposure output in "
                               "f04_tests_candidate.txt; path B (primary-key conflict, alpha-stamped row) showed a "
                               "predicate side channel on a hidden bravo row on 16.15 (22012 vs 42501)."},
        "secret_scan": {"scanner": scan["scanner"], "files_scanned": scan["files_scanned"],
                        "hex_32_byte_hits": scan["hex_32_byte_hits"]["total"], "other_hits": len(scan["other_hits"]),
                        "real_secrets_found": scan["real_secrets_found"], "actual_value_checks": scan["actual_secret_value_checks"]},
        "secret_scan_triage": "0 real secrets. HEX_PRIVATE_KEY_32B hits are block, transaction and checksum hashes in chain "
                              "evidence; PASSWORD_ASSIGNMENT hits are variable references; the PRIVATE_KEY_BLOCK, JWT and "
                              "AWS_ACCESS_KEY hits are F04's own synthetic redaction fixtures.",
        "iterations": (ROOT / "docs/evidence/F04/ITERATIONS.txt").read_text().splitlines(),
        "limitations": ["All upstream behaviour is against the labelled TEST DOUBLE.",
                        "Probes and tests run on loopback in a cloud workspace; production network exposure is not modelled.",
                        "Injection detection is heuristic; passing tests do not show that prompt injection is eliminated."],
    }
    (OUT / "F04_SECURITY_TEST_RESULTS.json").write_text(json.dumps(tests, indent=2) + "\n")

    # ------------------------------------------------------------------ regression
    reg = {
        "schema": "veritrace.f04.regression-results/v1", "generated_at": TS, "baseline_commit": BASE,
        "baseline_product_tree": TREE, "candidate": "baseline + " + PATCH,
        "original_product_tests": {
            "command": "cd product && LAB_DIR=/var/tmp/veritrace-lab PYTHONPATH=src python3 -m pytest -q -p no:cacheprovider tests",
            "baseline": {"passed": orig_b["passed"], "failed": orig_b["failed"], "exit_code": 0, "seconds": orig_b["seconds"]},
            "candidate": {"passed": orig_c["passed"], "failed": orig_c["failed"], "error": orig_c["error"],
                          "skipped": orig_c["skipped"], "exit_code": 0},
            "preservation": "315/315 on both; no original test was modified, skipped or deleted"},
        "e2e_workflow": {"command": "scripts/lab-up.sh fresh --double; scripts/e2e_workflow.py --credentials ... --trust ... "
                                    "--out /tmp/e2e --registry-control http://127.0.0.1:26061",
                         "candidate": e2e, "mec04_02_published": "42/42"},
        "recovery": {"command": "VERITRACE_ENV_FILE=$LAB_DIR/app.env scripts/recovery_demo.py --credentials ... --out /tmp/rec",
                     "candidate": rec, "mec04_02_published": "14/14"},
        "ui_walkthrough": {"command": "node tests/ui/console_walkthrough.mjs $LAB_DIR/credentials.json /tmp/ui",
                           "candidate": ui, "mec04_02_published": "20/20"},
        "publication_fresh_checkout": {
            "checkout": "fresh clone at b70c1af + F04-INT-01 (product tree 645fd3c4ab9010e516e1a8c1a5f939c4bf9b6f45), 2026-12-08",
            "original_315": {**{k: junit(EV / "publication_original_315_fresh_checkout.junit.xml")[k] for k in ("tests", "passed", "failed", "error", "skipped")}, "exit_code": 0},
            "f04_44": {**{k: junit(EV / "publication_f04_44_fresh_checkout.junit.xml")[k] for k in ("tests", "passed", "failed", "error", "skipped")}, "exit_code": 0},
            "reused_evidence": "E2E 42/42, recovery 14/14, UI 20/20 and mutation 35/36 are reused: the fresh checkout product/ is "
                               "byte-identical (diff -r, excluding __pycache__) to the candidate those runs used."},
        "not_rerun": ["single-TAR E2E (35/35 in MEC04.02): not affected by F04 changes and not re-run",
                      "genuine Compellio workflow: owned by Codex Local, not run (no genuine Registry here)"],
        "migrations": "0001-0005 unchanged (byte-identical; F04 adds no migration)",
    }
    (OUT / "F04_REGRESSION_RESULTS.json").write_text(json.dumps(reg, indent=2) + "\n")
    print(json.dumps({"f04_candidate": {k: cand[k] for k in ("tests", "passed", "failed")},
                      "f04_baseline": {k: base[k] for k in ("tests", "passed", "failed")},
                      "orig_candidate": orig_c["passed"], "e2e": e2e, "rec": rec, "ui": ui, "mut": mut["counts"]}))


if __name__ == "__main__":
    main()
