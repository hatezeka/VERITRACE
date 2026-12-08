"""Write docs/evidence/F04/MANIFEST.json: purpose, producing command and SHA-256 of every F04 evidence file."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
EV = ROOT / "docs/evidence/F04"
T, P = "security/f04", "product"
D = {
    "original_315_baseline_b70c1af.txt": ("Original 315 tests on the published baseline", f"cd {P} && PYTHONPATH=src python3 -m pytest -q -p no:cacheprovider tests"),
    "original_315_candidate.txt": ("Original 315 tests on the patched candidate", "same, in the candidate worktree"),
    "original_315_candidate.junit.xml": ("JUnit of the above", "--junitxml"),
    "publication_original_315_fresh_checkout.txt": ("F04.PUBLICATION: 315 tests on a fresh clone of b70c1af + patch", "same, in /tmp/f04-pubcheck/product"),
    "publication_original_315_fresh_checkout.junit.xml": ("JUnit of the above", "--junitxml"),
    "f04_tests_candidate.txt": ("F04 suite (44) on the candidate, incl. CVE-2026-120154 observation", f"cd {T} && VT_PRODUCT_ROOT=<candidate>/product python3 -m pytest -q -rA -s tests"),
    "f04_tests_candidate.junit.xml": ("JUnit of the above", "--junitxml"),
    "f04_tests_baseline.txt": ("F04 suite on the baseline (31 pass, 12 fail, 1 deselected)", f"cd {T} && VT_PRODUCT_ROOT=product python3 -m pytest -q -rA -k 'not non_regular_file' tests"),
    "f04_tests_baseline.junit.xml": ("JUnit of the above", "--junitxml"),
    "publication_f04_44_fresh_checkout.txt": ("F04.PUBLICATION: F04 suite on the fresh checkout", f"cd {T} && VT_PRODUCT_ROOT=/tmp/f04-pubcheck/product python3 -m pytest -q tests"),
    "publication_f04_44_fresh_checkout.junit.xml": ("JUnit of the above", "--junitxml"),
    "f04_test_inventory_reconciliation.json": ("Reconciliation of baseline (43 selected) and final (44) F04 inventories", "computed from the JUnit files"),
    "probes_baseline_b70c1af.json": ("Reachability probe observations, baseline", f"cd {T} && F04_PROBE_OUT=... VT_PRODUCT_ROOT=product python3 -m pytest -q probes"),
    "probes_candidate.json": ("Reachability probe observations, candidate", "same, VT_PRODUCT_ROOT=<candidate>/product"),
    "scrypt_memory_matrix.txt": ("Original scrypt memory observations (993 MiB, 161 MiB)", f"python3 -I {T}/probes/scrypt_memory_matrix.py <product> <N> [MALLOC_ARENA_MAX=..]"),
    "scrypt_memory_factorial.txt": ("F04.PUBLICATION 2x2 factorial: code bound vs MALLOC_ARENA_MAX=2", "same script, both trees, arenas default/2, N=8/32/64"),
    "fifo_read_probe.txt": ("Vault read of a planted FIFO: baseline blocks (exit 124), candidate refuses", "inline python -I with timeout 10 (F04 report)"),
    "m19_declared_length_probe.txt": ("Evidence that surviving mutant M19 is NOT equivalent", f"python3 -I {T}/probes/m19_declared_length_probe.py <product> <port> <datadir>"),
    "mutation_results_run1.json": ("Mutation run 1 (history: 31 KILLED, 1 KILLED_TIMEOUT, 3 SURVIVED, 1 INVALID)", f"python3 {T}/tools/mutate.py --product <candidate>/product --timeout 90"),
    "mutation_results_run2.json": ("Mutation rerun of M14, M19, M21, M22, M28 after test-gap fixes", "--only M14 M19 M21 M22 M28"),
    "mutation_results_final.json": ("Final full mutation run (34 KILLED, 1 KILLED_TIMEOUT, 1 SURVIVED)", f"python3 {T}/tools/mutate.py --product <candidate>/product --timeout 90"),
    "mutation_final_console.txt": ("Console output of the final mutation run", "stdout of the above"),
    "e2e_candidate.txt": ("E2E workflow console output (labelled TEST DOUBLE)", "product/scripts/e2e_workflow.py --registry-control http://127.0.0.1:26061"),
    "e2e_candidate_steps.jsonl": ("E2E steps (42/42 PASS)", "written by e2e_workflow.py"),
    "e2e_candidate_summary.json": ("E2E summary", "written by e2e_workflow.py"),
    "recovery_candidate.txt": ("Recovery demonstration console output", "VERITRACE_ENV_FILE=$LAB_DIR/app.env product/scripts/recovery_demo.py"),
    "recovery_candidate_steps.jsonl": ("Recovery steps (14/14 PASS)", "written by recovery_demo.py"),
    "ui_candidate.txt": ("Browser walkthrough (20/20 PASS, Playwright + Chrome)", "node product/tests/ui/console_walkthrough.mjs"),
    "lab_up_candidate.txt": ("Isolated laboratory bring-up with the TEST DOUBLE", "product/scripts/lab-up.sh fresh --double"),
    "deploy_systemd_analyze.txt": ("systemd unit verify + offline security exposure 1.1", f"systemd-analyze verify / security --offline=true {T}/deploy/veritrace-api.service"),
    "deploy_runtime_check.txt": ("Candidate app as nobody: uid, NoNewPrivs, health, Host 421, 0700 dirs", "setpriv --reuid=nobody ... uvicorn (F04 report)"),
    "secret_scan.json": ("Pattern secret scan with triage and actual-value checks (0 real secrets)", "inline python over git ls-files + F04 trees"),
    "ITERATIONS.txt": ("Every failed or corrected step, ITER-00..ITER-07", "maintained by hand during F04 and F04.PUBLICATION"),
}


def main() -> None:
    files = sorted(p for p in EV.iterdir() if p.is_file() and p.name != "MANIFEST.json")
    missing = [p.name for p in files if p.name not in D]
    stale = [n for n in D if not (EV / n).exists()]
    if missing or stale:
        raise SystemExit(f"manifest out of date: undescribed={missing} absent={stale}")
    out = {"schema": "veritrace.f04.evidence-manifest/v1", "baseline": "b70c1af0ba56bfada13df6faade7bfa9e3a850ef",
           "environment": "F04 cloud workspace; PostgreSQL 16.15 isolated loopback cluster; Python 3.13.18; labelled TEST DOUBLE only; "
                          "no genuine Registry, STIX or chain writes",
           "files": [{"file": p.name, "sha256": hashlib.sha256(p.read_bytes()).hexdigest(), "bytes": p.stat().st_size,
                      "purpose": D[p.name][0], "produced_by": D[p.name][1]} for p in files]}
    (EV / "MANIFEST.json").write_text(json.dumps(out, indent=2) + "\n")
    print(f"{len(files)} evidence files described")


if __name__ == "__main__":
    main()
