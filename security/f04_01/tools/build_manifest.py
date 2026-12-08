#!/usr/bin/env python3
"""Build docs/evidence/F04.01/MANIFEST.json: purpose, producing command and SHA-256 per evidence file."""
import hashlib
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
EV = ROOT / "docs" / "evidence" / "F04.01"

T = "cd security/f04_01 && python3 -m pytest -q -p no:cacheprovider"
ENTRIES = {
    "functional.junit.xml": ("Single-process functional tests (NOT distributed qualification)", f"{T} tests/test_adm_functional.py --junitxml=..."),
    "functional.txt": ("Console output of the functional run", f"{T} tests/test_adm_functional.py"),
    "multiprocess.junit.xml": ("Distributed tests with independent OS processes", f"{T} tests/test_adm_multiprocess.py --junitxml=..."),
    "multiprocess.txt": ("Console output of the distributed run", f"{T} tests/test_adm_multiprocess.py"),
    "outage.junit.xml": ("Database outage fail-closed test (dedicated cluster stopped/started)", f"{T} tests/test_adm_zz_outage.py --junitxml=..."),
    "outage.txt": ("Console output of the outage run", f"{T} tests/test_adm_zz_outage.py"),
    "observations.json": ("Per-scenario observations recorded by the distributed and outage tests", "written by tests via adm_testing.results"),
    "measurements.json": ("Final laboratory measurements (after ITER-F4)", "python3 -I tools/measure_adm.py --out ..."),
    "measurements_run1_before_ITER-F4.json": ("Superseded measurement run that exposed the lease performance defect; kept for traceability", "python3 -I tools/measure_adm.py --out ..."),
    "mutation_results_run1.json": ("Mutation run 1: 25/27 killed (S14, S19 survived; test gaps)", "python3 tools/mutate_adm.py --out ..."),
    "mutation_results_run2.json": ("Re-run of S14 and S19 after test fixes", "python3 tools/mutate_adm.py --only S14 S19 --out ..."),
    "mutation_results_final.json": ("Final full mutation run: 27/27 killed", "python3 tools/mutate_adm.py --out ..."),
    "mutation_final_console.txt": ("Console output of the final mutation run", "python3 tools/mutate_adm.py"),
    "regression_checks.json": ("F04 checksum, tracked-file, product-tree and protected-ref regression checks", "see ENGINEERING_REPORT section 5"),
    "regression_f04_44.txt": ("Published F04 suite re-run against the candidate", "F04 test suite (44 tests)"),
    "final_confirmation.txt": ("All 30 tests re-run on the exact publication tree (functional 19, multi-process 10, outage 1)", "cd security/f04_01 && python3 -m pytest -q -p no:cacheprovider tests"),
    "ITERATIONS.txt": ("Defects found and fixed (ITER-F0..F4)", "hand-written log"),
}


def main() -> int:
    files = sorted(p.name for p in EV.iterdir() if p.is_file() and p.name != "MANIFEST.json")
    missing = [n for n in files if n not in ENTRIES]
    absent = [n for n in ENTRIES if n not in files]
    if missing or absent:
        print(f"undescribed={missing} absent={absent}", file=sys.stderr)
        return 1
    out = {
        "package": "F04.01",
        "postgresql_runtime": "16.15 (16.16 unavailable in this workspace; AC-20 BLOCKED)",
        "files": [
            {"file": n, "purpose": ENTRIES[n][0], "command": ENTRIES[n][1],
             "sha256": hashlib.sha256((EV / n).read_bytes()).hexdigest(), "bytes": (EV / n).stat().st_size}
            for n in files
        ],
    }
    (EV / "MANIFEST.json").write_text(json.dumps(out, indent=2) + "\n")
    print(f"MANIFEST.json: {len(files)} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
