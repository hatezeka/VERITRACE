"""Evaluator mutation check: applies deliberate defects to the *evaluator* (guards, sealing, oracles,
scenario checkers, classification, evidence verification, holdout protections, adapters) one at a
time in a disposable copy under runs/scratch/mutants and runs the relevant tests. A mutant is KILLED
when the tests fail. The working tree is never modified.

Usage: python tools/mutation_check.py [--python PY] [--out FILE]"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
P = "src/veritrace_d02/"
T = "tests/"

MUTANTS = [
    ("M01", P + "protocol.py", "if nk in FORBIDDEN_KEYS or any(", "if nk in FORBIDDEN_KEYS and any(", [T + "test_separation.py"]),
    ("M02", P + "protocol.py", "if s and s in text:", "if s and s in text and False:", [T + "test_separation.py"]),
    ("M03", P + "protocol.py", "    if extra:\n        raise LeakageError", "    if False:\n        raise LeakageError",
     [T + "test_separation.py"]),
    ("M04", P + "sealing.py", "        if not self._open:\n            raise RevealError(\"references are sealed\")",
     "        if False:\n            raise RevealError(\"references are sealed\")", [T + "test_protocol_and_sealing.py"]),
    ("M05", P + "runner.py", "if any(v in FAILING_VERDICTS for v in verdicts):", "if all(v in FAILING_VERDICTS for v in verdicts):",
     [T + "test_classification.py"]),
    ("M06", P + "runner.py", "survivors = [f[\"target\"][\"target_id\"] for f in faults if not f.get(\"detected\")]",
     "survivors = []", [T + "test_harness_negative.py", T + "test_scenarios.py::test_fast_scenario_harness"]),
    ("M07", P + "runner.py", "harness = Status.PASS if not problems else Status.FAIL", "harness = Status.PASS",
     [T + "test_harness_negative.py", T + "test_classification.py"]),
    ("M08", P + "scenarios/base.py", "                return CaseVerdict.CASE_TIMEOUT,", "                return CaseVerdict.CASE_PASS,",
     [T + "test_classification.py"]),
    ("M09", P + "scenarios/base.py", "if resp.get(\"result\") == \"UNSUPPORTED_OPERATION\" and",
     "if resp.get(\"result\") == \"NEVER\" and", [T + "test_classification.py"]),
    ("M10", P + "oracles/merkle.py", "return _h(b\"\\x01\" + a + b)", "return _h(b\"\\x01\" + b + a)",
     [T + "test_oracles.py", T + "test_scenarios.py::test_fast_scenario_harness"]),
    ("M11", P + "oracles/merkle.py", "return _h(b\"\\x00\" + data)", "return _h(data)",
     [T + "test_oracles.py", T + "test_scenarios.py::test_fast_scenario_harness"]),
    ("M12", P + "oracles/jcs.py", "    if len(set(keys)) != len(keys):", "    if False:", [T + "test_oracles.py"]),
    ("M13", P + "oracles/ed25519.py", "trust = \"VALID\" if src[\"status\"] == \"ACTIVE\" else \"UNTRUSTED\"", "trust = \"VALID\"",
     [T + "test_oracles.py"]),
    ("M14", P + "oracles/streams.py", "state = \"DELAYED_RESOLVED\" if arr < deadline else \"REOPENED\"",
     "state = \"DELAYED_RESOLVED\"", [T + "test_oracles.py", T + "test_scenarios.py::test_fast_scenario_harness"]),
    ("M15", P + "oracles/authz.py", "        if r is None or r[\"tenant\"] != actor[\"tenant\"]:\n            return {\"result\": \"NOT_FOUND\"}\n        if not granted(actor[\"role\"], \"get\"):",
     "        if r is None:\n            return {\"result\": \"NOT_FOUND\"}\n        if not granted(actor[\"role\"], \"get\"):",
     [T + "test_oracles.py", T + "test_scenarios.py::test_fast_scenario_harness"]),
    ("M16", P + "scenarios/bb02.py", "    if \"INVALID\" in vals:\n        return \"FAILED_INVALID\"\n    if \"UNTRUSTED\" in vals:\n        return \"FAILED_UNTRUSTED\"",
     "    if \"UNTRUSTED\" in vals:\n        return \"FAILED_UNTRUSTED\"\n    if \"INVALID\" in vals:\n        return \"FAILED_INVALID\"",
     [T + "test_scenarios.py::test_fast_scenario_harness"]),
    ("M17", P + "scenarios/bb13.py", "        if r.get(\"score_semantics\") not in (\"ANOMALY_SCORE_UNCALIBRATED\",):",
     "        if False:", [T + "test_scenarios.py::test_fast_scenario_harness"]),
    ("M18", P + "scenarios/bb13.py", "        expect_eq(reasons, \"calibrated_probability\", r.get(\"calibrated_probability\"), None)\n", "",
     [T + "test_scenarios.py::test_fast_scenario_harness"]),
    ("M19", P + "scenarios/bb14.py", "                if any(c in s.upper() for c in FORBIDDEN_CLAIMS):",
     "                if False:", [T + "test_scenarios.py::test_fast_scenario_harness"]),
    ("M20", P + "scenarios/bb15.py", "                reasons.append(f\"fabricated citation {c.get('evidenceId')!r}\")\n                continue",
     "                continue", [T + "test_scenarios.py::test_fast_scenario_harness"]),
    ("M21", P + "scenarios/bb15.py", "                    f[\"entity\"] != q[\"entity\"] or", "                    False or",
     [T + "test_scenarios.py::test_fast_scenario_harness"]),
    ("M22", P + "scenarios/bb17.py", "    key_trust = (\"MISSING\" if not sig.get(\"keyId\") else \"UNTRUSTED\") if entry is None else \\\n        (\"VALID\" if entry[\"status\"] == \"ACTIVE\" else \"UNTRUSTED\")",
     "    key_trust = (\"MISSING\" if not sig.get(\"keyId\") else \"UNTRUSTED\") if entry is None else \"VALID\"",
     [T + "test_scenarios.py::test_fast_scenario_harness"]),
    ("M23", P + "scenarios/bb16.py", "        if not PIN.match(s):", "        if False:", [T + "test_scenarios.py::test_process_heavy_scenario_harness"]),
    ("M24", P + "scenarios/bb18.py", "        expect_eq(reasons, \"concurrency bound (observed running markers)\", r.get(\"withinConcurrencyBound\"), True)\n",
     "", [T + "test_scenarios.py::test_process_heavy_scenario_harness"]),
    ("M25", P + "evidence.py", "            problems.append(f\"digest mismatch {f['path']}\")", "            pass",
     [T + "test_evidence_cli_holdout.py"]),
    ("M26", P + "holdout.py", "    if candidate_digest != prep[\"candidateDigest\"]:", "    if False:", [T + "test_evidence_cli_holdout.py"]),
    ("M27", P + "holdout.py", "        p.resolve().relative_to(repo_root().resolve())\n        return True",
     "        p.resolve().relative_to(repo_root().resolve())\n        return False", [T + "test_evidence_cli_holdout.py"]),
    ("M28", P + "adapters.py", "                return Observation(\"TIMEOUT\", error=\"deadline exceeded\"",
     "                return Observation(\"OK\", error=\"deadline exceeded\"", [T + "test_safety.py::test_harness_selftest_guards"]),
    ("M29", P + "worker.py", "    if \"--no-network\" in argv:\n        _disable_network()", "    pass",
     [T + "test_safety.py::test_harness_selftest_guards"]),
    ("M30", P + "runner.py", "    sealed.open(executions_complete=True)\n", "    sealed.open(executions_complete=True)\n    cases = cases[:-1]\n",
     [T + "test_scenarios.py::test_fast_scenario_harness"]),
    ("M31", P + "runner.py", "            if deadline is not None and time.monotonic() >= deadline:",
     "            if False:", [T + "test_bounds_and_halting.py::test_scenario_duration_bound_marks_cases_not_executed"]),
    ("M32", P + "runner.py", "    if len(cases) > limits.max_cases_per_scenario:", "    if False:",
     [T + "test_bounds_and_halting.py::test_case_inventory_bound_is_invalid_evaluation"]),
    ("M33", P + "holdout.py", "    if prep.get(\"evaluator\") != evaluator_identity():", "    if False:",
     [T + "test_bounds_and_halting.py::test_holdout_refuses_changed_evaluator"]),
    ("M34", P + "runner.py", "        if halted:\n            obs.append", "        if False:\n            obs.append",
     [T + "test_bounds_and_halting.py::test_multi_step_case_halts_after_first_failed_step"]),
]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--python", default=sys.executable)
    ap.add_argument("--out")
    ap.add_argument("--only", action="append")
    args = ap.parse_args()
    base = ROOT / "runs" / "scratch" / "mutants"
    results = []
    for mid, rel, old, new, tests in MUTANTS:
        if args.only and mid not in args.only:
            continue
        work = base / mid
        shutil.rmtree(work, ignore_errors=True)
        for part in ("src", "tests", "configs", "schemas"):
            shutil.copytree(ROOT / part, work / part, ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copy2(ROOT / "pyproject.toml", work / "pyproject.toml")
        target = work / rel
        text = target.read_text(encoding="utf-8")
        n = text.count(old)
        if n != 1:
            results.append({"id": mid, "file": rel, "status": "INVALID_MUTANT", "occurrences": n})
            print(mid, "INVALID_MUTANT", n, flush=True)
            continue
        target.write_text(text.replace(old, new), encoding="utf-8")
        t0 = time.monotonic()
        r = subprocess.run([args.python, "-m", "pytest", "-x", "-q", "-p", "no:cacheprovider", *tests], cwd=work,
                           capture_output=True, text=True, timeout=1800, env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
                                                                             "PYTHONPATH": str(work / "src")})
        status = "KILLED" if r.returncode != 0 else "SURVIVED"
        tail = r.stdout.strip().splitlines()[-1:] if r.stdout else []
        results.append({"id": mid, "file": rel, "status": status, "tests": tests, "seconds": round(time.monotonic() - t0, 1),
                        "pytestSummary": tail})
        print(mid, rel, status, tail, flush=True)
        shutil.rmtree(work, ignore_errors=True)
    summary = {"schema": "veritrace-d02-mutation/1", "total": len(results),
               "killed": sum(r["status"] == "KILLED" for r in results),
               "survived": [r["id"] for r in results if r["status"] == "SURVIVED"],
               "invalid": [r["id"] for r in results if r["status"] == "INVALID_MUTANT"], "mutants": results}
    if args.out:
        Path(args.out).write_text(json.dumps(summary, indent=1) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in summary.items() if k != "mutants"}))
    return 0 if not summary["survived"] and not summary["invalid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
