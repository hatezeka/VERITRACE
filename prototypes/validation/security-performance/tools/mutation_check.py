"""Targeted mutation check of D03 evaluator logic (oracles, framework, gate checker,
percentile, accounting, scanner, regression gate, assessors).

Each mutant is applied to a temporary copy of src/ and the named kill check is run
against the copy. A mutant is KILLED when the check fails. Exact old text must occur
exactly once, so a stale mutant is reported as INVALID rather than silently skipped.
Usage: python tools/mutation_check.py [--out FILE]
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PKG = Path(__file__).resolve().parents[1]
M = "src/veritrace_d03/"
T = lambda *names: ("pytest", [f"tests/{n}" for n in names])
RC = lambda cid: ("run-control", cid)

MUTANTS = [
    # framework
    ("FW-1 crashed negative counted as detection", M + "framework.py", "                if res.status is not ExecStatus.COMPLETED:\n                    # Execution failure", "                if False:\n                    # Execution failure",
     T("test_harnesses.py::test_crashed_variant_is_error_not_detected")),
    ("FW-2 survived negative counted as detection", M + "framework.py", "elif failing:", "elif True:",
     T("test_harnesses.py::test_surviving_variant_fails_harness")),
    ("FW-3 negative status ignored in verdict", M + "framework.py", "neg_ok = bool(negatives) and all(", "neg_ok = True or all(",
     T("test_harnesses.py::test_surviving_variant_fails_harness")),
    ("FW-4 default conformity always true", M + "framework.py", "        ok = expected == observed\n", "        ok = True\n", RC("SC-12")),
    # benchmark statistics and accounting
    ("BE-1 percentile rank off by one", M + "bench.py", "math.ceil(p / 100 * len(s)) - 1", "min(len(s) - 1, math.ceil(p / 100 * len(s)))",
     T("test_bench.py::test_percentile_nearest_rank_hand_values")),
    ("BE-2 throughput counts failed attempts", M + "bench.py", "round(n_ok / wall_s, 3)", "round(len(rep[\"status\"]) / wall_s, 3)",
     T("test_bench.py::test_summarize_counts_failures_and_timeouts_separately")),
    ("BE-3 timeouts counted as failures", M + "bench.py", 'n_to = rep["status"].count("timeout")', 'n_to = rep["status"].count("fail")',
     T("test_bench.py::test_summarize_counts_failures_and_timeouts_separately")),
    ("BE-4 successful latency includes timeouts", M + "bench.py", 'ok = [l for l, s in zip(rep["lat_ns"], rep["status"]) if s == "ok"]',
     'ok = list(rep["lat_ns"])', T("test_bench.py::test_summarize_counts_failures_and_timeouts_separately")),
    ("BE-5 FSIZE limit misclassified", M + "bounded.py", ' or "File too large" in tail', "", T("test_bench.py::test_resource_limit_suite_all_pass")),
    # gate checker
    ("GA-1 self-review accepted", M + "gates.py", ' and r.get("id") != ev["producer"]', "", T("test_gates.py::test_self_review_rejected")),
    ("GA-2 artifact digest not checked", M + "gates.py", 'if content is not None and art.get("path") in content:', "if False:",
     T("test_gates.py::test_digest_mismatch_fails")),
    ("GA-3 INVALID item does not fail gate", M + "gates.py", 'if c.get("FAILED") or c.get("INVALID"):', 'if c.get("FAILED"):',
     T("test_gates.py::test_digest_mismatch_fails")),
    ("GA-4 prerequisite gates ignored", M + "gates.py", "        elif not prereq_ok:\n", "        elif False:\n",
     T("test_gates.py::test_missing_item_blocks_and_propagates")),
    ("GA-5 evidence class not checked", M + "gates.py", 'if ev["evidenceClass"] not in req["allowedClasses"]:', "if False:",
     T("test_gates.py::test_harness_evidence_not_eligible_for_formal_control", "test_gates.py::test_actual_repository_never_passes")),
    ("GA-6 PARTIAL evidence accepted", M + "gates.py", 'if ev["status"] != "PASS":', 'if ev["status"] not in ("PASS", "PARTIAL"):',
     T("test_gates.py::test_self_review_rejected")),
    ("GA-7 conflicting duplicates tolerated", M + "gates.py", "if len(distinct) > 1:", "if False:", T("test_gates.py::test_conflicting_duplicates_invalid")),
    # scanner
    ("SS-1 fingerprint discloses value", M + "secrets_scan.py",
     'return hmac.new(self.salt, value.encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:12]', "return value",
     T("test_scanner.py::test_detects_and_does_not_disclose")),
    ("SS-2 placeholders flagged", M + "secrets_scan.py", 'if rule == "CREDENTIAL_ASSIGNMENT" and PLACEHOLDER_RE.match(val):', "if False:",
     T("test_scanner.py::test_placeholders_not_flagged")),
    ("SS-3 binary files scanned", M + "secrets_scan.py", 'if b"\\x00" in data[:4096]:', "if False:",
     T("test_scanner.py::test_binary_and_oversize_skipped")),
    ("SS-4 allowlist ignored", M + "secrets_scan.py", "if (path, rule) in self.allow:", "if False:", T("test_scanner.py::test_allowlisted_finding_dismissed")),
    # regression gate oracle (SC-20)
    ("RG-1 historical counted as current", M + "regression.py", '        if r.get("evidenceClass") == H:\n            continue\n', "",
     T("test_static_assessors.py::test_regression_gate_oracle")),
    ("RG-2 rerun overwrites failure", M + "regression.py", 'current[r["check"]] = "FAIL" if "FAIL" in (prev, r["status"]) else r["status"]',
     'current[r["check"]] = r["status"]', T("test_static_assessors.py::test_regression_gate_oracle")),
    # assessors
    ("RL-1 non-PostgreSQL engine accepted", M + "rls_static.py", 'if str(claim["engine"]).lower() != ACCEPTABLE_ENGINE:', "if False:",
     T("test_static_assessors.py::test_rls_evidence_claim_classification")),
    ("CS-1 _FILE secret reference treated as literal", M + "container_static.py", 'and v.startswith("/run/secrets/")', "and False",
     T("test_static_assessors.py::test_container_static_flags_literal_secret_not_secret_file")),
    ("DA-1 unreachable advisory source reported complete", M + "depaudit.py",
     'complete = total > 0 and ok == total and native_assessed and osv_status.startswith("HTTP_2")', "complete = True",
     T("test_run_outputs.py::test_unavailable_advisory_source_is_not_clean")),
    # recovery oracle
    ("RC-1 duplicate external effects not counted", M + "recovery.py", "duplicates = sum(c - 1 for c in counts.values() if c > 1)", "duplicates = 0",
     T("test_recovery_backup.py::test_recovery_harness")),
    # control oracles (killed when the harness no longer PASSes)
    ("OR-03 authz oracle ignores operation", M + "controls/sc03.py", "if tuple(r) in allowed", "if tuple(r)[:2] in {a[:2] for a in allowed}", RC("SC-03")),
    ("OR-04 tenancy canary check removed", M + "controls/sc04.py", "        if observed != expected:\n            return False, \"differs from independent tenant-visibility oracle\"\n", "", RC("SC-04")),
    ("OR-07 keyverify oracle ignores purpose", M + "controls/sc07.py", ' or e["purpose"] != purpose', "", RC("SC-07")),
    ("OR-10 ratelimit oracle without refill", M + "controls/sc10.py", "tok = min(Fraction(cap), tok + (now - last) * rate)", "tok = min(Fraction(cap), tok)", RC("SC-10")),
    ("OR-12 replay oracle ignores expiry", M + "controls/sc12.py", '        if r["now"] - r["issued_at"] > W:\n            c = "EXPIRED"\n        elif', "        if", RC("SC-12")),
    ("OR-12b replay window boundary inclusive", M + "controls/sc12.py", 'if r["now"] - r["issued_at"] > W:', 'if r["now"] - r["issued_at"] >= W:', RC("SC-12")),
    ("TG-18a reference target eligibility boundary strict", M + "targets/retention.py", 'now - r["created"] >= self.min_days)', 'now - r["created"] > self.min_days)', RC("SC-18")),
    ("TG-18b reference target overdue boundary strict", M + "targets/retention.py", 'now - recs[i]["created"] >= self.min_days + self.grace', 'now - recs[i]["created"] > self.min_days + self.grace', RC("SC-18")),
    ("OR-18b retention overdue boundary strict", M + "controls/sc18.py", 's["now"] - present[i][1] >= MIN_RETENTION_DAYS + OVERDUE_GRACE_DAYS', 's["now"] - present[i][1] > MIN_RETENTION_DAYS + OVERDUE_GRACE_DAYS', RC("SC-18")),
    ("OR-18 retention minimum strict", M + "controls/sc18.py", 's["now"] - c >= MIN_RETENTION_DAYS', 's["now"] - c > MIN_RETENTION_DAYS', RC("SC-18")),
]


def run_check(src_root: Path, check) -> bool:
    """Return True when the check FAILS (mutant killed)."""
    env = {**os.environ, "PYTHONPATH": str(src_root / "src"), "PYTHONDONTWRITEBYTECODE": "1",
           "VERITRACE_REPO_ROOT": str(PKG.parents[2])}
    if check[0] == "pytest":
        cmd = [sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", *check[1]]
    else:
        cmd = [sys.executable, "-m", "veritrace_d03", "run-control", check[1]]
    p = subprocess.run(cmd, cwd=src_root, env=env, capture_output=True, text=True, timeout=600)
    return p.returncode != 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out")
    args = ap.parse_args()
    results = []
    with tempfile.TemporaryDirectory(prefix="d03-mut-") as d:
        base = Path(d) / "pkg"
        shutil.copytree(PKG, base, ignore=shutil.ignore_patterns("runs", "__pycache__", ".coverage*", "*.egg-info"))
        # baseline: every kill check must pass on unmutated code
        checks = {repr(m[4]): m[4] for m in MUTANTS}
        baseline_fail = [k for k, c in checks.items() if run_check(base, c)]
        if baseline_fail:
            print(json.dumps({"error": "kill checks fail on unmutated code", "checks": baseline_fail}))
            return 2
        for name, rel, old, new, check in MUTANTS:
            f = base / rel
            orig = f.read_text()
            if orig.count(old) != 1:
                results.append({"mutant": name, "file": rel, "status": "INVALID", "reason": f"pattern occurs {orig.count(old)} times"})
                continue
            f.write_text(orig.replace(old, new))
            try:
                killed = run_check(base, check)
            finally:
                f.write_text(orig)
            results.append({"mutant": name, "file": rel, "status": "KILLED" if killed else "SURVIVED", "killCheck": list(check) if check[0] == "run-control" else check[1]})
    summary = {"mutants": len(results), "killed": sum(r["status"] == "KILLED" for r in results),
               "survived": [r["mutant"] for r in results if r["status"] == "SURVIVED"],
               "invalid": [r["mutant"] for r in results if r["status"] == "INVALID"], "results": results}
    text = json.dumps(summary, indent=1)
    if args.out:
        Path(args.out).write_text(text)
    print(json.dumps({k: summary[k] for k in ("mutants", "killed", "survived", "invalid")}))
    return 0 if not summary["survived"] and not summary["invalid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
