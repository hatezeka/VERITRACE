"""Targeted mutation testing for the D01 harness.

Each mutant is one deliberate semantic change in an oracle, metric, guard or status rule.
The tool copies ``src`` into a gitignored scratch directory, applies one mutant, runs the
named test files against the mutated copy (pytest ``-o pythonpath=<copy>``; isolated workers
inherit the copy through ``adapters.SRC_DIR``) and records whether the suite failed
("killed"). A surviving mutant is a gap in the tests. The original source is never modified.

Usage: python tools/mutation_check.py [--out runs/mutation.json] [--only NAME ...]
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
WORK = ROOT / "runs" / "scratch" / "mutation"

M = "src/veritrace_d01/"
MUTANTS = [
    ("auc-ties", M + "metrics.py", "avg = (i + j) / 2 + 1", "avg = i + 1", ["tests/test_metrics.py"]),
    ("ap-step", M + "metrics.py", "ap += (recall - prev_recall) * precision", "ap += recall * precision",
     ["tests/test_metrics.py"]),
    ("precision-at-k-denominator", M + "metrics.py", "return len(relevant.intersection(ranked[:k])) / k",
     "return len(relevant.intersection(ranked[:k])) / max(1, min(k, len(ranked)))", ["tests/test_metrics.py"]),
    ("percentile-floor", M + "metrics.py", "return xs[lo] + (h - lo) * (xs[hi] - xs[lo])", "return xs[lo]",
     ["tests/test_metrics.py"]),
    ("merkle-short-proof", M + "oracles/merkle.py",
     '    if sn != 0:\n        return Verdict("INVALID", "PROOF_TOO_SHORT")\n    if r != root:',
     '    if r != root:', ["tests/test_oracles.py"]),
    ("merkle-conflicting-roots", M + "oracles/merkle.py", "if len(roots) > 1:", "if len(roots) > 2:",
     ["tests/test_oracles.py"]),
    ("jcs-key-order", M + "oracles/jcs.py", 'return k.encode("utf-16-be", "surrogatepass")',
     'return k.encode("utf-8", "surrogatepass")', ["tests/test_oracles.py"]),
    ("ed25519-domain", M + "oracles/ed25519.py", 'if case.get("domain", DOMAIN) != expected_domain:', "if False:",
     ["tests/test_oracles.py"]),
    ("gaps-heartbeat-window", M + "oracles/gaps.py", "deadline - H < t <= deadline", "deadline - H <= t <= deadline + 1",
     ["tests/test_oracles.py"]),
    ("seal-answer-scan", M + "sealing.py", "        if bad:\n", "        if False:\n", ["tests/test_sealing.py"]),
    ("holdout-register", M + "sealing.py", "if dataset_digest in OPENED_HOLDOUTS:", "if False:",
     ["tests/test_sealing.py"]),
    ("runner-fault-detection", M + "runner.py", 'entry["detected"] = score.mismatch_count > 0',
     'entry["detected"] = True', ["tests/test_runner.py"]),
    ("runner-status", M + "runner.py", "harness_status = Status.PASS if not problems else Status.FAIL",
     "harness_status = Status.PASS", ["tests/test_runner.py"]),
    ("config-seed", M + "config.py", "if not _is_int(seed) or not 0 <= seed < 2**63:", "if seed is None:",
     ["tests/test_config.py"]),
    ("config-thresholds", M + "config.py", 'not thresholds.get("approvedSource")', "False",
     ["tests/test_config.py"]),
    ("bootstrap-min-units", M + "stats.py", "if len(keys) < spec.min_units:", "if False:", ["tests/test_stats.py"]),
    ("validate-result-faults", M + "reporting.py", 'if not faults or not all(f.get("detected") for f in faults):',
     "if False:", ["tests/test_runner.py"]),
    ("timeout-classification", M + "adapters.py", 'reason = "TIMEOUT" if timed_out else',
     'reason = "ERROR" if timed_out else', ["tests/test_adapters.py"]),
    ("exp08-event-time-order", M + "experiments/exp08.py", "    if not order_by_arrival:\n        events.sort",
     "    if False:\n        events.sort", ["tests/test_experiments.py"]),
    ("exp09-refang", M + "experiments/exp09.py", '("[.]", "."), ', "", ["tests/test_experiments.py"]),
    ("exp10-v1-reachability", M + "experiments/exp10.py", '"ANOMALOUS": t + d <= 1}', '"ANOMALOUS": True}',
     ["tests/test_experiments.py"]),
    ("exp11-support-needs-quote", M + "experiments/exp11.py",
     ' or \\\n                f"{c[\'subject\']} {c[\'fact\']}" not in c["quote"]:', ":", ["tests/test_experiments.py"]),
    ("exp12-deadline-inclusive", M + "experiments/exp12.py",
     'late = (done - x["a"] >= x["D"]) if strict_deadline else (done - x["a"] > x["D"])',
     'late = (done - x["a"] >= x["D"])', ["tests/test_experiments.py"]),
    ("exp01-exact-bytes", M + "experiments/exp01.py",
     'return "VALID" if hashlib.sha256(presented).hexdigest() == recorded_digest else "INVALID"',
     'return "VALID" if hashlib.sha256(presented.rstrip(b"\\n")).hexdigest() == recorded_digest or '
     'hashlib.sha256(presented).hexdigest() == recorded_digest else "INVALID"', ["tests/test_experiments.py"]),
]


def run_mutant(name, rel, old, new, tests, python) -> dict:
    dest = WORK / name
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(SRC, dest / "src", ignore=shutil.ignore_patterns("__pycache__"))
    target = dest / rel
    text = target.read_text()
    if text.count(old) != 1:
        return {"mutant": name, "file": rel, "status": "INVALID_MUTANT", "detail": f"pattern occurs {text.count(old)}x"}
    target.write_text(text.replace(old, new))
    start = time.monotonic()
    proc = subprocess.run([python, "-m", "pytest", "-x", "-q", "-p", "no:cacheprovider", "-o",
                           f"pythonpath={dest / 'src'}", *tests], cwd=ROOT, capture_output=True, text=True,
                          timeout=900)
    lines = (proc.stdout or "").strip().splitlines()
    failed = [ln.split(" ", 1)[1].split(" - ")[0] for ln in lines if ln.startswith(("FAILED ", "ERROR "))]
    shutil.rmtree(dest)
    # a kill only counts when a test failed (exit 1); collection/usage errors (exit 2-4) are not kills
    status = "KILLED" if proc.returncode == 1 and failed else ("SURVIVED" if proc.returncode == 0 else "ERROR")
    return {"mutant": name, "file": rel, "tests": tests, "status": status, "pytestExit": proc.returncode,
            "seconds": round(time.monotonic() - start, 2), "killedBy": failed[:1]}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out")
    ap.add_argument("--only", nargs="*")
    args = ap.parse_args(argv)
    WORK.mkdir(parents=True, exist_ok=True)
    every = sorted({t for m in MUTANTS for t in m[4]})
    base = run_mutant("baseline-unmutated", MUTANTS[0][1], MUTANTS[0][2], MUTANTS[0][2], every, sys.executable)
    print(f"baseline (no mutation): {'PASS' if base['status'] == 'SURVIVED' else base['status']}", flush=True)
    if base["status"] != "SURVIVED":
        print("baseline suite does not pass on the unmutated copy; mutation results would be meaningless")
        return 2
    rows = []
    for m in MUTANTS:
        if args.only and m[0] not in args.only:
            continue
        r = run_mutant(*m, python=sys.executable)
        rows.append(r)
        print(f"{r['status']:15} {r['mutant']:32} {r.get('killedBy', r.get('detail', ''))}", flush=True)
    killed = sum(1 for r in rows if r["status"] == "KILLED")
    result = {"python": sys.version.split()[0], "baselinePassed": True, "mutants": len(rows), "killed": killed,
              "survived": [r["mutant"] for r in rows if r["status"] == "SURVIVED"],
              "invalid": [r["mutant"] for r in rows if r["status"] in ("INVALID_MUTANT", "ERROR")], "results": rows}
    print(f"killed {killed}/{len(rows)}")
    if args.out:
        Path(args.out).write_text(json.dumps(result, indent=1) + "\n")
    return 0 if killed == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())
