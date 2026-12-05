"""Small, hand-specified mutation analysis for the C02 engines.

Each mutant is one semantic change to a copy of the engine source in a temporary directory (the
repository is never modified; C01 is reached through a read-only symlink). The C02 suite, excluding the
git-dependent isolation module, runs against every mutant; a mutant is KILLED when at least one test
fails. A surviving mutant is reported, never hidden.

Usage:  python tools/mutation_check.py [--json OUT]
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

C02 = Path(__file__).resolve().parents[1]
C01_SRC = C02.parent / "src"

# (identifier, file, exact original text, replacement, intent)
MUTANTS: list[tuple[str, str, str, str, str]] = [
    ("H-dup-ignores-identity", "gaps.py", "if prev[0] == digest and prev[1] == obs.evidence_id:",
     "if prev[0] == digest:", "duplicate must require same identity as well as digest"),
    ("H-deadline-off-by-one", "gaps.py", "now < g.basis_time + dec.window:",
     "now <= g.basis_time + dec.window:", "grace deadline boundary"),
    ("H-clock-ignored", "gaps.py", "        if clock_ok is not True:\n            return \"CLOCK_UNQUALIFIED\"",
     "        if False:\n            return \"CLOCK_UNQUALIFIED\"", "unqualified clock must block confirmation"),
    ("H-silence-ignored", "gaps.py", "        if h is Health.SILENT:", "        if False:",
     "collector silence must block confirmation"),
    ("H-reset-keeps-gaps", "gaps.py",
     "                trans += self._pause(self._board(old), \"EPOCH_RESET\", obs.receipt_time)\n", "",
     "authenticated reset must pause old-epoch gaps"),
    ("H-premature-uncounted", "gaps.py", "            board.stats[\"premature_confirmations\"] += 1\n", "",
     "premature confirmations must be counted"),
    ("H-find-excludes-hi", "gaps.py", "            if g.lo <= k <= g.hi:", "            if g.lo <= k < g.hi:",
     "interval lookup boundary"),
    ("H-adjacent-opens-gap", "gaps.py", "            if k > board.frontier + 1:", "            if k > board.frontier:",
     "in-order arrival must not open a gap"),
    ("H-untrusted-checkpoint", "gaps.py", "        if cp.trusted is not True:", "        if False:",
     "untrusted checkpoints must be ignored"),
    ("H-confirmed-to-pending", "gaps.py",
     "G.CONFIRMED_OBSERVABLE: frozenset({G.UNKNOWN, G.REOPENED}),",
     "G.CONFIRMED_OBSERVABLE: frozenset({G.UNKNOWN, G.REOPENED, G.PENDING}),", "SM-06 table fidelity"),
    ("H-quantile-rank", "gaps.py", "rank = max(1, math.ceil(q * n))", "rank = max(1, math.floor(q * n))",
     "nearest-rank quantile"),
    ("H-censoring-ignored", "gaps.py", "(math.inf if s.censored else s.delay)", "(s.delay)",
     "censored delays must not be treated as observed"),
    ("H-heartbeat-index-stale", "gaps.py", "        bisect.insort(self._times, hb.receipt_time)\n        self._dirty = True\n",
     "        bisect.insort(self._times, hb.receipt_time)\n", "silent-period index must be rebuilt after insertion"),
    ("H-silence-at-window-start", "gaps.py", "lo = bisect.bisect_right(self._silent_ends, t0)",
     "lo = bisect.bisect_right(self._silent_ends, t0 + 1)", "silence ending just inside the window counts"),
    ("G-visibility-open", "graph.py", "return node_id.tenant == tenant and node_id in self._nodes",
     "return node_id in self._nodes", "cross-tenant references must be NOT_VISIBLE"),
    ("G-self-loop-allowed", "graph.py", "        if edge.source == edge.target:\n            return self._reject",
     "        if False:\n            return self._reject", "self references rejected"),
    ("G-binding-dup-allowed", "graph.py", "        if existing is not None:\n            return MutationResult(Disposition.DUPLICATE, GReason.DUPLICATE_ASSERTION",
     "        if False:\n            return MutationResult(Disposition.DUPLICATE, GReason.DUPLICATE_ASSERTION",
     "one logical assertion per binding"),
    ("G-cycle-check-skipped", "graph.py", "        if rule.acyclic:\n            found, witness, exhausted",
     "        if False:\n            found, witness, exhausted", "DAG edge types must refuse cycles"),
    ("G-overwrite-node", "graph.py", "            if existing == node:", "            if True:",
     "different content under the same identity is a conflict, never a duplicate"),
    ("G-depth-off-by-one", "graph.py", "            if depth[n] >= budget.max_depth:",
     "            if depth[n] > budget.max_depth:", "traversal depth bound"),
    ("G-impact-through-node", "graph.py", "                if m == node or m in region:",
     "                if m in region:", "independent lineage must avoid the impacted node"),
    ("G-verified-without-digest", "graph.py", "and res.subject_digest == ev.digest and",
     "and", "independent verification must match the evidence digest"),
    ("X-invalid-ignored", "consistency.py", "    if Outcome.INVALID in outcomes:", "    if False:",
     "a digest mismatch must make the lineage INVALID"),
    ("X-chain-ignores-gaps", "consistency.py", "    if missing or absent:", "    if absent:",
     "a chain head must not be recomputed across a missing interval"),
]


def run_suite(root: Path, python: str) -> tuple[bool, float]:
    t0 = time.perf_counter()
    r = subprocess.run([python, "-m", "pytest", "-x", "-q", "-p", "no:cacheprovider", "tests",
                        "--ignore=tests/test_c01_isolation.py"], cwd=root, capture_output=True, text=True,
                       env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
    return r.returncode == 0, time.perf_counter() - t0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", type=Path)
    args = ap.parse_args()
    results = []
    with tempfile.TemporaryDirectory(prefix="c02-mut-") as tmp:
        base = Path(tmp) / "mathematical-engines"
        (base).mkdir()
        os.symlink(C01_SRC, base / "src")
        root = base / "c02"
        shutil.copytree(C02, root, ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache", ".hypothesis",
                                                                 "benchmarks", "tools"))
        ok, secs = run_suite(root, sys.executable)
        if not ok:
            print("baseline suite fails on the unmutated copy; aborting", file=sys.stderr)
            return 2
        print(f"baseline: pass ({secs:.1f}s)")
        for ident, fname, old, new, intent in MUTANTS:
            path = root / "src" / "veritrace_c02" / fname
            original = path.read_text()
            if original.count(old) != 1:
                results.append({"id": ident, "status": "NOT_APPLIED", "intent": intent})
                print(f"{ident}: NOT_APPLIED (site not unique)")
                continue
            path.write_text(original.replace(old, new))
            try:
                survived, secs = run_suite(root, sys.executable)
            finally:
                path.write_text(original)
            status = "SURVIVED" if survived else "KILLED"
            results.append({"id": ident, "file": fname, "status": status, "intent": intent,
                            "seconds": round(secs, 2)})
            print(f"{ident}: {status} ({secs:.1f}s)")
    killed = sum(r["status"] == "KILLED" for r in results)
    summary = {"python": sys.version.split()[0], "mutants": len(MUTANTS), "killed": killed,
               "survived": [r["id"] for r in results if r["status"] == "SURVIVED"],
               "not_applied": [r["id"] for r in results if r["status"] == "NOT_APPLIED"], "results": results}
    print(json.dumps({k: v for k, v in summary.items() if k != "results"}))
    if args.json:
        args.json.write_text(json.dumps(summary, indent=1) + "\n")
    return 0 if killed == len(MUTANTS) else 1


if __name__ == "__main__":
    raise SystemExit(main())
