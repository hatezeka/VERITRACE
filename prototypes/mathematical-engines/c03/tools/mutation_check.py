"""Hand-specified mutation analysis for the C03 engines (I, J, K and the trust configuration).

Each mutant is one semantic change to a copy of the C03 source in a temporary directory that mirrors
the repository layout (the repository is never modified; C01, C02 and docs/ are reached through
read-only symlinks). The C03 suite, excluding the git-dependent isolation module, runs against every
mutant; a mutant is KILLED when at least one test fails. A surviving mutant is reported, never hidden.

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

C03 = Path(__file__).resolve().parents[1]
ENGINES = C03.parent
REPO = ENGINES.parents[1]

# (identifier, file, exact original text, replacement, intent)
MUTANTS: list[tuple[str, str, str, str, str]] = [
    ("I-extra-invalid-ignored", "trust.py", "    for n in extra_invalid:\n        status[n] = Outcome.INVALID\n",
     "", "any supplied INVALID check is a noncompensatory failure"),
    ("I-failed-not-dominant", "trust.py", "    if failed:\n        state, lead = State.FAILED, \"I-3\"",
     "    if False:\n        state, lead = State.FAILED, \"I-3\"", "deterministic failure dominates integrity"),
    ("I-na-counts-as-valid", "trust.py", "status[name] = \"POLICY_CONFLICT\"", "status[name] = Outcome.VALID",
     "a required check reported NOT_APPLICABLE is a policy conflict"),
    ("A-signature-alone-verifies", "trust.py", "return rec(State.INDETERMINATE, \"A-4\"",
     "return rec(State.VERIFIED, \"A-4\"", "a valid signature without signer trust is not authenticity"),
    ("A-key-conflict-ignored", "trust.py", "    if trust.reason == R.CONFLICTING_EVIDENCE.value:",
     "    if False:", "conflicting key statements are CONFLICTING"),
    ("C-untrusted-boundary-accepted", "trust.py", "if ev.expected_hi is None or not ev.boundary_trusted:",
     "if ev.expected_hi is None:", "completeness needs a trusted end boundary"),
    ("C-confirmed-gap-ignored", "trust.py", "    if confirmed:\n        return rec(State.MISSING",
     "    if False:\n        return rec(State.MISSING", "a confirmed observable gap is MISSING"),
    ("R-no-dependency-dedupe", "trust.py", "groups.setdefault(r.dependency_group or f\"item:{r.item_id}\", set())",
     "groups.setdefault(f\"item:{r.item_id}\", set())", "dependent adjudications count once"),
    ("R-min-sample-off-by-one", "trust.py", "or n < policy.reliability_min_sample:",
     "or n <= policy.reliability_min_sample:", "minimum sample boundary"),
    ("R-cohort-mixed", "trust.py", "if r.source_id != ev.source_id or r.cohort != ev.cohort:",
     "if r.source_id != ev.source_id:", "reliability is reported per cohort"),
    ("R-future-adjudication", "trust.py", "elif r.adjudicated_at > as_of or", "elif False or",
     "adjudications after the assessment time are excluded"),
    ("R-wilson-centre", "trust.py", "centre = (p + z2 / (2 * n)) / denom", "centre = p", "Wilson score centre"),
    ("Q-contradiction-ignored", "trust.py", "if contradicting or prov == \"CONFLICTED\":",
     "if prov == \"CONFLICTED\":", "independent contradiction is CONFLICTING"),
    ("P-untrusted-gate-skipped", "trust.py", "    elif State.UNTRUSTED in (i, a):", "    elif False:",
     "UNTRUSTED blocks the proof gate"),
    ("X-non-synthetic-model-accepted", "trust.py", "        if not m.synthetic:", "        if False:",
     "only labelled synthetic model inputs are accepted"),
    ("T-revocation-boundary", "trustconfig.py", "if lo >= b.revoked_at:", "if lo > b.revoked_at:",
     "a signature at the revocation instant is untrusted"),
    ("T-key-conflict-picks-one", "trustconfig.py", "if len({b.public_key for b in found}) > 1:", "if False:",
     "different keys under one reference must not be resolved silently"),
    ("J-deadline-ignores-guard", "batching.py", "now + self.service_bound + self.guard >= d_min",
     "now + self.service_bound >= d_min", "guarded deadline constraint"),
    ("J-writer-busy-fragmentation", "batching.py", "        if est_start > now:\n            # The guarded",
     "        if False:\n            # The guarded", "regression D-J-1: accumulate while the writer is busy"),
    ("J-edf-off", "batching.py", "        if self.policy.edf:", "        if False:", "EDF member selection"),
    ("J-leaf-order", "batching.py", "        return sorted(chosen)  # leaves in admission order",
     "        return chosen", "leaves keep admission order"),
    ("J-conflict-as-duplicate", "batching.py", "            if prev[0] == item.manifest_digest:",
     "            if True:", "same identity with another digest is a CONFLICT"),
    ("J-backpressure-off-by-one", "batching.py", "if self.backlog() >= self.limits.max_backlog:",
     "if self.backlog() > self.limits.max_backlog:", "backlog cap boundary"),
    ("J-simulated-anchored", "batching.py", "            if b.simulated:\n                raise",
     "            if False:\n                raise", "a simulated batch is never anchored"),
    ("J-unverified-anchored", "batching.py", "            if not obs.independently_verified:", "            if False:",
     "ANCHORED needs an independently verified observation"),
    ("J-tenant-not-partition", "batching.py", "        return (item.tenant, *vals)", "        return tuple(vals) or ('*',)",
     "tenant is always a partition key"),
    ("J-fixed-size-limit", "batching.py", "        return min(self.size, cap)", "        return cap",
     "regression D-J-2: fixed-size seals exactly size items"),
    ("K-untrusted-root-accepted", "verifier.py",
     "        x.add(check(\"merkle_inclusion\", Outcome.UNTRUSTED, R.UNTRUSTED_ROOT,",
     "        x.add(check(\"merkle_inclusion\", Outcome.VALID, R.MATCH,", "package root is not a trusted root"),
    ("K-tree-size-unchecked", "verifier.py", "        if m.tree_size != cp.tree_size:", "        if False:",
     "trusted tree size binding"),
    ("K-package-key-trusted", "verifier.py",
     "key = res.bound_key if res is not None and res.bound_key is not None else p.package_public_key",
     "key = p.package_public_key", "the independently bound key is used, not the package key"),
    ("K-compose-unresolved-as-valid", "verifier.py",
     "    if any(c.outcome is not Outcome.VALID for c in applicable):", "    if False:",
     "non-VALID required checks are UNRESOLVED"),
    ("K-chain-tenant-unchecked", "verifier.py", "    if ch.tenant != x.pkg.tenant:", "    if False:",
     "chain identity must match the package tenant"),
    ("K-asserted-external-trusted", "verifier.py",
     "trusted_source = ext.source is ObservationSource.TRUSTED_REFERENCE_RECORD", "trusted_source = True",
     "package-asserted observations are untrusted"),
    ("K-live-read-claimed", "verifier.py",
     "        x.add(check(\"external_live_read\", Outcome.UNAVAILABLE, R.LIVE_READ_NOT_PERFORMED,",
     "        x.add(check(\"external_live_read\", Outcome.VALID, R.MATCH,", "no live read is ever claimed"),
    ("K-registry-representation-defaulted", "verifier.py", "rep = x.policy.approved_registry_representation\n",
     "rep = x.policy.approved_registry_representation or Representation.REGISTRY_STORED_TEXT\n",
     "no Registry representation is selected without authority"),
    ("K-sequence-untrusted-boundary", "verifier.py",
     "if cp is None or cp.trusted is not True or cp.scope != sc.scope:", "if cp is None:",
     "sequence completeness needs a trusted boundary"),
    ("K-outage-as-tampering", "verifier.py", "            x.add(check(n, Outcome.UNAVAILABLE, R.EXTERNAL_UNAVAILABLE,",
     "            x.add(check(n, Outcome.INVALID, R.EXTERNAL_UNAVAILABLE,", "an outage does not establish tampering"),
]


def build(tmp: Path) -> Path:
    eng = tmp / "prototypes" / "mathematical-engines"
    eng.mkdir(parents=True)
    os.symlink(ENGINES / "src", eng / "src")
    os.symlink(ENGINES / "c02", eng / "c02")
    os.symlink(REPO / "docs", tmp / "docs")
    root = eng / "c03"
    shutil.copytree(C03, root, ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache", ".hypothesis",
                                                             "benchmarks", "tools"))
    return root


def run_suite(root: Path, python: str) -> tuple[bool, float]:
    t0 = time.perf_counter()
    r = subprocess.run([python, "-m", "pytest", "-x", "-q", "-p", "no:cacheprovider", "tests",
                        "--ignore=tests/test_c01_c02_isolation.py"], cwd=root, capture_output=True, text=True,
                       env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
    return r.returncode == 0, time.perf_counter() - t0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", type=Path)
    args = ap.parse_args()
    results = []
    with tempfile.TemporaryDirectory(prefix="c03-mut-") as tmp:
        root = build(Path(tmp))
        ok, secs = run_suite(root, sys.executable)
        if not ok:
            print("baseline suite fails on the unmutated copy; aborting", file=sys.stderr)
            return 2
        print(f"baseline: pass ({secs:.1f}s)")
        for ident, fname, old, new, intent in MUTANTS:
            path = root / "src" / "veritrace_c03" / fname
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
            print(f"{ident}: {status} ({secs:.1f}s)", flush=True)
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
