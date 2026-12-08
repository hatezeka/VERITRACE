"""SOC-CTI.01 targeted mutation analysis (no third-party mutation tool is available offline).

Each mutant changes one safety- or semantics-critical line in a scratch copy of ``src/veritrace_soc`` and runs
the SOC-CTI.01 suite against the copy. A mutant is KILLED when the suite fails. Every anchor must match exactly
once, so a refactor that moves a line fails loudly instead of silently skipping a mutant.

Usage: python3 scripts/soc_cti_mutation.py [out.json]
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT.parent

MUTANTS = [
    ("M01", "rules.py", 'return F if F in vals else (U if U in vals else T)',
     'return U if U in vals else (F if F in vals else T)', "3VL: unknown dominates definite false in ALL"),
    ("M02", "rules.py", 'have_l = have.lower() if isinstance(have, str) else have', 'have_l = have',
     "case folding of observed value removed"),
    ("M03", "events.py", 'clock = "SKEWED" if abs(skew_ms) > profile.skew_tolerance_ms else "SYNCHRONIZED"',
     'clock = "SYNCHRONIZED"', "clock skew no longer detected"),
    ("M04", "events.py", 'if raw.tenant_id != actor.tenant_id:', 'if False:', "ingest tenant check removed"),
    ("M05", "events.py", 'if revs and revs[0]["raw"]["digest"] != content["raw"]["digest"]:', 'if False:',
     "conflicting raw content treated as duplicate/new"),
    ("M06", "alerts.py", '"bucket": dedup_bucket(det["event_time"], window_seconds)})', '"bucket": 0})',
     "dedup window ignored"),
    ("M07", "alerts.py", 'elif a["state"] == "CLOSED":', 'elif False:', "closed alert silently re-accumulates"),
    ("M08", "alerts.py", 'TRANSITIONS = {"OPEN": {"TRIAGED"},', 'TRANSITIONS = {"OPEN": {"TRIAGED", "CLOSED"},',
     "SM-08: untriaged closure allowed"),
    ("M09", "incidents.py", 'if inc["submitted_by"] == actor.principal_id:', 'if False:',
     "SM-09: self-review allowed"),
    ("M10", "incidents.py", '"CLOSED": {"REOPENED"}, "REOPENED": {"INVESTIGATING"},',
     '"CLOSED": {"REOPENED", "INVESTIGATING"}, "REOPENED": {"INVESTIGATING"},', "SM-09: reopen without grounds"),
    ("M11", "detection.py", '            elif unknown_inputs or not complete:\n                outcome = "INDETERMINATE"',
     '            elif False:\n                outcome = "INDETERMINATE"', "group negative without coverage"),
    ("M12", "detection.py", 'if to == "APPROVED" and r["prepared_by"] == actor.principal_id:', 'if False:',
     "rule self-approval allowed"),
    ("M13", "missing.py", 'H.Arrival.DUPLICATE: "DUPLICATED",', 'H.Arrival.DUPLICATE: "IN_ORDER",',
     "duplicate observation counted in order"),
    ("M14", "missing.py", '        if to == "UNKNOWN":\n            return {"rule_id": "builtin.telemetry.availability-unknown"',
     '        if to == "UNKNOWN":\n            return {"rule_id": "builtin.evidence-trust.confirmed-observable-gap"',
     "UNKNOWN reported as missing evidence"),
    ("M15", "missing.py", 'reasons.append("HEALTH_UNKNOWN")', 'pass', "unknown health treated as coverage"),
    ("M16", "missing.py", 'own = [self._t(g, t) for g, t in trans if g in mine_ids]',
     'own = [self._t(g, t) for g, t in trans]', "cross-tenant transitions reported"),
    ("M17", "stix.py", 'elif isinstance(t, str) and m.group(1) != t:', 'elif False:',
     "identifier/type mismatch accepted (N07)"),
    ("M18", "stix.py", '            issues.append(f"MISSING_REQUIRED_{k.upper()}")', '            pass',
     "required properties not enforced (N04)"),
    ("M19", "stix.py", '        issues.append("UNSUPPORTED_TYPE")', '        pass', "unknown type accepted (N08)"),
    ("M20", "cti.py", 'if cur["digest"] == adm.digest:', 'if True:', "same-version conflict treated as duplicate"),
    ("M21", "cti.py", 'and ts_key(s["version"]) > ts_key(rec["version"]) for s in sibs):',
     'and False for s in sibs):', "older version can become current"),
    ("M22", "cti.py", 'if rec["received_by"] == actor.principal_id:', 'if False:', "CTI self-activation allowed"),
    ("M23", "matching.py", 'if (vf is not None and ek < ts_key(vf)) or (vu is not None and ek >= ts_key(vu)):',
     'if False:', "validity window ignored"),
    ("M24", "matching.py", 'if rec["state"] == "REVOKED":', 'if False:', "revoked indicator still matches"),
    ("M25", "bcbcti.py", 'if msg == DUPLICATE_MESSAGE else', 'if False else', "duplicate classified as rejection"),
    ("M26", "bcbcti.py", '    if s == 500:\n        return "INDETERMINATE", "UPSTREAM_INTERNAL_ERROR"',
     '    if s == 500:\n        return "REJECTED", "UPSTREAM_INTERNAL_ERROR"', "500 treated as definite rejection"),
    ("M27", "bcbcti.py", '        if new == 0:\n', '        if False:\n', "paging defect not detected"),
    ("M28", "bcbcti.py", 'e = by_key.get((it["stix_id"], it["version"]))',
     'e = by_key.get((it["stix_id"], it["version"])) or next((x for x in manifest["entries"] if x["id"] == '
     'it["stix_id"]), None)', "latest version substituted for exact version"),
    ("M29", "bcbcti.py", 's["state"], s["reason"] = "BLOCKED", "GENUINE_WRITE_NOT_AUTHORIZED"',
     's["state"], s["reason"] = "QUEUED", None', "approval queues an external write"),
    ("M30", "bcbcti.py", 'if u.scheme != "http" or not is_loop:', 'if False:', "non-loopback targets allowed"),
    ("M31", "authz.py", '    if not allowed(tuple(actor.roles), operation):', '    if False:', "authorization bypass"),
    ("M32", "store.py", '        if not isinstance(expected_revision, int) or isinstance(expected_revision, bool) \\\n'
                        '                or cur["revision"] != expected_revision:',
     '        if False:', "optimistic concurrency removed in Tx.update"),
    ("M33", "common.py", '    jcs.parse_strict(data)\n', '', "strict JSON boundary removed (duplicate keys)"),
    ("M34", "bcbcti.py", 'if s["requested_by"] == actor.principal_id:', 'if False:', "intent self-approval"),
]


# Mutants that cannot change observable behaviour, with the reason. They are still executed and reported.
EQUIVALENT = {
    "M16": "Engine H evaluate() receives grace decisions and clock qualification only for the caller's tenant, so "
           "no other tenant's gap can transition inside that call (PENDING needs a grace decision; UNKNOWN and "
           "REOPENED need a qualified clock). The tenant filter is defence in depth and unreachable by design; "
           "test_tenant_isolation_in_engine_boundary asserts the invariant itself.",
}


def run_suite(base: Path, timeout: int = 300) -> tuple[bool, float, str]:
    t = time.perf_counter()
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", "tests/soc",
                        "--ignore=tests/soc/test_performance_bounded.py", "--ignore=tests/soc/engine_h"],
                       cwd=base / "product", capture_output=True, text=True, timeout=timeout,
                       env={**os.environ, "PYTHONPATH": str(base / "product" / "src")})
    return r.returncode == 0, time.perf_counter() - t, (r.stdout.strip().splitlines() or [""])[-1]


def scratch() -> Path:
    base = Path(tempfile.mkdtemp(prefix="soc-mut-"))
    (base / "product" / "tests").mkdir(parents=True)
    shutil.copytree(ROOT / "src", base / "product" / "src")
    shutil.copytree(ROOT / "tests" / "soc", base / "product" / "tests" / "soc")
    shutil.copy(ROOT / "tests" / "conftest.py", base / "product" / "tests" / "conftest.py")
    shutil.copytree(ROOT / "scripts", base / "product" / "scripts")
    (base / "docs").symlink_to(REPO / "docs")
    return base


def main(argv: list[str]) -> int:
    out = Path(argv[1]) if len(argv) > 1 else None
    base = scratch()
    try:
        ok, secs, tail = run_suite(base)
        if not ok:
            print("baseline suite fails on the scratch copy:", tail)
            return 2
        results = []
        for mid, fname, old, new, desc in MUTANTS:
            f = base / "product" / "src" / "veritrace_soc" / fname
            text = f.read_text()
            if text.count(old) != 1:
                results.append({"id": mid, "file": fname, "description": desc, "outcome": "ANCHOR_NOT_UNIQUE",
                                "matches": text.count(old)})
                continue
            f.write_text(text.replace(old, new))
            try:
                passed, secs, tail = run_suite(base)
            finally:
                f.write_text(text)
            results.append({"id": mid, "file": fname, "description": desc,
                            "outcome": "SURVIVED" if passed else "KILLED", "seconds": round(secs, 2),
                            "suite_tail": tail})
            print(mid, results[-1]["outcome"], desc, flush=True)
    finally:
        shutil.rmtree(base, ignore_errors=True)
    for r in results:
        if r["id"] in EQUIVALENT:
            r["equivalent_justification"] = EQUIVALENT[r["id"]]
    killed = sum(r["outcome"] == "KILLED" for r in results)
    survived = [r["id"] for r in results if r["outcome"] == "SURVIVED"]
    report = {"schema": "veritrace.soc-cti.mutation/1", "mutants": len(MUTANTS), "killed": killed,
              "survived": survived, "survived_equivalent": [m for m in survived if m in EQUIVALENT],
              "survived_non_equivalent": [m for m in survived if m not in EQUIVALENT],
              "anchor_errors": [r["id"] for r in results if r["outcome"] == "ANCHOR_NOT_UNIQUE"],
              "results": results}
    if out:
        out.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({k: report[k] for k in ("mutants", "killed", "survived_equivalent", "survived_non_equivalent",
                                              "anchor_errors")}))
    return 0 if not report["survived_non_equivalent"] and not report["anchor_errors"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
