"""Reliability and recovery validation harness (P37 preparation).

Each scenario: evaluator creates a fresh temporary state, enqueues and acknowledges
operations, runs the fixture worker (optionally killed with SIGKILL at a defined
point), restarts it with recovery, then checks INDEPENDENT invariants:

  I1 exactly-once external effect per acknowledged op (duplicates = sum(count-1))
  I2 no acknowledged op lost (observed data loss = acked ops with no effect and not FAILED)
  I3 conservation: sum of balances unchanged
  I4 local state equals the oracle (each DONE op applied exactly once)
  I5 no unresolved pending (PENDING/IN_FLIGHT) after recovery
  I6 local DONE <=> external effect present (reconciliation consistency)

Metrics use explicit units. Observed recovery time is NOT an approved RTO/RPO
(NFR-09 thresholds are pending validation). A successful fixture recovery does not
establish production reliability or availability.
"""
from __future__ import annotations

import sqlite3
import time
from pathlib import Path

from .backup_fixture import safe_rmtree
from .bounded import Limits, run_bounded
from .vocab import ExecStatus

MODULE = "veritrace_d03.targets.recoveryworker"
ACCOUNTS = {"acct-a": 10_000, "acct-b": 10_000, "acct-c": 10_000}


def init_state(d: Path, n_ops: int, rng) -> list[tuple]:
    d.mkdir(parents=True)
    st = sqlite3.connect(d / "state.sqlite")
    st.execute("CREATE TABLE accounts(name TEXT PRIMARY KEY, balance INTEGER NOT NULL)")
    st.execute("CREATE TABLE ops(id TEXT PRIMARY KEY, src TEXT, dst TEXT, amount INTEGER, status TEXT, attempts INTEGER DEFAULT 0)")
    st.executemany("INSERT INTO accounts VALUES (?,?)", ACCOUNTS.items())
    names = sorted(ACCOUNTS)
    ops = []
    for i in range(n_ops):
        s, t = rng.sample(names, 2)
        ops.append((f"op-{i:04d}", s, t, rng.randint(1, 50)))
    st.executemany("INSERT INTO ops(id, src, dst, amount, status) VALUES (?,?,?,?,'PENDING')", ops)
    st.commit(); st.close()
    ex = sqlite3.connect(d / "external.sqlite")
    ex.execute("CREATE TABLE effects(seq INTEGER PRIMARY KEY AUTOINCREMENT, op_id TEXT NOT NULL)")
    ex.commit(); ex.close()
    return ops  # acknowledged = durably enqueued


def check_invariants(d: Path, ops: list[tuple]) -> dict:
    st = sqlite3.connect(d / "state.sqlite")
    ex = sqlite3.connect(d / "external.sqlite")
    status = dict(st.execute("SELECT id, status FROM ops"))
    bal = dict(st.execute("SELECT name, balance FROM accounts"))
    counts: dict[str, int] = {}
    for (op_id,) in ex.execute("SELECT op_id FROM effects"):
        counts[op_id] = counts.get(op_id, 0) + 1
    st.close(); ex.close()
    duplicates = sum(c - 1 for c in counts.values() if c > 1)
    acked = [o[0] for o in ops]
    lost = [o for o in acked if counts.get(o, 0) == 0 and status.get(o) != "FAILED"]
    unresolved = [o for o, s in status.items() if s in ("PENDING", "IN_FLIGHT")]
    mismatched = [o for o in acked if (status.get(o) == "DONE") != (counts.get(o, 0) > 0)]
    expected = dict(ACCOUNTS)
    for op_id, s, t, a in ops:
        if status.get(op_id) == "DONE":
            expected[s] -= a
            expected[t] += a
    conservation = sum(bal.values()) == sum(ACCOUNTS.values())
    violations = (0 if conservation else 1) + sum(1 for k in ACCOUNTS if bal.get(k) != expected[k])
    restored = sum(1 for o in acked if status.get(o) == "DONE" and counts.get(o, 0) == 1)
    return {"acknowledgedOps": len(acked), "opsDoneExactlyOnce": restored, "duplicateExternalEffects": duplicates,
            "observedDataLossOps": len(lost), "unresolvedPendingOps": len(unresolved),
            "reconciliationFailures": len(mismatched), "consistencyViolations": violations,
            "failedOpsAfterRetryLimit": sum(1 for s in status.values() if s == "FAILED"),
            "conservationHolds": conservation}


SCENARIOS = [
    # id, crash_after_effects, crash_point, transient ops, transient count, expect invariant-clean
    ("clean-run", None, None, [], 0),
    ("crash-after-external-before-local", 7, "after_external_before_local", [], 0),
    ("crash-before-external", 4, "before_external", [], 0),
    ("transient-external-failures-retried", None, None, ["op-0003", "op-0005"], 2),
    ("retry-limit-exhausted", None, None, ["op-0002"], 10),
]

FAULTY = {
    "blind_retry": "Recovery retries in-flight ops without checking the external outcome",
    "mark_done_first": "Marks operations done before the external effect",
    "no_recovery": "Restart ignores in-flight operations",
}


def run_scenario(root: Path, sid: str, variant: str, rng, crash_after, point, transient, tcount,
                 n_ops: int = 40, max_attempts: int = 3, limits: Limits | None = None) -> dict:
    limits = limits or Limits(wall_seconds=60)
    d = root / f"{variant}-{sid}"
    ops = init_state(d, n_ops, rng)
    fx = {"dir": str(d), "max_attempts": max_attempts}
    base = {"kind": "target", "module": MODULE, "variant": variant, "fixture": fx}
    first = run_bounded({**base, "cases": [{"id": "run1", "op": "work", "args": {
        "crash_after_effects": crash_after, "crash_point": point, "transient_ops": transient,
        "transient_count": tcount}}]}, limits)
    crashed = first.status is ExecStatus.CRASHED and first.signal_name == "SIGKILL"
    pre = check_invariants(d, ops)
    t0 = time.perf_counter()
    second = run_bounded({**base, "cases": [{"id": "run2", "op": "work", "args": {"recover": True}}]}, limits)
    recovery_s = time.perf_counter() - t0
    post = check_invariants(d, ops)
    rec_info = second.payload["results"][0]["observed"] if second.status is ExecStatus.COMPLETED else None
    if isinstance(rec_info, dict) and "exception" in rec_info:
        rec_info = None
    clean = (post["duplicateExternalEffects"] == 0 and post["observedDataLossOps"] == 0 and
             post["unresolvedPendingOps"] == 0 and post["reconciliationFailures"] == 0 and
             post["consistencyViolations"] == 0)
    return {"scenario": sid, "variant": variant, "firstRun": first.status.value, "firstRunSignal": first.signal_name,
            "workerKilled": crashed, "restartRun": second.status.value,
            "stateAfterInterruption": pre, "stateAfterRecovery": post, "recoveryReport": rec_info,
            "invariantsHold": clean,
            "measurement": {"observedRecoverySeconds": round(recovery_s, 4), "unit": "seconds (restart start to worker exit)"}}


def run_all(workdir: Path, seed: int) -> dict:
    import random
    root = (workdir / "recovery").resolve()
    root.mkdir(parents=True, exist_ok=True)
    try:
        results, negatives = [], []
        for sid, ca, cp, tr, tc in SCENARIOS:
            results.append(run_scenario(root, sid, "reference", random.Random(f"{seed}:{sid}"), ca, cp, tr, tc))
        for variant, desc in FAULTY.items():
            per = [run_scenario(root, sid, variant, random.Random(f"{seed}:{sid}"), ca, cp, tr, tc)
                   for sid, ca, cp, tr, tc in SCENARIOS if ca is not None]
            detected = [r["scenario"] for r in per if not r["invariantsHold"]]
            negatives.append({"variant": variant, "description": desc, "outcome": "DETECTED" if detected else "SURVIVED",
                              "detectingScenarios": detected,
                              "violations": {r["scenario"]: {k: r["stateAfterRecovery"][k] for k in (
                                  "duplicateExternalEffects", "observedDataLossOps", "unresolvedPendingOps",
                                  "reconciliationFailures", "consistencyViolations")} for r in per}})
        # Backup/restore of recovered state into a separate location (actual operation)
        from .backup_fixture import sha
        src = root / "reference-crash-after-external-before-local"
        dst = root / "restored-after-recovery"
        dst.mkdir()
        for name in ("state.sqlite", "external.sqlite"):
            with sqlite3.connect(src / name) as s, sqlite3.connect(dst / name) as t:
                s.backup(t)
        ops = [tuple(r) for r in sqlite3.connect(src / "state.sqlite").execute("SELECT id, src, dst, amount FROM ops ORDER BY id")]
        same = check_invariants(dst, ops) == check_invariants(src, ops)
        dump = lambda p: sha("\n".join(sqlite3.connect(p).iterdump()).encode())
        identical = all(dump(src / n) == dump(dst / n) for n in ("state.sqlite", "external.sqlite"))
    finally:
        safe_rmtree(root, workdir)
    ref_ok = all(r["invariantsHold"] for r in results)
    crash_ok = all(r["workerKilled"] for r in results if r["scenario"].startswith("crash"))
    neg_ok = all(n["outcome"] == "DETECTED" for n in negatives)
    return {"evidenceClass": "CONTROLLED_SYNTHETIC_TARGET",
            "externalSystemLabel": "MOCK_TEST_DOUBLE_SIMULATED_EXTERNAL_LEDGER_NOT_GENUINE_SERVICE",
            "harnessOutcome": "PASS" if (ref_ok and crash_ok and neg_ok and same and identical) else "FAIL",
            "scenarios": results, "negativeControls": negatives,
            "backupRestoreAfterRecovery": {"invariantsEqual": same, "logicalDumpIdentical": identical},
            "rtoRpo": "NOT_APPROVED: NFR-09 RPO/RTO are THRESHOLD_PENDING_VALIDATION; observed values are measurements only",
            "formalStatus": "BLOCKED",
            "formalPrerequisites": ["Integrated product with durable PostgreSQL outbox, genuine Registry/BCBCTI effects",
                                    "Approved RTO/RPO and maintenance evidence (NFR-09)",
                                    "Isolated restart of genuine services (P37/P38)"]}
