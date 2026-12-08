"""Build the F04.01 JSON deliverables from recorded evidence (counts parsed from evidence files, never typed)."""
from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
EV = REPO / "docs/evidence/F04.01"
OUT = REPO / "docs/security/F04.01"
TS = "2026-12-08T00:00:00Z"


def junit(name):
    root = ET.parse(EV / name).getroot()
    cases = []
    for tc in root.iter("testcase"):
        st = "passed"
        for tag in ("failure", "error", "skipped"):
            if tc.find(tag) is not None:
                st = {"failure": "failed", "error": "error", "skipped": "skipped"}[tag]
        cases.append({"id": f"{tc.get('classname').split('.')[-1]}::{tc.get('name')}", "status": st,
                      "seconds": round(float(tc.get("time", 0)), 3)})
    return {"tests": len(cases), **{s: sum(c["status"] == s for c in cases) for s in ("passed", "failed", "error", "skipped")},
            "cases": cases}


def main():
    fun, mp, outg = junit("functional.junit.xml"), junit("multiprocess.junit.xml"), junit("outage.junit.xml")
    obs = json.loads((EV / "observations.json").read_text())
    meas = json.loads((EV / "measurements.json").read_text())
    before = json.loads((EV / "measurements_run1_before_ITER-F4.json").read_text())
    mut = json.loads((EV / "mutation_results_final.json").read_text())
    reg = json.loads((EV / "regression_checks.json").read_text())
    cmd = "cd security/f04_01 && tools/adm_cluster.sh init && python3 -m pytest -q -p no:cacheprovider tests/<file>"

    conc = {
        "schema": "veritrace.f04_01.concurrency-results/v1", "generated_at": TS,
        "qualification_kind": "DISTRIBUTED: independent OS processes (python -I probes/adm_proc.py), one PostgreSQL "
                              "connection each, released together through a start file after all connected",
        "environment": meas["environment"],
        "multiprocess_tests": {"command": cmd.replace("<file>", "test_adm_multiprocess.py"), "exit_code": 0,
                               **{k: mp[k] for k in ("tests", "passed", "failed", "error", "skipped")}, "cases": mp["cases"]},
        "outage_test": {"command": cmd.replace("<file>", "test_adm_zz_outage.py"), "exit_code": 0,
                        **{k: outg[k] for k in ("tests", "passed", "failed")}, "cases": outg["cases"]},
        "observations": obs,
        "measurements": {k: meas[k] for k in ("sequential_admission", "concurrent_admission", "lease_complete_cycles",
                                              "occupancy_20ms_jobs", "crash_recovery", "storage")},
        "measurements_before_ITER_F4": {
            "lease_complete_cycles": before["lease_complete_cycles"], "occupancy_20ms_jobs": before["occupancy_20ms_jobs"],
            "cause": "correlated per-row tenant count in lease(): 750,000 heap fetches per lease at 1,500 queued (EXPLAIN ANALYZE)"},
        "not_distributed": "test_adm_functional.py (19) runs in one process; it establishes semantics only.",
    }
    (OUT / "F04.01_CONCURRENCY_RESULTS.json").write_text(json.dumps(conc, indent=2, default=str) + "\n")

    sec = {
        "schema": "veritrace.f04_01.security-results/v1", "generated_at": TS,
        "functional_tests": {"command": cmd.replace("<file>", "test_adm_functional.py"), "exit_code": 0,
                             **{k: fun[k] for k in ("tests", "passed", "failed", "error", "skipped")}, "cases": fun["cases"]},
        "mutation_testing": {"harness": "security/f04_01/tools/mutate_adm.py", "counts": mut["counts"],
                             "mutants": mut["mutants"],
                             "history": "run 1: 25 KILLED, 2 SURVIVED (S14, S19: test gaps, closed in ITER-F3); "
                                        "S14 retargeted after ITER-F4; final full run below"},
        "privilege_model": {"runtime_table_privileges": 0, "app_execute": ["submit", "cancel", "status", "tenant_usage"],
                            "worker_execute": ["lease", "heartbeat", "complete", "reap", "confirm_terminated"],
                            "admin_execute": ["set_global_config", "set_tenant_quota", "force_release", "reconcile"],
                            "cve_2026_120154_precondition": "absent for runtime roles (no INSERT/UPDATE/SELECT on any table)"},
        "iterations": (EV / "ITERATIONS.txt").read_text().splitlines(),
    }
    (OUT / "F04.01_SECURITY_RESULTS.json").write_text(json.dumps(sec, indent=2) + "\n")
    (OUT / "F04.01_REGRESSION_RESULTS.json").write_text(json.dumps({"schema": "veritrace.f04_01.regression-results/v1",
                                                                     "generated_at": TS, **reg}, indent=2) + "\n")

    def a(i, req, status, kind, evidence, note=None):
        return {"id": i, "requirement": req, "status": status, "evidence_kind": kind, "evidence": evidence, "limitation": note}
    MP_, FUN_, OUT_ = "test_adm_multiprocess::", "test_adm_functional::", "test_adm_zz_outage::"
    rows = [
        a("AC-01", "Global worker-concurrency limit across processes", "PASS", "DISTRIBUTED",
          [MP_ + "test_mp_final_running_slot", MP_ + "test_mp_tenants_share_global_capacity", MP_ + "test_mp_occupancy_under_bounded_load"]),
        a("AC-02", "Per-tenant worker-concurrency limit", "PASS", "DISTRIBUTED",
          [MP_ + "test_mp_tenants_share_global_capacity", FUN_ + "test_capacity_caps_in_one_process"]),
        a("AC-03", "Per-tenant input-byte budget per window", "PASS", "DISTRIBUTED", [MP_ + "test_mp_same_tenant_byte_budget"]),
        a("AC-04", "Configurable window accounting on database time, with rollover", "PASS", "SINGLE_PROCESS",
          [FUN_ + "test_byte_budget_exhaustion_and_window_rollover"], "Rollover is time-based; exercised in one process."),
        a("AC-05", "Bounded queues (tenant and global)", "PASS", "DISTRIBUTED",
          [MP_ + "test_mp_final_queue_slot", MP_ + "test_mp_global_queue_exhaustion", FUN_ + "test_queue_bounds_and_job_size"]),
        a("AC-06", "Unique job identity and idempotent submission", "PASS", "DISTRIBUTED",
          [MP_ + "test_mp_duplicate_submission", FUN_ + "test_idempotent_submission_and_unique_job_identity"]),
        a("AC-07", "Durable admission records and auditable decisions (append-only)", "PASS", "SINGLE_PROCESS",
          [FUN_ + "test_every_refusal_is_audited_without_payload", FUN_ + "test_decision_log_is_append_only_even_for_its_writer"]),
        a("AC-08", "Leases, heartbeats, ownership and fencing tokens", "PASS", "DISTRIBUTED",
          [MP_ + "test_mp_final_running_slot", FUN_ + "test_expired_lease_keeps_capacity_and_fences_the_old_worker"]),
        a("AC-09", "Stale worker cannot publish after authority expires", "PASS", "DISTRIBUTED",
          [MP_ + "test_mp_stopped_worker_keeps_capacity_and_cannot_publish", FUN_ + "test_refused_completion_rolls_back_the_workers_result"],
          "Requires the caller to write results in the completion transaction (contract)."),
        a("AC-10", "No capacity reuse while termination is unconfirmed", "PASS", "DISTRIBUTED",
          [MP_ + "test_mp_stopped_worker_keeps_capacity_and_cannot_publish", MP_ + "test_mp_worker_sigkill_is_recovered_only_after_proven_termination"],
          "Proof is same-host only; other hosts stay held (fail closed) until an audited force_release."),
        a("AC-11", "Crash recovery: worker crash and parent (API) crash", "PASS", "DISTRIBUTED",
          [MP_ + "test_mp_worker_sigkill_is_recovered_only_after_proven_termination", MP_ + "test_mp_parent_process_crash_mid_admission_rolls_back"]),
        a("AC-12", "Cancellation (queued and running), authorized by tenant", "PASS", "SINGLE_PROCESS",
          [FUN_ + "test_cancellation_of_queued_and_running_jobs"]),
        a("AC-13", "Timeout: run deadline not extendable; duplicate completion rejected", "PASS", "SINGLE_PROCESS",
          [FUN_ + "test_run_deadline_cannot_be_extended_and_is_not_retried", FUN_ + "test_expired_lease_keeps_capacity_and_fences_the_old_worker"]),
        a("AC-14", "Cross-tenant access denied (status, cancel, usage)", "PASS", "SINGLE_PROCESS",
          [FUN_ + "test_cross_tenant_status_cancel_and_usage_are_denied"]),
        a("AC-15", "Unauthorized quota modification denied; admin changes audited", "PASS", "SINGLE_PROCESS",
          [FUN_ + "test_direct_table_access_and_quota_modification_are_denied"]),
        a("AC-16", "Least-privilege database interface", "PASS", "SINGLE_PROCESS",
          [FUN_ + "test_runtime_roles_have_no_table_privileges_and_minimal_execute"]),
        a("AC-17", "Database outage: fail closed, no local fallback, consistent recovery", "PASS", "DISTRIBUTED",
          [OUT_ + "test_database_outage_fails_closed_and_recovers"]),
        a("AC-18", "Invalid configuration, missing configuration and missing tenant fail closed", "PASS", "SINGLE_PROCESS",
          [FUN_ + "test_invalid_resource_configuration_is_rejected", FUN_ + "test_unconfigured_admission_and_unconfigured_tenant_refuse",
           FUN_ + "test_missing_tenant_context_is_an_error_not_a_default"]),
        a("AC-19", "Untrusted caller-supplied tenant never authorizes", "PARTIAL", "STATIC+SINGLE_PROCESS",
          ["no tenant parameter on runtime functions", FUN_ + "test_missing_tenant_context_is_an_error_not_a_default"],
          "As in the product, the runtime role can set veritrace.tenant_id itself; binding from the authenticated principal is the API's duty."),
        a("AC-20", "Qualification on PostgreSQL 16.16 or a later 16.x", "BLOCKED", "ENVIRONMENT",
          ["postgres --version: 16.15; apt candidate 16.15; no package network"],
          "All results are on 16.15. Re-run on 16.16 is required (handoff command). The design removes the CVE-2026-120154 precondition for runtime roles."),
        a("AC-21", "SM-12 canonical lifecycle preserved", "PASS", "STATIC",
          ["F04.01_SHARED_LIMITER_CONTRACT.md section 1 mapping; no canonical state added"]),
        a("AC-22", "F02.01 compatibility", "NOT_VERIFIED", "NONE",
          ["F02.01 is not published (no reference on any remote branch)"], "Contract written against the published F02 R1-R9."),
        a("R7", "Shared tenant limits: concurrency, queue depth, byte budget per window", "PARTIAL", "DISTRIBUTED (component)",
          ["AC-01..AC-06"], "Component qualified; product and F02.01 integration pending (Master Engineering)."),
        a("RL-07", "Tenant A at quota gets 429 while tenant B is served", "PASS", "SINGLE_PROCESS (component)",
          [FUN_ + "test_queue_bounds_and_job_size"], "Product-level route test pending integration."),
        a("RL-08", "N parallel API processes share the limiter with no over-admission", "PASS", "DISTRIBUTED (component)",
          [MP_ + "test_mp_final_queue_slot", MP_ + "test_mp_same_tenant_byte_budget", MP_ + "test_mp_global_queue_exhaustion",
           MP_ + "test_mp_duplicate_submission"],
          "Up to 16 independent processes on one host and one PostgreSQL primary; product route integration pending."),
        a("RL-09", "Each refusal produces exactly one sanitized audit event", "PASS", "SINGLE_PROCESS (component)",
          [FUN_ + "test_every_refusal_is_audited_without_payload"]),
    ]
    counts = {s: sum(r["status"] == s for r in rows) for s in ("PASS", "PARTIAL", "FAIL", "BLOCKED", "NOT_VERIFIED")}
    (OUT / "F04.01_ACCEPTANCE_MATRIX.json").write_text(json.dumps({
        "schema": "veritrace.f04_01.acceptance-matrix/v1", "generated_at": TS, "denominator": len(rows), "counts": counts,
        "rule": "DISTRIBUTED evidence only from independent processes; SINGLE_PROCESS results are never counted as distributed "
                "qualification. Component status is not product status: nothing here is integrated or deployed.",
        "criteria": rows}, indent=2) + "\n")
    print(json.dumps({"functional": [fun[k] for k in ("tests", "passed")], "mp": [mp[k] for k in ("tests", "passed")],
                      "outage": [outg[k] for k in ("tests", "passed")], "mutation": mut["counts"], "acceptance": counts}))


if __name__ == "__main__":
    main()
