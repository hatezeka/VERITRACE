#!/usr/bin/env python3
"""Build docs/reports/MEC06_REQUIREMENT_TRACEABILITY.json from the canonical catalogs and the MEC06 tests.

Every canonical identifier is looked up in its catalog (stories, scenarios, modules, entities, controls,
interfaces, phases), and every referenced test must exist in ``components/mec06/tests``; a dangling reference
fails the build. Statuses describe laboratory implementation only: no acceptance status changes here.
"""
from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
REPO = HERE.parents[1]
DOCS = REPO / "docs"

IMPL = "IMPLEMENTED_LAB_TESTED"
PART = "PARTIAL_LAB_TESTED"
BLOCK = "BLOCKED_POLICY_DECISION"
INTG = "INTEGRATION_REQUIRED"

STORIES = {
    "US-M05-001": (PART, ["PD-03", "PD-01"], [
        "test_enrollment_separation_of_duties_and_profile_staleness", "test_credential_never_reused_across_versions_or_tenants",
        "test_rotation_supersedes_old_key", "test_revocation_and_suspension_stop_submission",
        "test_profile_rejects_unapproved_transport_and_bad_fields", "test_collector_end_to_end_over_http"],
        "Versioned enrollment with separate approver (app and DB), credential never reused (global unique "
        "fingerprint), rotation, suspension, revocation, stale-profile refusal. Transport is the laboratory signed "
        "envelope over the product session; PD-03 transport approval and PD-01 identity provider are open."),
    "US-M05-002": (PART, ["PD-03"], [
        "test_capture_is_exact_idempotent_and_bound_to_envelope", "test_backpressure_records_coverage_and_never_evicts",
        "test_settle_requires_matching_receipt", "test_retry_keeps_identity_and_backs_off_then_gives_up_with_coverage",
        "test_recovery_after_crash", "test_interrupted_collection_resumes_with_same_identities",
        "test_collector_end_to_end_over_http", "test_retry_classification"],
        "Durable spool keeps exact bytes and the signed envelope until a matching receipt; same identity on retry; "
        "backpressure and abandonment produce coverage records; crash recovery. Spool bounds are laboratory bounds."),
    "US-M05-003": (PART, ["PD-03"], [
        "test_authenticated_restart_requires_separate_authorization", "test_rejected_restart_preserves_prior_epoch",
        "test_collector_holding_approve_rights_still_cannot_authorize_its_own_restart",
        "test_heartbeat_liveness_recorded_without_intake", "test_restart_rules", "test_epoch_boundaries_and_holds"],
        "Signed restart evidence recorded PENDING_AUTHORIZATION; separate principal authorizes; epoch numbers never "
        "reused; prior epoch preserved on rejection; heartbeat liveness. Late delivery to an ENDED epoch is HELD "
        "(PD-03). Gap interpretation belongs to M14 and is not implemented."),
    "US-M06-001": (IMPL, [], [
        "test_admission_uses_product_intake_and_outbox", "test_payload_mismatch_and_bounds",
        "test_malformed_envelope_rejected_without_effect", "test_interrupted_recording_recovers_idempotently",
        "test_admitted_evidence_seals_and_provenance"],
        "Admission reuses EvidenceService.accept (staging, read-back, atomic evidence+intake+SEAL_EVIDENCE outbox) "
        "with a replay key derived from the authenticated replay identity; no receipt before durable acceptance."),
    "US-M06-002": (IMPL, [], [
        "test_duplicate_returns_same_receipt_without_new_evidence", "test_conflicting_bytes_quarantined_original_untouched",
        "test_concurrent_identical_and_conflicting_deliveries", "test_contiguous_next_gap_late_fill_duplicate_conflict"],
        "Same identity+digest returns the saved receipt (no second evidence or outbox item); different bytes are "
        "quarantined by the product and recorded as an attributable CONFLICT observation."),
    "US-M04-001": (PART, [], [
        "test_register_idempotent_versioned_and_permissioned", "test_alias_history_overlap_dispute_and_as_of",
        "test_retire_alias_keeps_history", "test_alias_normalization", "test_alias_rejections"],
        "Versioned tenant assets, alias revisions with effective intervals, DISPUTED on overlap (no merge). Asset "
        "lifecycle PROPOSED is not used (managers register ACTIVE); registration evidence attachment is not built."),
    "US-M04-002": (IMPL, [], [
        "test_alias_history_overlap_dispute_and_as_of", "test_resolution_is_tenant_scoped_and_permissioned",
        "test_retire_alias_keeps_history"],
        "As-of resolution (valid time) and as-recorded resolution (known_at) for reproducibility; RESOLVED, "
        "UNRESOLVED, CONFLICTING with competing references."),
    "US-M08-001": (PART, ["PD-02", "PD-04"], [
        "test_tampered_original_detected_and_quarantined", "test_derived_namespace_is_separate_from_originals",
        "test_write_publish_read_and_modes", "test_publish_never_overwrites_different_bytes",
        "test_partial_write_recovery"],
        "ENT-VAULT records only after verified read-back; immutable 0400 originals; derived bytes in a separate "
        "namespace. Encryption at rest is NOT applied (PD-04); retention class binding is PD-02."),
    "US-M08-002": (IMPL, [], [
        "test_exact_version_read_with_access_audit", "test_cross_tenant_read_is_not_visible_and_audited_in_caller_tenant",
        "test_symlink_swaps_refused", "test_bounded_read_refusal", "test_collector_end_to_end_over_http"],
        "Matrix and RLS recheck on every read, response bound to the exact version digest, purpose recorded, "
        "access audit for success, denial and integrity failure without payload. Package-slice grants (M23) are "
        "not part of MEC06."),
    "US-M08-003": (BLOCK, ["PD-02"], ["test_retention_disposal_and_hold_are_held_on_pd02"],
                   "Hold, release, expiry and disposal requests are recorded and HELD; the schema cannot express an "
                   "effected disposal. No retention period, hold authority or disposal chain is invented."),
}

SCENARIOS = {
    "BS-M05-001-A": "test_collector_end_to_end_over_http", "BS-M05-001-C": "test_unauthorized_submissions",
    "BS-M05-001-D": "test_credential_never_reused_across_versions_or_tenants",
    "BS-M05-002-A": "test_capture_is_exact_idempotent_and_bound_to_envelope",
    "BS-M05-002-H": "test_collector_end_to_end_over_http", "BS-M05-002-C": "test_transport_refusals",
    "BS-M05-002-D": "test_unauthorized_submissions",
    "BS-M05-003-A": "test_authenticated_restart_requires_separate_authorization",
    "BS-M05-003-I": "test_rejected_restart_preserves_prior_epoch", "BS-M05-003-C": "test_transport_refusals",
    "BS-M05-003-D": "test_unauthorized_submissions",
    "BS-M06-001-A": "test_admission_uses_product_intake_and_outbox", "BS-M06-001-B": "test_closed_schema",
    "BS-M06-001-C": "test_worker_role_cannot_submit", "BS-M06-001-D": "test_unauthorized_submissions",
    "BS-M06-001-SC-09": "test_strict_parser_rejections", "BS-M06-001-SC-10": "test_payload_mismatch_and_bounds",
    "BS-M06-001-SM-01": "test_interrupted_recording_recovers_idempotently",
    "BS-M06-002-A": "test_duplicate_returns_same_receipt_without_new_evidence",
    "BS-M06-002-E": "test_conflicting_bytes_quarantined_original_untouched",
    "BS-M06-002-C": "test_worker_role_cannot_submit", "BS-M06-002-D": "test_unauthorized_submissions",
    "BS-M06-002-SC-12": "test_concurrent_identical_and_conflicting_deliveries",
    "BS-M06-002-SM-01": "test_conflicting_bytes_quarantined_original_untouched",
    "BS-M04-001-A": "test_alias_history_overlap_dispute_and_as_of", "BS-M04-001-E": "test_alias_history_overlap_dispute_and_as_of",
    "BS-M04-001-C": "test_register_idempotent_versioned_and_permissioned",
    "BS-M04-001-D": "test_register_idempotent_versioned_and_permissioned",
    "BS-M04-002-A": "test_alias_history_overlap_dispute_and_as_of", "BS-M04-002-B": "test_alias_history_overlap_dispute_and_as_of",
    "BS-M04-002-C": "test_resolution_is_tenant_scoped_and_permissioned",
    "BS-M04-002-D": "test_resolution_is_tenant_scoped_and_permissioned",
    "BS-M08-001-I": "test_tampered_original_detected_and_quarantined", "BS-M08-001-D": "test_cross_tenant_read_is_not_visible_and_audited_in_caller_tenant",
    "BS-M08-002-A": "test_exact_version_read_with_access_audit", "BS-M08-002-C": "test_exact_version_read_with_access_audit",
    "BS-M08-002-D": "test_cross_tenant_read_is_not_visible_and_audited_in_caller_tenant",
    "BS-M08-003-F": "test_retention_disposal_and_hold_are_held_on_pd02",
}
SCENARIOS_BLOCKED = {"BS-M05-001-SC-01": "PD-03 (approved transport) and P35 TLS evidence",
                     "BS-M08-001-A": "PD-04 encryption at rest", "BS-M08-001-SC-06": "PD-04 encryption at rest",
                     "BS-M08-001-SM-01": "PD-02 retention class binding at publish",
                     "BS-M08-001-C": "CAP-08-01 execute is a worker publication path owned by integration",
                     "BS-M08-003-A": "PD-02", "BS-M08-003-C": "PD-02", "BS-M08-003-D": "PD-02",
                     "BS-M08-003-SC-18": "PD-02", "BS-M08-003-SM-15": "PD-02"}

CONTROLS = {
    "SC-01": (PART, "Signed envelope over the authenticated product session; TLS and PD-03 transport open."),
    "SC-02": (IMPL, "No collector effect without an ACTIVE enrollment bound to the session principal."),
    "SC-03": (IMPL, "Every operation mapped onto the canonical matrix through the product loader."),
    "SC-04": (IMPL, "FORCE RLS on all C01 tables; cross-tenant envelopes, reads and writes not visible."),
    "SC-05": (IMPL, "RLS WITH CHECK, column-scoped UPDATE grants, no bypass role used by MEC06."),
    "SC-06": (BLOCK, "Encryption at rest NOT applied (PD-04); stated on every vault record and response."),
    "SC-07": (PART, "Collector key binding enforced; M07 manifest signing unchanged (PD-04 open)."),
    "SC-08": (IMPL, "No secrets in tracked files; synthetic keys generated per test; fingerprints only in audit."),
    "SC-09": (IMPL, "Strict JCS envelope, closed schema, alias normalization, archive inspection before reads."),
    "SC-10": (IMPL, "Envelope, payload, profile, spool, read and archive bounds; backpressure recorded."),
    "SC-11": (IMPL, "Hash-chained product audit for every decision, denial and integrity failure."),
    "SC-12": (IMPL, "Replay identity dedup end to end; concurrent duplicates admit once."),
    "SC-16": (PART, "Partial-write recovery and orphan report; backup/restore is P37."),
    "SC-17": (PART, "Historical enrollments retained; trust history distribution is PD-04."),
    "SC-18": (BLOCK, "Retention policy decisions recorded HELD (PD-02)."),
    "SC-19": (IMPL, "Self-approval refused for profiles, enrollments and epoch authorization (app + DB)."),
}

ENTITIES = {"ENT-COLLECTOR": IMPL, "ENT-SOURCE": IMPL, "ENT-STREAM": IMPL, "ENT-EPOCH": IMPL,
            "ENT-OBSERVATION": IMPL, "ENT-ASSET": PART, "ENT-VAULT": PART, "ENT-RETENTION": BLOCK,
            "ENT-INTAKE": "REUSED_PRODUCT", "ENT-EVIDENCE": "REUSED_PRODUCT", "ENT-WORK": "REUSED_PRODUCT",
            "ENT-DERIVED": "REUSED_MEC05_SEPARATE_NAMESPACE_COMPONENT", "ENT-CONFLICT": "RECORDED_AS_OBSERVATION_NOT_M10"}

INTERFACES = {"IF-04": "/api/v1/assets*", "IF-05": "/api/v1/collectors/{sources,profiles,enrollments,streams}*",
              "IF-06": "POST /api/v1/collectors/submissions", "IF-08": "/api/v1/vault/*"}


def tests_index() -> dict[str, str]:
    idx = {}
    for f in sorted((HERE / "tests").glob("test_*.py")):
        for node in ast.walk(ast.parse(f.read_text())):
            if isinstance(node, ast.FunctionDef) and node.name.startswith("test_"):
                idx[node.name] = f"components/mec06/tests/{f.name}"
    return idx


def main() -> int:
    idx = tests_index()
    stories = {s["id"]: s for s in json.loads((DOCS / "product/USER_STORY_REGISTER.json").read_text())["stories"]}
    scen = {s["id"] for s in json.loads((DOCS / "product/STORY_BEHAVIORAL_SCENARIOS.json").read_text())["scenarios"]}
    ents = {e["id"] for e in json.loads((DOCS / "product/DOMAIN_ENTITY_CATALOG.json").read_text())["entities"]}
    mods = {m["id"]: m for m in json.loads((DOCS / "product/MODULE_FUNCTIONAL_CONTRACTS.json").read_text())["contracts"]}
    phases = {p["id"]: p for p in json.loads((DOCS / "architecture/ENGINEERING_ROADMAP.json").read_text())["phases"]}
    controls = json.loads((DOCS / "security/SECURITY_CONTROL_CATALOG.json").read_text())
    ctl_ids = set(re.findall(r'"(SC-\d\d)"', json.dumps(controls)))
    ifs = set(re.findall(r"## (IF-\d\d)", (DOCS / "product/INTERNAL_INTERFACE_SPECIFICATION.md").read_text()))
    errors = []
    out_st = []
    for sid, (status, pds, tests, note) in STORIES.items():
        s = stories.get(sid) or errors.append(f"unknown story {sid}") or {}
        for t in tests:
            if t not in idx:
                errors.append(f"{sid}: missing test {t}")
        out_st.append({"story": sid, "title": s.get("title"), "module": s.get("responsibleModule"),
                       "phase": s.get("implementationPhase"), "canonical_readiness": s.get("readinessStatus"),
                       "requirements": s.get("relatedRequirementIds"), "interfaces": s.get("interfaceIds"),
                       "mec06_status": status, "blocking_decisions": pds,
                       "tests": [{"name": t, "file": idx.get(t)} for t in tests], "note": note,
                       "acceptance_status": "NOT_ACCEPTED"})
    out_sc = []
    for bid, t in SCENARIOS.items():
        if bid not in scen:
            errors.append(f"unknown scenario {bid}")
        if t not in idx:
            errors.append(f"{bid}: missing test {t}")
        out_sc.append({"scenario": bid, "test": t, "file": idx.get(t), "status": "EXERCISED_LAB"})
    for bid, why in SCENARIOS_BLOCKED.items():
        if bid not in scen:
            errors.append(f"unknown scenario {bid}")
        out_sc.append({"scenario": bid, "status": "NOT_EXERCISED", "reason": why})
    for e in ENTITIES:
        if e not in ents:
            errors.append(f"unknown entity {e}")
    for c in CONTROLS:
        if c not in ctl_ids:
            errors.append(f"unknown control {c}")
    for i in INTERFACES:
        if i not in ifs:
            errors.append(f"unknown interface {i}")
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    doc = {
        "schema": "veritrace.mec06-traceability/v1",
        "component": "MEC06.COLLECTORS-VAULT.01", "architecture": "V3.0",
        "base": {"mec05": "ce489385145c542d5632a876d0c9be9d9988379d", "f04": "8dd8114a4f86de2c3372a22775e127b529de1d2e"},
        "phases": {p: {"title": phases[p]["title"], "canonical_status": phases[p]["status"],
                       "modules": phases[p]["modules"], "role": "primary" if p in ("P14", "P15", "P18") else "supporting",
                       "status_change": "NONE"} for p in ("P11", "P12", "P13", "P14", "P15", "P16", "P17", "P18")},
        "modules": {m: {"name": mods[m]["name"], "requirements": mods[m]["requirements"],
                        "canonical_status": mods[m]["implementationStatus"]} for m in ("M02", "M04", "M05", "M06", "M08")},
        "stories": out_st, "scenarios": out_sc,
        "entities": ENTITIES, "controls": {k: {"status": v[0], "evidence": v[1]} for k, v in CONTROLS.items()},
        "interfaces": INTERFACES,
        "status_vocabulary": {IMPL: "implemented in the component and exercised by actual tests in the isolated "
                                    "laboratory (synthetic sources, real PostgreSQL 16)",
                              PART: "implemented in part; the remainder is listed in the note or blocked",
                              BLOCK: "deliberately not implemented: an approved policy decision is required",
                              "acceptance": "No story, scenario or phase is accepted by MEC06. Acceptance requires "
                                            "integration, phase authorization and independent verification."},
    }
    (DOCS / "reports" / "MEC06_REQUIREMENT_TRACEABILITY.json").write_text(json.dumps(doc, indent=1) + "\n")
    print(f"stories={len(out_st)} scenarios={len(out_sc)} tests_indexed={len(idx)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
