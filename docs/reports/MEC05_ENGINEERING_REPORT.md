# MEC05 engineering report: digital forensics, evidence provenance and chain of custody

| Item | Value |
|---|---|
| Branch | `feature/veritrace-mec05-forensics-provenance-custody` (local; created from `b70c1af`) |
| Baseline | `b70c1af0ba56bfada13df6faade7bfa9e3a850ef`, product tree `dfb7b9c4…` |
| Candidate | uncommitted working tree; tested snapshot tree `acec6a35…`, product tree `9ba1ee17…` |
| Phases | P19 (M09), P20 (M10), P21 (M11), with P11/P12/P13/P15/P16/P18/P23/P24/P33 support |

**Status.** The P19–P21 product capabilities are implemented, integrated and tested against real PostgreSQL 16 in
the isolated laboratory. **No phase is accepted.** Independent validation (EXP-07, BB-09, BB-12, P36/P38) has not
run. US-M11-002 is blocked by PD-02. No commit, push or merge was made, and the published MEC04.02 candidate is
untouched.

## 1. Canonical obligations

Seven stories are allocated to P19–P21:

| Phase | Stories |
|---|---|
| P19 | US-M09-001, US-M09-002 |
| P20 | US-M10-001, US-M10-002 |
| P21 | US-M11-001, US-M11-002, US-M23-001 |

These carry 30 behavioral scenarios, SM-07, interfaces IF-11, IF-12, IF-13 and IF-30, entities ENT-FORENSIC,
ENT-DERIVED, ENT-PROV_NODE, ENT-PROV_EDGE, ENT-CONFLICT, ENT-CUSTODY and ENT-APPROVAL, and the matrix grants for
CAP-09-01/02, CAP-10-01/02, CAP-11-01/02 and CAP-23-01.

The full mapping (requirements, scenarios, entities, interfaces, permissions, transitions, existing and missing
implementation, tests) is in [MEC05_REQUIREMENT_TRACEABILITY.json](MEC05_REQUIREMENT_TRACEABILITY.json). The
denominator is unchanged and no requirement was added.

Two ownership facts shaped the scope:

- **M15 (P25) owns case assignment and closure.** P19 therefore implements the examination scope ("usable in its
  own scoped case evidence context before P25"), not an incident case.
- **M11 owns custody authority.** `custody_successor` edges are therefore written only by recorded custody actions.

## 2. What was built

| Area | Implementation | Detail |
|---|---|---|
| P19 forensics | examinations with assigned investigators, fixed-digest evidence scope, M09 lifecycle with independent review; immutable versioned runs of the read-only bounded recipe `veritrace.examine/v1` (19 signatures; ZIP, PDF and PNG metadata; statistics; manifest and signature; duplicates without inference); reproduction runs; separate tool observations, examiner findings (always `DECLARED`), derived artifacts, timeline revisions, controlled export and audit history | [Forensics](MEC05_FORENSICS_IMPLEMENTATION.md) |
| P20 provenance | Engine G vendored byte-identical and wrapped with PostgreSQL persistence, a per-tenant atomic write guard, bounded hydration (fail-closed cycle check), projection API with truncation, availability and conflict overlay, conflict review lifecycle, snapshot consistency check | [Provenance](MEC05_PROVENANCE_IMPLEMENTATION.md) |
| P21 custody | SM-07 in service and database; separate approver; named executor; head lock and revision; integrity re-hash gate; idempotent proposals; decline, challenge and correction; historical reconstruction; independent `custody-check` | [Custody](MEC05_CUSTODY_IMPLEMENTATION.md) |
| Database | forward-only 0006 with 16 tables, FORCE RLS, column-limited grants, append-only and state triggers, tenant composite foreign keys; 0001–0005 byte-identical | [Inventory](MEC05_DATABASE_INVENTORY.json) |
| API | 30 routes under `mec05.v1`; audit projection filters and cursor | [API contracts](MEC05_API_CONTRACTS.md) |
| Console | DASH-02 examinations, DASH-03 typed provenance, DASH-04 custody (live), DASH-09 requalification records | |

**Entities.** The verified baseline was 19 of 52 (16 implemented, 3 partial). After MEC05 it is **26 of 52**
(22 implemented, 4 partial). The partial one added is ENT-APPROVAL, which covers custody decisions only.

> **Correction (MEC05.PUBLICATION, DR-08).** Re-verified against the canonical lifecycles: 26 of 52 = **20 implemented, 6 partial**. ENT-DERIVED and ENT-PROV_NODE are PARTIAL as well as ENT-APPROVAL. The original statement above is retained as the historical claim. See `MEC05_DEVELOPER_DECISION_REGISTER.md`.

**Two pre-existing findings corrected:**

- **Producer key state (MEC04.01 open item).** Sealing and package signing now require the key to be registered
  ACTIVE with the same purpose and public key in `vt.keyref`.
- **SC-19.** The package self-approval denial was written inside the refused transaction and lost on rollback. It is
  now committed separately (tested).

## 3. Assurance separation

The dimensions below are recorded and displayed separately. None implies another.

| Dimension | Where |
|---|---|
| Byte integrity | `SHA256_VERIFICATION`; custody integrity gate |
| Manifest integrity and signature | `MANIFEST_CONSISTENCY` checks (digest, fields, Ed25519) |
| Signer authorization | `MANIFEST_CONSISTENCY.signer_authorization` (key ACTIVE for purpose) |
| Provenance | Engine G edges with computed support status, never upgraded from the asserted basis |
| Custody | SM-07 records; integrity checked separately at each recording |
| External anchoring | unchanged MEC04 paths; MEC05 makes no Registry or chain write (workflow M22) |
| Independent verification | `custody-check` re-derives digests, separation of duties, chain and order; authenticity INDETERMINATE (unsigned records) |

## 4. Regression and tests

All gates ran on the clean snapshot of the candidate
([results](MEC05_REGRESSION_RESULTS.json); evidence in `docs/evidence/MEC05/`):

| Gate | Result |
|---|---|
| pytest | **502/502** (315 baseline, 86 vendored Engine G upstream, 101 MEC05), 0 skipped |
| `lab-up fresh --double` | migrations `[1, 2, 3, 4, 5, 6]` |
| E2E | **42/42** |
| UI | **26/26** (20 preserved, 6 added) |
| Recovery | **14/14** |
| Single-TAR E2E | **35/35**; 1 POST, 1 transaction |
| `--require-genuine` | exit 3 |
| `audit verify` | valid |
| Keccak | 92/92 |
| MEC04 negatives | 23/23 |
| MEC05 HTTP workflow | **28/28**, including M22: zero Registry and chain writes |
| Mutation tests | **10/10 killed** (C1–C5 custody, G1–G4 graph, F1 examination digest) |

The 101 MEC05 tests are unit, API, PostgreSQL integration, tenant-isolation, authorization, negative and unknown
input, graph-oracle, custody-transition, concurrency, replay and idempotency, rollback, cryptographic consistency
(manifest, JCS export digests) and verifier tests.

**Changed existing tests (no assertion removed):**

- Two MEC04.02 migration tests now scope discovery to their step.
- The UI "unconnected section" check now targets DASH-05, because DASH-04 is connected.

Nine failures were corrected during the session; they are listed in the regression results.

## 5. Performance

Bounded laboratory workloads on 2 vCPU, PostgreSQL 16.15, with 0 failures
([results](MEC05_PERFORMANCE_RESULTS.json)):

| Workload | p50 |
|---|---|
| Examination run over 20 × 64 KiB | 510 ms (≈39 evidence/s) |
| Case retrieval | 19 ms |
| Evidence association | 14 ms |
| Provenance insertion | 7.8 ms |
| Cycle refusal over 300 edges | 151 ms |
| Depth-64 traversal | 89 ms |
| Custody transition | 7.3 ms |
| 8-way concurrent recording | 75 ms; exactly 1 recorded per round |
| Audit projection | 7.7 ms |
| Package generation | 21 ms |

Python peak allocation stays at or below 1.9 MiB per workload. Process max RSS is 81 MiB. No production requirement
exists, and none is claimed.

## 6. Acceptance

[MEC05_ACCEPTANCE_MATRIX.json](MEC05_ACCEPTANCE_MATRIX.json):

- **Canonical scenarios (30):** 25 PASS (lab scope), 1 PARTIAL (BS-M23-001-I, exported audit extracts),
  4 BLOCKED (US-M11-002, PD-02), 0 FAIL.
- **Cross-cutting items (8):** 4 PASS, 1 PARTIAL (independent custody verification is never VERIFIED; packages not
  extended), 1 BLOCKED (M15 incident case management), 2 NOT_VERIFIED (EXP-07/BB independent evaluation; formal
  acceptance of P19–P21).

## 7. Security and scope review

- **No new dependency.**
- **No new primitive.** SHA-256, RFC 8785 and Ed25519 verification are reused through Engines A, B and F.
- **No new SECURITY DEFINER function.** Guard functions are revoked from PUBLIC. The runtime role has no DELETE or
  TRUNCATE on the new tables and is neither superuser nor BYPASSRLS.
- **Untrusted input.** Evidence is treated as untrusted. Nothing is executed or extracted. Archives are read from
  the central directory only.
- **Secret scan.** No secrets, credentials, tokens or key seeds are in the changed files or evidence (§ evidence
  manifest).
- **Branches.** `main`, `feature/veritrace-v0-foundation`, the MEC04.02 candidate branch and the other Cloud branches
  are unchanged.
- **Not modified.** Codex Local infrastructure, the block-29 lab, F01 sources and the frontend branch were not
  modified.

## 8. Remaining

| Item | Status |
|---|---|
| PD-02 | blocks US-M11-002 and retention |
| PD-04 | key validity, trusted time, attestation signing |
| OD-G-1 to OD-G-6, OD-MEC05-01 to OD-MEC05-07 | need approval |
| P25 | incident linkage |
| Package extension | custody and provenance sections in verification packages |
| Redaction | derived review/release lifecycle and redaction |
| Independent validation | EXP-07, BB-09/12 and P36/P38 |
| Publication | separate authorization required |
