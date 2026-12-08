# MEC05 developer decision register

**Status: append-only.** New entries go at the end of a section, or as a new `DR-` entry. An existing entry is never rewritten; a superseding entry names the entry it supersedes.

## Identity

| Field | Value |
|---|---|
| Directive | VERITRACE — MEC05.PUBLICATION, §4 "Developer Decisions on MEC05 Interpretations" |
| Original baseline | `b70c1af0ba56bfada13df6faade7bfa9e3a850ef` (published MEC04.02); product tree `dfb7b9c4973a6e4ac2344c5374614d3c76848a21` |
| MEC05 tested product tree | `9ba1ee172b1405f975c217be442cab2cd34c6e8a` |
| MEC05 final candidate product tree | `c24fdda463c5ac03c9718135a2768593ec560b78`. Its only difference from the tested tree is `docs/ENTITY_COVERAGE.md` (verified with `git diff --stat`). |
| Publication candidate | See `MEC05_PUBLICATION_REPORT.md`. It includes the publication corrections DR-08 to DR-10 below. |
| Scope | Synthetic, isolated laboratory candidate. These are scoped engineering decisions, not institutional or production policy (directive §4). |

## 1. Where each OD-MEC05 record is defined

These records were read from the MEC05 documents. The session summary was not used as a source.

| ID | Defining record (exact location) | Text of the record |
|---|---|---|
| OD-MEC05-01 | `MEC05_FORENSICS_IMPLEMENTATION.md` line 17. Also `MEC05_REQUIREMENT_TRACEABILITY.json` (US-M09 state_transitions). | "A completed or failed examination may return to `RUNNING` for a new versioned run." Transitions are a product reading: there is no canonical SM table for ENT-FORENSIC. |
| OD-MEC05-02 | `MEC05_CUSTODY_IMPLEMENTATION.md` line 87 | Action-kind labels ESTABLISH, TRANSFER, EXAMINATION_HANDOVER, RETURN, STORAGE_ASSIGNMENT, CLOSE, CORRECTION. They are labels, not approval rules. Every kind follows SM-07 with a separate approver. |
| OD-MEC05-03 | `MEC05_CUSTODY_IMPLEMENTATION.md` line 88 | "Only the current holder proposes the next action; the recipient records a handover; `CLOSE` ends the chain." |
| OD-MEC05-04 | `MEC05_CUSTODY_IMPLEMENTATION.md` line 89 | A correction is a successor of the current head that references a `DISPUTED` action. Disputed non-head actions stay recorded as conflicts and have no correction path. |
| OD-MEC05-05 | `MEC05_CUSTODY_IMPLEMENTATION.md` line 90 | Approval validity is optional and set by the approver. No default period is invented. |
| OD-MEC05-06 | **No standalone record.** Only the composite reference in `MEC05_PROVENANCE_IMPLEMENTATION.md` line 121: "Per-tenant write serialization and the bounds above (OD-MEC05-06/07)". | Which of 06 and 07 is which comes from `docs/handoff/MEC05_INTEGRATION_HANDOFF.md` line 66, which names "per-tenant write serialization (OD-MEC05-07)". That leaves 06 as the provenance bounds: cycle check 10,000 nodes, hydration 20,000 nodes, projection budget depth 64, nodes 5,000, fan-out 500. |
| OD-MEC05-07 | `MEC05_INTEGRATION_HANDOFF.md` line 66, and the composite reference above | Per-tenant serialization of provenance writes (advisory lock `'prov:'‖tenant`). |

**Record defect (reported, not repaired by inference).** OD-MEC05-06 has no explicit standalone record. The 06/07 split above comes from the handoff's naming of 07, not from a record that defines 06. DR-11 adds the explicit record; the earlier documents stay as they are.

## 2. Mapping the developer's §4 decisions to OD records

| Directive section | Exact OD record | Disposition (append-only) | Conditions carried forward |
|---|---|---|---|
| §4.1 Custody action types | OD-MEC05-02 | **CONDITIONALLY ACCEPTED for the laboratory candidate** | Labels do not bypass authorization, evidence or independent approval. Each kind passes through SM-07 with a distinct approver; this is checked by tests C1–C5 and `test_mec05_custody.py`. CORRECTION is appended as a successor and the original record is kept (the `custody_action_guard` trigger forbids rewriting facts). |
| §4.2 Proposal authority | OD-MEC05-03 (proposal part) | **CONDITIONALLY ACCEPTED, with a canonical conflict (CC-2)** | Only the current holder may propose a non-ESTABLISH action; anyone else gets 409 CUSTODY_CONFLICT. **ESTABLISH has no canonical establishing authority.** The implementation lets any CAP-11-01 `request` principal propose ESTABLISH when no head exists, with a separate approver still required. This is reported as CC-2 and not treated as resolved. Exceptional recovery is not implemented: there is no path for when no current holder exists. |
| §4.3 Recipient recording | OD-MEC05-03 (recording part) | **CONDITIONALLY ACCEPTED, with canonical conflicts (CC-1, CC-3)** | The named executor (the recipient, for TRANSFER, EXAMINATION_HANDOVER and RETURN) records. The approver must differ from both the requester and the recipient. Recording is **not** the US-M11-002 receipt attestation (CC-3). |
| §4.4 Independent approval | none. This is the canonical SM-07 rule (PROPOSED → AUTHORIZED/REJECTED by a separate decision), not an OD. | **CANONICAL. Preserved.** | Self-approval is refused and the denial is audited durably (DR-02). Requester, approver and recorder are three attributed roles. Requester and recorder are the same principal only for non-handover kinds, whose named executor is the requester (CC-1). |
| §4.5 Custody closure (CLOSE terminal) | OD-MEC05-03 ("`CLOSE` ends the chain") | **CONDITIONALLY ACCEPTED** | CLOSE is terminal. `custody_chain.closed` blocks further proposals, and reopening has no mechanism; any future reopening needs a separately approved policy. History is immutable at the database layer. |
| §4.5 Corrections appended and linked | OD-MEC05-04 | **CONDITIONALLY ACCEPTED** | A correction is appended as the successor of the head and references the DISPUTED action. Disputed actions that are not the head have no correction path. This limitation is kept and not widened. |
| §4.6 Examination re-execution | OD-MEC05-01 | **CONDITIONALLY ACCEPTED** | COMPLETED→RUNNING and FAILED→RUNNING start a new versioned run. Earlier runs, inputs, observations, findings, reviews, status events and failure evidence are append-only (database triggers). A new run never modifies an earlier run (`forensic_run` is append-only; `reproduce_run_id` links back). |
| §4.7 10,000-node cycle-check bound | OD-MEC05-06 (product bound values) | **CONDITIONALLY ACCEPTED as a provisional laboratory safety bound** | If the permitted region cannot be fully checked, the edge is refused with `CYCLE_CHECK_BUDGET_EXCEEDED` (fail-closed; mutation G1 is killed). Bounded outcomes are labelled PARTIAL. **OD-G-5 (the Engine G semantics of a bounded, fail-closed check) remains OPEN.** Developer acceptance of a product parameter does not resolve a mathematical-governance decision (directive §5). |
| §4.7 Per-tenant serialization | OD-MEC05-07 | **CONDITIONALLY ACCEPTED as a laboratory implementation decision** | Scope: one transaction-scoped advisory lock per tenant serializes every provenance write in that tenant, across edge types and graphs. Limitations: writes in one tenant do not run in parallel; throughput is bounded by the critical section (W4 p50 7.757 ms; W4b cycle refusal over a 300-edge region p50 150.656 ms); there is no cross-node coordination beyond PostgreSQL. **No enterprise scalability claim.** |
| (not addressed) | OD-MEC05-05 Approval validity | **OPEN** | The developer did not decide it. It stays open, and no default period is invented. |

## 3. Canonical conflicts reported (obligations preserved, not revised)

| ID | Canonical source (verified text) | Implementation | Preserved obligation / owner |
|---|---|---|---|
| CC-1 | `docs/product/STATE_MACHINE_SPECIFICATION.md` line 133, SM-07 "AUTHORIZED → RECORDED/DISPUTED: Worker checks current approval/predecessor, actor and exact scope, transactionally appends action with audit or stores dispute under competing facts." US-M11-001 normal behaviour: "The named executor checks identity, authority and expected predecessor and records the action." Business rule: "Separate authority, execution and audit." | The named human executor's synchronous request runs the checks and appends in one transaction. There is no separate Worker process for the transition. | The SM-07 "Worker" wording and the US-M11-001 "named executor" wording differ in the canonical sources themselves. The implementation follows US-M11-001. **Escalate to the architecture owner (SM-07 owner).** |
| CC-2 | No canonical establishing authority for the first custody action. CAP-11-01 grants `request`/`approve`. | Any CAP-11-01 requester may propose ESTABLISH when no head exists; a distinct approver authorizes it. | Directive §4.2: "Initial custody establishment and exceptional recovery must follow their own canonical authority requirements." No such requirement exists, so this stays **OPEN** and no authority is invented. Exceptional recovery is **not implemented**. |
| CC-3 | US-M11-002 business rule: "Require distinct authorization before release; record preparation and receipt independently…"; CAP-11-02; PD-02. | Recipient recording is acceptance of an internal handover. It is not a receipt attestation of an external disclosure. | Receipt attestation stays **BLOCKED (PD-02)**. The UI and timeline show `receipt_attestation: BLOCKED (PD-02)`. |
| CC-4 | ENT-FORENSIC "Forensic examination run" versus ENT-INCIDENT "Case and incident finding versions" (M15, SM-09). M09: "P19 examination is usable in its own scoped case evidence context before P25 incident linking". | The earlier MEC05 wording called the examination "the P19 case". | **Corrected wording:** an examination realises ENT-FORENSIC within its own scoped *case evidence context*. It is not an ENT-INCIDENT case. Case assignment and closure belong to M15/P25 and are **not implemented**. |

## 4. Engine G decisions

OD-G-1 to OD-G-6 (endpoint-type sets, the ACTIVITY node type, self-loops, dispute versus reject, bounded fail-closed cycle check, support-status precedence) are defined in `research/veritrace-mathematics@abc5b7a4b4e5594502e04742524b4d075ae79ffb:docs/cloud/package-c/C02_INTEGRATION_HANDOFF.md` §6. **All six remain OPEN.** Integrating them into the product does not approve them. They need the mathematical governance process (F01).

## 5. PD-02 decision proposal (capability remains BLOCKED, fail-closed)

- **Canonical requirement (exact).** "PD-02 Retention and controlled disclosures: Approve retention/hold rules, custody disclosure and package access scope per class, including what can be recalled and how external copies are handled. Exercise hold, expiry and controlled restore."
  - Status: UNRESOLVED.
  - Owning phases: P18, P21, P35.
  - Direct stories include US-M11-002, US-M08-001/002/003 and US-M23-002/003.
- **Alternatives for the owner.**
  - (A) Recipient-signed receipt with an enrolled recipient key: the recipient signs the digest of the exact package and its context.
  - (B) Platform-countersigned receipt: the recipient authenticates and the platform signs. This is weaker, because the platform attests to itself.
  - (C) External notarisation of the receipt, for example a Registry commitment of the receipt digest.
  - (D) Leave receipt unattested and show delivery as uncertain. This is the current fail-closed state.
- **Security implications.**
  - (A) needs recipient key enrolment, revocation and lost-key handling (it depends on PD-04).
  - (B) does not prove the recipient acted independently.
  - (C) adds external writes and needs genuine-write authorization.
  - Every option needs replay binding to the release intent, the exact version set and the recipient grant.
- **Actors.**
  - Releasing custodian: ACT-CUSTODIAN.
  - Separate release approver: ENT-APPROVAL.
  - External recipient: ACT-VERIFIER or a named recipient. Its identity is not provided by the platform.
  - Auditor.
- **Attestation evidence required.**
  - Release intent (exact versions, redactions, digest of the intended package).
  - Distinct release authorization.
  - Release observation.
  - Recipient acknowledgement bound to the same projection digest.
  - The observed digest and context.
  - Explicit uncertain-delivery state.
- **Trust assumptions.**
  - Who enrols recipient identities.
  - The time source for the receipt (there is no trusted signing time; see PD-04).
  - Whether the platform may relay acknowledgements.
- **Remaining obligations.**
  - Retention and hold classes.
  - What can be recalled.
  - Handling of external copies.
  - Expiry and revocation that apply prospectively.
  - Exercise of hold, expiry and controlled restore.
- **Current state.** CAP-11-02 is not implemented.
  - Custody timelines show `receipt_attestation: BLOCKED (PD-02)`.
  - No receipt, institutional approval, attestation identity, legally recognised custody receipt or cryptographically verified transfer is produced or claimed.

## 6. PD-04 obligations (OPEN — not complete)

- **Canonical text.** "Local signature and verifier trust distribution: Freeze accepted manifest/package and key/checkpoint policy versions and separately trusted distribution, rotation and historical compatibility tests." Owning phases: P16, P24.
- **Verified in this candidate.** `Keyring.require_registered` refuses before signing if the key is:
  - unknown (no vt.keyref row);
  - RETIRED;
  - REVOKED;
  - scoped to the wrong purpose;
  - registered with a different public key.

  It runs before MANIFEST and CHECKPOINT sealing and PACKAGE signing. Evidence: `test_mec05_security_fixes.py` (decision table and integration tests).
- **Not provided (obligations preserved).**
  - Key custody (keys are laboratory files).
  - Validity periods.
  - Trusted signing time. None is invented; signing times are host clock.
  - Rotation.
  - Revocation. `vt.keyref` has only SELECT and INSERT policies, so key state cannot be changed through the runtime path; the database qualification confirms this.
  - Historical key verification.
  - Purpose binding beyond the purpose string.
  - Tenant binding: keys are platform-scoped and vt.keyref has no tenant column.
  - Encryption-key management (ENT-VAULT is PARTIAL with no encryption at rest).
  - Custody action records are **unsigned**. `veritrace_verify custody-check` returns at best INCONCLUSIVE, and the console shows "Record signature: UNSIGNED (PD-04)".

## 7. Decisions recorded during MEC05.PUBLICATION

| ID | Date | Entry |
|---|---|---|
| DR-01 | 2026-12-08 | The §4 dispositions in section 2 are recorded. They grant **no new PASS** result. P19, P20 and P21 stay NOT_ACCEPTED. The acceptance inventories are unchanged: 25/1/4/0 of 30 and 29/2/5/2/0 of 38. |
| DR-02 | 2026-12-08 | Preserved MEC05 correction: the package SELF_APPROVAL denial is committed in its own transaction after rollback, so the audit survives (`packages.approve`). |
| DR-03 | 2026-12-08 | Preserved MEC05 correction: producers require an ACTIVE vt.keyref row with the same purpose and public key before signing (section 6). |
| DR-04 | 2026-12-08 | OD-G-1 to OD-G-6 stay OPEN. OD-MEC05-05 stays OPEN. PD-02 and PD-04 stay OPEN, and CAP-11-02 stays BLOCKED. |
| DR-05 | 2026-12-08 | CC-1 to CC-4 are reported and the canonical requirements are not revised. |
| DR-06 | 2026-12-08 | Forensic case semantics are **PARTIAL**. There is an examination evidence context; case management stays M15/P25; legal admissibility and forensic certification are not claimed. The console distinguishes evidence, runs, tool observations, examiner findings (assertions), derived artifacts and lifecycle history. Incident records do not exist. |
| DR-07 | 2026-12-08 | Console truthfulness labels added. Custody detail shows "Record signature: UNSIGNED (PD-04)". A COMPLETED or FAILED examination shows "Pending independent review". The UI walkthrough custody check now also requires `UNSIGNED`; the count stays 26. |
| DR-08 | 2026-12-08 | **Correction of the entity inventory.** The candidate's 26 of 52 = 22 implemented + 4 partial becomes **20 implemented + 6 partial**. ENT-DERIVED (lifecycle "Created, reviewed, released or withdrawn by revision"; only creation exists) and ENT-PROV_NODE ("Registered or tombstone/withheld projection under policy"; only registration exists) are PARTIAL by the baseline rule used for ENT-KEYREF, ENT-VAULT and ENT-HEALTH. The 16 physical tables are not counted as entities. The original claim is kept in `MEC05_ENGINEERING_REPORT.md` and `MEC05_DATABASE_INVENTORY.json`. |
| DR-09 | 2026-12-08 | **Database qualification finding, corrected.** `vt.forensic_status_event` (the examination lifecycle history) had no append-only trigger. The runtime role already had no UPDATE or DELETE privilege on it, so the gap was reachable only by the schema owner. The inventory statement "append-only triggers on 12 tables" was 11 in the tested candidate. Migration 0006 (not yet published, so not historical) now adds `forensic_status_event_append_only`, and the upgrade test asserts that every MEC05 table has a guard trigger. Migration 0006 SHA-256 moves from `88de19446fa95a18e31bf2075996f650de95064d9d9aa25b0bf4c7d56110109f` (tested tree `9ba1ee17`) to `b0dc5e0a44f5d557ef55911994a6fea872ad29670629a065069a40ab088d3360`. Migrations 0001–0005 are unchanged. |
| DR-10 | 2026-12-08 | Actor columns (`created_by`, `actor_id`, `asserted_by`, `reviewer` and similar) are attributed identifiers without foreign keys. This follows the 0001 convention for `created_by` and `requested_by`. The separation-of-duties columns `custody_action.requested_by`, `recipient_id` and `custody_approval.approver_id` do have tenant-bound foreign keys. Recorded as an observation; not changed. |
| DR-11 | 2026-12-08 | Explicit record for **OD-MEC05-06**: the provenance product bounds are cycle-check 10,000 nodes, hydration 20,000 nodes and projection budget depth 64, nodes 5,000, fan-out 500. These are provisional laboratory safety bounds (§4.7) and are distinct from OD-G-5. |
