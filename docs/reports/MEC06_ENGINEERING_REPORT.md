# MEC06.COLLECTORS-VAULT.01 engineering report

| Item | Value |
|---|---|
| Branch | `feature/veritrace-mec06-collectors-vault` (based on published MEC05 `ce489385`) |
| F04 contract | `8dd8114a` · `vault_guard` 1.0.0 vendored byte-identical (`593ef6db…d671`) |
| Phases | P14 Secure Collectors, P15 Evidence Ingestion and P18 Evidence Vault (primary); P11, P12, P13, P16 and P17 (supporting) |
| Modules | M05, M06, M08 and M04 on the M02 tenant boundary |
| MEC06.INTEGRATION.01 | Not assumed: local and unpublished |

The evidence below separates three levels: **design** (contracts and readings), **implementation** (code in `components/mec06`) and **verified laboratory behaviour** (actual test runs on real PostgreSQL 16 with synthetic sources). There is no genuine runtime evidence. MEC06 has no Registry path, collects only synthetic fixtures, and makes no external writes.

## 1. What was built

**Secure collectors (M05, P14)** — `envelope.py`, `collectors.py`, `sequence.py`, `spool.py`, `manifest.py`:

- **Identity and enrollment.** Collector identity is `(tenant, collector_id, enrollment_version)`, bound to one product SERVICE principal, one source and stream, and one immutable profile version.
- **Separation of duties.** Enrollment needs a separate approver. The database CHECK requires the approver to differ from the requester and from the collector principal.
- **Credentials.** A credential fingerprint is unique across all tenants and versions, so a key is never reused.
- **Lifecycle.** Rotation supersedes the previous version. Suspension and revocation stop submission. Stale profile versions are refused.
- **Source profiles.** Profiles are immutable JCS documents, carry `policy_status = PD-03_OPEN_LAB_FIXTURE`, and are activated by a separate approver. Only the laboratory transport is accepted.
- **Submissions.** Every submission is authenticated and bounded: an Ed25519 signature over the exact canonical bytes, strict JCS parsing, a closed schema, the envelope tenant equal to the session tenant, and the session principal equal to the enrolled principal. The payload is streamed under min(signed size, profile bound, product bound) and compared with the signed digest.
- **Sequence observations.** Each submission is classified as NEXT, GAP (recorded range, nothing synthesized), LATE_FILL, REORDERED, DUPLICATE, DIGEST_CONFLICT, ACQUISITION_ID_REUSE, or one of the epoch and profile refusals. Classification is serialized per stream.
- **Epochs and replay boundaries.**
  - The first epoch is established at enrollment approval.
  - Restarts arrive as signed RESTART envelopes and are stored with their signature as PENDING_AUTHORIZATION.
  - A separate principal must authorize a restart, even when the collector holds ORG-ADMIN.
  - Epoch numbers are never reused.
  - A rejected restart leaves the prior epoch untouched.
  - Replays into an ENDED epoch return the saved receipt; new late items are HELD (PD-03).
- **Buffering and retry.**
  - The collector spool keeps the exact bytes and the signed envelope until a receipt that matches digest, size, stream, epoch, sequence and acquisition.
  - Only safe retries are retried: transport, 429 and 5xx; 202 is held.
  - Conflicts and validation errors are terminal, and the bytes are kept.
  - Backoff is bounded. Backpressure and abandonment write coverage records.
- **Manifests and provenance.**
  - Collection runs use deterministic acquisition identities, so an interrupted run resumes without new identities.
  - A torn journal tail is detected and recorded, not repaired.
  - A signed collection manifest, listing items and known coverage gaps, is submitted as ordinary evidence.
  - Receiver-side source provenance is projected from stored facts only.

**Evidence ingestion (M06, P15)** reuses the product intake and outbox. `EvidenceService.accept` performs staging, read-back verification, the atomic evidence + intake + `SEAL_EVIDENCE` write, deduplication and conflict quarantine. MEC06 derives the replay key from the authenticated replay identity. A crash between product acceptance and the observation commit recovers on re-delivery (`RECOVERED_AFTER_INTERRUPTED_RECORDING`). There is no second evidence repository.

**Asset and organization context (M04 on M02)** has no competing identity or tenancy system:

- assets are versioned and append-only;
- alias revisions carry effective intervals;
- an overlap with another asset is recorded DISPUTED and returned as 409, never merged;
- as-of resolution uses valid time, plus `known_at` for reproducible historic answers;
- source-to-asset attribution is labelled context, not proof.

**Evidence vault (M08, P18)** is built on the product object layout. `vault_io` refuses links at **every** path component (directory descriptors with `O_NOFOLLOW`) and special files (F04-VLT-01 semantics). It also provides:

- bounded reads, size-checked before and after reading;
- exclusive 0600 staging;
- no-overwrite publication with read-back, where a different existing object is an integrity conflict;
- immutable 0400 originals.

`VaultService` adds:

- exact-version, tenant-scoped retrieval with a purpose and an access audit for success, denial and integrity failure;
- ENT-VAULT records created only after verified read-back;
- quarantine marking on tamper;
- a separate `derived/` namespace;
- archive inspection with F04 `inspect_zip` on in-memory bytes (nothing extracted or executed);
- partial-write recovery: a committed duplicate is removed, other partials are quarantined, and orphans are reported, never removed;
- PD-02-held retention requests.

**Persistence and API.** Candidate schema C01 has 10 tables with FORCE RLS, transition and append-only guards, and column-scoped grants. The routes for IF-04, IF-05, IF-06 and IF-08 follow product conventions.

## 2. Results (actual runs)

| Run | Result |
|---|---|
| Product suite, published tree (product byte-identical to `ce489385`) | **502/502** × 4 |
| MEC06 suite, published tree | **149/149** |
| Product suite, integrated candidate (INT-01 to INT-04, `0007_collectors_vault.sql`, vendored `vt_mec06`) | **502/502** in 5 of 6 runs; one run 501/1 (FLAKE-MEC06-01, below) |
| MEC06 suite, integrated candidate | **148 passed, 1 skipped** (Git-history identity check) |
| Targeted mutation | **17/17 killed** (first pass 16/17; the M09 gap was closed with a new test) |
| Integration patches on `ce489385` | All 4 apply with no fuzz; migration identities 0001–0006 unchanged |
| F04-INT-01 ordering | Same 2 rejected `api.py` hunks with or without MEC06 (pre-existing); no new conflict |

**Adversarial coverage** (all executed):

- malformed evidence (duplicate members, NaN, BOM, invalid UTF-8, unsafe integers, unknown fields, non-canonical renderings);
- payload/envelope mismatch and oversize;
- duplicate submissions, including 6 concurrent identical plus 3 concurrent conflicting deliveries, which admit exactly once;
- sequence anomalies: gaps, late fill, reorder, missing or unsupported sequence;
- unauthorized access: wrong principal, wrong key, other tenant, missing capability, self-approval;
- unsafe archives: zip-slip, absolute path, case collision, symlink entry, compression bomb, not-a-zip;
- interrupted writes: torn staging, torn metadata, torn journal, crash between link and unlink, crash between acceptance and recording;
- rollback: denials survive rollback, and invalid DB transitions are rejected for the owner role too;
- replay: same identity returns the same receipt; replay into a closed epoch;
- bounded resources: envelope, payload, profile, spool, read and archive bounds;
- tenant isolation: RLS reads, RLS `WITH CHECK` inserts, cross-tenant envelopes and reads.

**Benchmark** (`MEC06_BENCHMARK_RESULTS.json`; 2-CPU laboratory host, not a capacity claim):

| Measurement | Result |
|---|---|
| Envelope verify | p50 0.155 ms |
| Sequential admission, 1 KiB, end to end with product accept | p50 5.05 ms, p95 6.59 ms |
| Duplicate admission | p50 5.39 ms |
| Six threads on one stream (serialized by design) | 160.7/s |
| Audited 1 MiB vault read | p50 2.56 ms |
| Spool capture, 4 KiB | 6.2 ms/item (fsync per file and directory) |
| Spool recovery, 500 entries | 0.79 s |

## 3. Findings and corrections

- **SEC-MEC06-01.** MEC05 `ForensicService._read_original` followed links and read after a separate `stat`. Corrected by MEC06-INT-02 (F04-VLT-01 contract). This closes the MEC05.PUBLICATION integration note without depending on F04-INT-01.
- **STAGE-01.** The first staged run copied only `product/` and failed on missing `docs/` evidence. Fixed in the staging tool.
- **STAGE-02.** The MEC05 upgrade tests pinned the migration head. MEC06-INT-04 keeps the published pins and allows later forward-only migrations.
- **FLAKE-MEC06-01 (open, not attributed).** One full integrated run failed `test_examination_digest_mutant_is_killed` on its unmutated invariant. It was not reproduced in 24 isolated runs or in 5 further full runs. Carried to the handoff, with a diagnostic procedure.
- **Mutation gap M09.** The restart self-authorization guard was untested, because the matrix denied first. A test with a collector principal holding ORG-ADMIN now kills the mutant.

## 4. What is not done (explicitly)

- **PD-02:** retention, holds and disposal are recorded and HELD.
- **PD-03:** only the laboratory transport is accepted; collector-asserted restarts and late prior-epoch admission wait for a decision.
- **PD-04:** no encryption at rest, and no production key management.
- **PD-01:** service credentials.
- **M14:** gap interpretation.
- **M10:** dispute workflow.
- **INT-REQ-07:** MEC05 adoption of the derived namespace.

No host agents, no credential collection, no endpoint security data. Canonical status is unchanged: P14, P15 and P18 are PLANNED, and the 10 stories are NOT_ACCEPTED.

Traceability: `MEC06_REQUIREMENT_TRACEABILITY.json` (10 stories, 48 scenarios, 16 controls, 13 entities, 4 interfaces; every reference is checked against the catalogs and the test inventory). Integration: `MEC06_INTEGRATION_REQUIREMENTS.md`. Decisions: `MEC06_POLICY_DECISIONS.md`. Handoff: `docs/handoff/MEC06_MASTER_ENGINEERING_HANDOFF.md`.
