# SOC-CTI.01 engineering report: operational security intelligence, incident management and CTI

Package SOC-CTI.01 · Master Architecture V3.0 · phases P25, P26, P27, P28 · 8 December 2026 (CET)
Branch `feature/veritrace-soc-cti-engine` · base `b70c1af0ba56bfada13df6faade7bfa9e3a850ef` (MEC04.02)

**Status.** This is a laboratory engineering candidate: a reusable, qualified domain library with persistence and API requirements. No phase is accepted. P25–P28 stay PLANNED in the roadmap, and full product integration is not claimed. Zero genuine external writes were made.

## 1. Checkpoint recovery

No earlier SOC-CTI.01 checkpoint could be found. The remote had no `feature/veritrace-soc-cti-engine` branch and no commit on any branch referred to an SOC-CTI.01 workspace. The MEC05 publication report (`docs/reports/MEC05_PUBLICATION_REPORT.md` on the MEC05 branch, 8 Dec) and the MEC05 concurrent-integration matrix list SOC-CTI.01 as "unpublished and not accessible". F03 records it as the blocking owner of BR-F03-06. This session's workspace started empty. So the implementation was built here on the published MEC04.02 base.

Completed work was not restarted. Every qualified upstream component is reused unchanged: Engine H, B02, C01 JCS, the product audit, permissions and error taxonomy, the MEC05 conventions, and the P04.02.02 genuine laboratory evidence.

## 2. What was built

| Area | Module (`product/src/veritrace_soc/`) | Canonical scope |
|---|---|---|
| Validated models, severity/uncertainty, evidence references | `model.py`, `common.py` | ENT-EVENT/ALERT/INCIDENT attributes, IF exact-version references |
| Event normalization, source and asset attribution, intake, query | `events.py`, `observables.py` | M13, CAP-13-01, US-M13-001 |
| Configurable deterministic rules, lifecycle, detections, window correlation | `rules.py`, `detection.py` | M13, CAP-13-02, US-M13-002 |
| Alert correlation and deduplication, SM-08 lifecycle | `alerts.py` | M14, CAP-14-01, US-M14-001 |
| Incidents (SM-09), findings, decisions, request-only handoff | `incidents.py` | M15, CAP-15-01/02, US-M15-001/002 |
| Engine H boundary: delayed, missing, reordered, duplicated, conflicting and unavailable observations | `missing.py` | M14, CAP-14-02/03, US-M14-002..004, SM-06 |
| Strict STIX 2.1 admission and a pattern subset | `stix.py` | M16/M17, STIX 2.1 |
| Private versioned CTI (SM-10), quality factors | `cti.py` | M16, CAP-16-01/02, US-M16-001/002 |
| Event-to-intelligence correlation | `matching.py` | M16, CAP-16-03, US-M16-003 |
| BCBCTI intents, status, manifest, binding, artifacts, read-only transport | `bcbcti.py`, `replay.py` | M17, CAP-17-01..03, US-M17-001..004, SM-11 |
| Authorization from the canonical matrix | `authz.py` | SC-03, 37 operations |
| Audit with the product's hash formula | `audit.py` | ENT-AUDIT, SC-11 |
| Repository port and reference store, outbox | `store.py` | SM-14, SC-04/05 |
| F03 projections | `projections.py` | BR-F03-06, DASH-05/06/07 |
| Reference composition | `service.py` | wiring and outbox intents |

The source inventory, with line counts and hashes, is in `evidence/SOURCE_INVENTORY.json`. Vendored, byte-identical: `veritrace_c02/{__init__,common,gaps}.py` (Engine H), the `veritrace_b02` subset and the upstream Engine H test helpers and oracle (`SOC_CTI_PROVENANCE.md`, `evidence/VENDOR_IDENTITY.json`). No shared product file (`api.py`, `permissions.py`, migrations, existing tests) was changed.

### Entities kept distinct

| Entity | What it is | What it never becomes |
|---|---|---|
| Event (revision) | a source claim normalized by an exact profile version | evidence of truth |
| Detection | one rule evaluation with exact inputs: MATCHED, MISSING_FIELDS or INDETERMINATE | an alert (`not_an_alert`) |
| Alert | a deduplicated, human-triaged unit (SM-08) | a confirmed incident (`not_a_confirmed_incident`) |
| Intelligence match | exact event revision × exact CTI version × observable, with a classification | proof of compromise (`not_proof_of_compromise`) or an alert; it may raise a CONTEXT detection |
| Incident | a human-governed case (SM-09) with attributable findings and decisions | a forensic examination (MEC05) or an evidence release |
| Gap | an Engine H SM-06 record | "missing", except CONFIRMED_OBSERVABLE |

## 3. P25–P28 criterion mapping

The full mapping, with 104 test identifiers (all verified to exist), is in `SOC_CTI_ACCEPTANCE_MATRIX.json`.

| Phase | Story | Status | Main limit |
|---|---|---|---|
| P25 | US-M13-001 query, coverage, clocks | IMPLEMENTED_LIBRARY_QUALIFIED | route not wired; in-memory scan (indexed schema specified) |
| P25 | US-M13-001 model, attribution, intake | IMPLEMENTED_LIBRARY_QUALIFIED | M04 alias history not integrated (profile snapshot) |
| P25 | US-M13-002 rules (two rows) | IMPLEMENTED_LIBRARY_QUALIFIED | rule DSL is a laboratory contract (IF-18/IR-26 open) |
| P25 | US-M14-001 alerts | IMPLEMENTED_LIBRARY_QUALIFIED | — |
| P25 | US-M15-001 incidents | IMPLEMENTED_LIBRARY_QUALIFIED | routes not wired |
| P25 | US-M15-002 findings, handoff | IMPLEMENTED_LIBRARY_QUALIFIED | custody execution belongs to MEC05 |
| P25 | severity, uncertainty, audit, tenancy, authorization, concurrency | IMPLEMENTED_LIBRARY_QUALIFIED | DB audit path (ProductAudit) not exercised |
| P26 | US-M14-002 pending holes and late arrival | IMPLEMENTED_LIBRARY_QUALIFIED | Engine H state in memory |
| P26 | US-M14-003 confirm and reopen only observable gaps | IMPLEMENTED_LIBRARY_QUALIFIED | PD-03/PD-08 and OD-H-1..9 open |
| P26 | US-M14-004 timing/volume/cross-source signals | **PARTIAL** | statistical mechanisms B–D not implemented (PD-08) |
| P27 | US-M16-001 STIX admission and versioned CTI | IMPLEMENTED_LIBRARY_QUALIFIED | pattern matching covers an equality subset |
| P27 | US-M16-002 quality factors | IMPLEMENTED_LIBRARY_QUALIFIED | reliability is adjudicated input; EXP-09 not run |
| P27 | US-M16-003 correlation | IMPLEMENTED_LIBRARY_QUALIFIED | — |
| P28 | US-M17-001 submission | **INTENT_ONLY_BY_AUTHORIZATION** | no genuine submission exists |
| P28 | US-M17-001 duplicate, conflict, older | IMPLEMENTED_LIBRARY_QUALIFIED | unknown upstream digest → BLOCKED |
| P28 | US-M17-002 status polling | IMPLEMENTED_REPLAY_QUALIFIED | recorded genuine exchanges and a live loopback server, not the live lab |
| P28 | US-M17-003 manifest and binding | **PARTIAL** | no Registry or chain verification (M12/M22) → INDETERMINATE, never VERIFIED |
| P28 | US-M17-004 private access and revocation | **PARTIAL** | upstream BCBCTI authentication and tenancy still gated |

## 4. Qualification results (actual runs, this session)

Environment: Linux x86_64, Python 3.13.18 (3.12 not available here), PostgreSQL 16.15 in an isolated loopback laboratory cluster (`/var/tmp/veritrace-lab`). There was no package network, so Hypothesis could not be installed.

| Suite | Result | Evidence |
|---|---|---|
| SOC-CTI.01 suite (`product/tests/soc`) | **352 passed**, 0 failed, 0 skipped | `evidence/SOC_CTI_TESTS.junit.xml` |
| — Engine H upstream (53) and seeded property/oracle ports (14) | 67 passed | same |
| — unit and lifecycle (P25–P28 files) | 202 passed, including all 19 invalid SM-08 and 38 invalid SM-09 transitions, checked against literal transcriptions of the specification | same |
| — property (seeded: 3VL soundness, digest invariance, paging, dedup permutation, normalization, status consistency) and unknown-input fuzzing (4×400 random inputs per parser) | 54 passed | same |
| — tenant isolation, authorization matrix, concurrency (16–40 threads), projections | 28 passed | same |
| — bounded performance (quarter scale) | 1 passed | same |
| Full product regression on the candidate branch | **667 passed** (315 pre-existing + 352 new), 0 skipped | `evidence/FULL_PRODUCT_REGRESSION.junit.xml` |
| Pre-existing suite without SOC-CTI.01 (same cluster) | 315 passed | baseline comparison |
| Integrated merge: MEC05 + F02 + F03 + F04 branch + F04-INT-01 patch (except its known api.py hunk) | merges clean; **968 passed, 1 skipped** (F02 module skip "Engine I not available", pre-existing) | `evidence/MERGE_COMPATIBILITY.json` |
| Targeted mutation (34 mutants on safety- and semantics-critical lines) | **33 killed**, 1 survived as equivalent (M16: unreachable tenant filter, justified) | `evidence/MUTATION.json` |
| Schema requirements on PostgreSQL 16.15 over 0001–0005 and over MEC05 0001–0006 | **20/20 and 20/20** constraint, RLS and privilege checks; 30 tables, all FORCE RLS; migration ledger unchanged | `evidence/SCHEMA_QUALIFICATION.json` |
| Secret and licence scan of all new files | 0 findings; standard library only; one MPL-2.0 data file with its notice | `evidence/SECRET_LICENCE_SCAN.json` |

### Bounded performance (scale 1.0, reference in-memory implementation; regression guards, not SLAs)

| Measurement | n | p50 | p95 | bound (p95) |
|---|---|---|---|---|
| Full ingest pipeline: normalize → Engine H → 3 rules → dedup alerts → CTI match | 2,000 events | 2.33 ms | 3.31 ms | 50 ms |
| STIX admission | 1,000 objects | 0.08 ms | 0.12 ms | 5 ms |
| CTI index lookup (1,000 active indicators) | 20,000 | 1 µs | 1 µs | 0.5 ms |
| Event query, 30-minute window, filter, page 50 (O(n) scan) | 50 | 3.5 ms | 5.8 ms | 250 ms |
| Engine H observe (1 % drops, 5 % swaps) | 19,791 | 0.07 ms | 0.13 ms | 2 ms |
| Engine H evaluate (208 transitions) | 1 | — | 2.6 ms total | 5 s |
| BCBCTI status classification (50 items) | 5,000 | 0.13 ms | 0.20 ms | 2 ms |

Outputs: 2,000 events, 2,221 detections, 138 alerts and 200 intelligence matches (`evidence/PERFORMANCE.json`).

### Defects found and fixed during qualification

1. Rule `in` comparisons did not case-fold the observed value (`test_three_valued_evaluation`).
2. A non-string STIX `type` crashed admission with `TypeError` (found by fuzzing).
3. The C01 strict parser returns every JSON number as a double, which broke integer fields (STIX `confidence`, TAXII counts, sequence numbers). Now parsed at the C01 boundary and re-read with integers kept (`strict_json`).
4. Concurrent writers got the state error before the stale-revision error. The revision is now checked first, so a stale writer always re-reads.
5. Adjudicating a gap that was already closed raised `KeyError`. It is now `STATE_NOT_READY`.
6. The integrated merge exposed test module-name collisions with MEC05 (`helpers`, `oracles`). Fixed by explicit registration. The vendored files are unchanged.

## 5. Engine H (P26): boundary and limits

* Engine H (`veritrace_c02.gaps`, C02@abc5b7a) alone decides SM-06. The boundary adds tenant enforcement, authorization, audit and the SOC classification. A table maps every `Arrival` (18) and every `GapState` (6), and a test checks that the table is complete.
* Missing evidence means CONFIRMED_OBSERVABLE only: an authenticated contiguous epoch, a qualified clock, authenticated heartbeats covering the whole grace window, and the grace deadline passed. When there is no heartbeat contract or no heartbeat, the gap becomes UNKNOWN/HEALTH_UNKNOWN. Collector silence becomes UNKNOWN/COLLECTOR_SILENT. A heartbeat never creates a gap.
* Tail loss after the last observed or trusted boundary, and records a source never generated, cannot be detected. The confirmed-gap signal says so.
* Open decisions are not frozen. PD-03 (heartbeat cadence, clock qualification), PD-08 (grace estimator, W_min/W_max) and OD-H-1..9 stay explicit inputs. The checkpoint signature encoding (C01-07) is unresolved, so trusted checkpoints are not used here.
* The engine is in-process and in memory. The `vt.soc_stream/epoch/observation/gap/heartbeat` schema is specified; production must rebuild or persist the engine state (IR-SOC-ME-04).
* Not implemented: CAP-14-03 mechanisms B–D (statistical timing, volume and cross-source cohorts). EXP-05 was not executed.

## 6. BCBCTI (P28): what was read, what holds, and limits

Read: the pinned contract (`compellio/bcbcti@0670c345`, CTI01–CTI08) and the genuine P04.02.02 laboratory exchanges (332 recorded, 3 Dec 2026). The replay transport refuses any recorded body whose SHA-256 does not match (`test_tampered_recording_refused`). All 12 recorded content-addressed artifacts verify byte-exact.

Genuine upstream behaviour that is now handled locally, never trusted:

| Observed in the genuine lab | SOC-CTI.01 handling |
|---|---|
| Accepted N04 (no `pattern`), N05 (non-UUID id), N07 (id/type mismatch), N08 (unknown type) | refused by local admission; also refused by DB CHECKs (S09, S10) |
| Accepted same-version conflicting content (C) | local CONFLICT; quarantined beside the original; target-collection intent CONFLICT |
| Accepted an older version, later selected as current (D) | local activation refused (OLDER_THAN_CURRENT); intent OLDER_VERSION |
| `duplicate object` failures | REJECTED/DUPLICATE_OBJECT_UPSTREAM, never success |
| 202 with `pending` status | STATUS_PENDING; success only means MANIFEST_PENDING |
| Malformed status id → 404 with empty body; well-formed unknown id → 500 | UNAVAILABLE and INDETERMINATE respectively; polling stops; no resend |
| Manifest `more: true` with `next: null`; next page repeats the first | INDETERMINATE (PAGINATION_DEFECT_NO_PROGRESS); a missing item is then INDETERMINATE, never MISSING |
| Version, `match[...]` and filter endpoints return 500 | not used for decisions |

Limits:

* No submission was performed and no write path exists. Approval records the decision and ends BLOCKED `GENUINE_WRITE_NOT_AUTHORIZED`. `dispatch` always refuses. The DB requirement also forbids submission states while `external_writes = 0`.
* A binding is never VERIFIED. A manifest entry, with TAR id, version and receipt cross-checked against the status receipt, stays INDETERMINATE until M12/M22 verify the Registry TAR and chain commitment.
* Qualification used the recorded genuine exchanges and a live loopback HTTP server. The live genuine laboratory was not reachable from this workspace.
* The upstream has no authentication or tenant enforcement in the pinned build. Audience grants are enforced locally, and the upstream stays on a private network (US-M17-004 PARTIAL).
* The live transport refuses non-loopback targets and redirects. No external system was scanned or contacted.

## 7. Integration requirements

Owners and full detail are in `SOC_CTI_INTEGRATION_CONTRACTS.md`, `SOC_CTI_SCHEMA_REQUIREMENTS.sql` and `SOC_CTI_FRONTEND_PROJECTIONS.md`.

1. **Master Engineering.** Number and apply the schema after the integrated sequence (0007+, never 0006). Append the 37 operations to `permissions.OPERATIONS`. Wire the routes in contracts §4 and the worker handlers for the 7 outbox kinds. Use `ProductAudit` in-transaction. Replace `MemoryRepository` with a PostgreSQL repository that meets the §2 contract, and persist the Engine H state.
2. **MEC05.** Incidents reference examinations, findings, custody actions and provenance nodes by exact id and version. Handoff approval only enqueues `INCIDENT_HANDOFF_REQUEST` for `custody.request`. A `reports` edge into Engine G waits on OD-G-1.
3. **F01.** Re-vendor Engine H byte-identical if F01 republishes it. PD-03/PD-08 and OD-H-1..9 decide the grace and heartbeat inputs.
4. **F02.** AI output enters CTI only as REPORTED_CONTEXT or INFERRED_RELATIONSHIP and never activates without a human reviewer. The B02 blobs are identical on both branches.
5. **F03.** Consume `veritrace.soc-cti.view/v1`. DASH-05/06/07 leave BACKEND_UNAVAILABLE only after the routes exist.
6. **F04.** The TAXII media type is needed on the CTI receive route. Pass explicit `json_body` limits (1 MiB envelopes, 96 KiB ingest). Production PostgreSQL ≥ 16.16; the lab qualification ran on 16.15.
7. **Genuine evidence still required for P28 release.** Authorized genuine submission through M12 write admission, per-item status on the live lab, manifest and TAR/chain binding verification by M12/M22, and an upstream authentication/tenancy decision.

## 8. External effects

None. Network use this session: GitHub through the session's git proxy (clone, fetch, publication push) and a loopback test HTTP server on `127.0.0.1`. No BCBCTI, Registry or chain endpoint was contacted, and no STIX object was submitted. The laboratory PostgreSQL cluster is project-scoped under `/var/tmp/veritrace-lab` with the disposable databases `veritrace_test` and `veritrace_upgrade`.
