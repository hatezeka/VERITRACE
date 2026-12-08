# MEC05.PUBLICATION report

**Scope.** This report covers publication qualification and non-force publication of MEC05 (P19 digital forensics, P20 evidence provenance graph, P21 chain of custody) to its dedicated branch only. It is an isolated laboratory engineering candidate: synthetic evidence, a labelled TEST DOUBLE upstream, and real PostgreSQL 16.15. It does not grant formal acceptance or production readiness, and it makes no legal admissibility or forensic certification claim.

## 1. Identities

| Item | Value |
|---|---|
| Published branch | `feature/veritrace-mec05-forensics-provenance-custody`. It did not exist on the remote before this publication (`git ls-remote`). |
| Original baseline | `b70c1af0ba56bfada13df6faade7bfa9e3a850ef` (MEC04.02); product tree `dfb7b9c4973a6e4ac2344c5374614d3c76848a21` |
| MEC05 tested product tree | `9ba1ee172b1405f975c217be442cab2cd34c6e8a` (snapshot tree `acec6a35…`) |
| MEC05 final candidate product tree | `c24fdda463c5ac03c9718135a2768593ec560b78`. Compared with `9ba1ee17`, only `docs/ENTITY_COVERAGE.md` differs (`git diff --stat`: 1 file, 18 lines). |
| Publication-qualified candidate | Commit `8b6b5c1a954a167aba0dce967a119eb0f5e4fccf`, tree `083d354233cb3c02d32b20df60882772649e16c4`, product tree **`8e0b1d30f4c337f2517955dfb2d3954c28a2ac37`**. The full regression in §6 ran on this exact commit from a clean clone. |
| Publication commit | The child of `8b6b5c1` that adds this report. It changes no file under `product/`. Its SHA is reported in the final publication fields and in `MEC05_MASTER_INTEGRATION_HANDOFF.md` §1 verification. The published product tree must equal `8e0b1d30…`. |
| Migration 0006 SHA-256 | **`b0dc5e0a44f5d557ef55911994a6fea872ad29670629a065069a40ab088d3360`**. The tested tree `9ba1ee17` had `88de1944…110109f`. The change is DR-09: one append-only trigger. |
| Migrations 0001–0005 | Byte-identical to `b70c1af`: `8e049118…`, `0e4e89b8…`, `d4a56ee5…`, `ab04bec1…`, `57f5aa1c…`. The hashes are pinned in `test_mec05_database.py`. |

### Commits on the branch (base `b70c1af`)

1. `586937b` — Engine G vendored byte-identical, with its 86 upstream tests.
2. `5f7c3fe` — MEC05 implementation: migration, services, API, console, verifier, corrections, tests and scripts.
3. `8b6b5c1` — MEC05 reports, evidence, integration handoff and developer decision register.
4. Publication commit — the publication report, regression results, integration matrix, master handoff, publication evidence and progress entries.

### Changes between the MEC05 final candidate (`c24fdda4`) and the published product tree (`8e0b1d30`)

7 files, +255 / −6:

- `docs/ENTITY_COVERAGE.md`: DR-08 entity correction.
- `scripts/mec05_db_qualification.py`: new database qualification tool.
- `src/veritrace/custody.py`: `assurance.record_signature: UNSIGNED (PD-04)`.
- `migrations/0006…sql`: `forensic_status_event_append_only` trigger (DR-09).
- `tests/test_mec05_database.py`: every MEC05 table must have a guard trigger.
- `tests/ui/console_walkthrough.mjs`: the custody check also requires `UNSIGNED`.
- `web/app.js`: "Record signature" row and "Pending independent review" notice.

### Changed-file inventory (`b70c1af..8b6b5c1`)

132 files, +19,285 / −58. Compared with the MEC05 report (130 files, +18,882 / −58), it adds `MEC05_DEVELOPER_DECISION_REGISTER.md` and `mec05_db_qualification.py`.

| Class | Files | + / − |
|---|---|---|
| Source (`product/src`, `web`, `scripts`) | 22 | +5,418 / −23 |
| Tests (`product/tests`) | 15 | +2,633 / −26 |
| Documentation (`docs/reports`, `docs/handoff`, `docs/progress`, `product/docs`) | 16 | +2,101 / −9 |
| Evidence (`docs/evidence/MEC05`) | 79 | +9,133 / −0 |

The publication commit adds documentation and `docs/evidence/MEC05_PUBLICATION`. It changes nothing in source or tests.

## 2. Preserved MEC05 corrections

- **Self-approval audit preservation.** `packages.approve` commits the SELF_APPROVAL denial in its own transaction after rollback (`test_package_self_approval_denial_is_durably_audited`).
- **ACTIVE signing-key enforcement.** `Keyring.require_registered` refuses before MANIFEST and CHECKPOINT sealing and PACKAGE signing if the key is unknown, RETIRED, REVOKED, registered for another purpose, or has a different public key. Evidence: 5 decision-table cases plus 2 integration tests.

## 3. Developer decisions, open decisions and canonical conflicts

The full append-only record is `MEC05_DEVELOPER_DECISION_REGISTER.md`. It takes the mapping from the actual OD records, not from summaries.

| Directive § | OD record | Disposition |
|---|---|---|
| 4.1 Action types | OD-MEC05-02 | Conditionally accepted (laboratory) |
| 4.2 Proposal authority | OD-MEC05-03 (proposal) | Conditionally accepted. **CC-2:** no canonical ESTABLISH or exceptional-recovery authority (open, not invented) |
| 4.3 Recipient recording | OD-MEC05-03 (recording) | Conditionally accepted. **CC-1:** SM-07 "Worker" vs US-M11-001 "named executor". **CC-3:** recording ≠ receipt attestation |
| 4.4 Independent approval | canonical SM-07 (not an OD) | Preserved; self-approval refused and audited |
| 4.5 CLOSE terminal | OD-MEC05-03 | Conditionally accepted; reopening needs separate policy |
| 4.5 Corrections | OD-MEC05-04 | Conditionally accepted; the original record is kept |
| 4.6 Re-execution | OD-MEC05-01 | Conditionally accepted; new versioned run, history append-only |
| 4.7 10,000-node bound | OD-MEC05-06 | Conditionally accepted as a provisional bound. **OD-G-5 remains open.** |
| 4.7 Per-tenant serialization | OD-MEC05-07 | Conditionally accepted. One lock per tenant; no enterprise scalability claim |
| — | OD-MEC05-05 (approval validity) | **OPEN**, not addressed |

Notes:

- **Record defect.** OD-MEC05-06 had no standalone record. Its identity was taken from the handoff's naming of OD-MEC05-07, and DR-11 now records it explicitly.
- **OD-G-1 to OD-G-6:** OPEN (F01 governance).
- **CC-4:** "examination as P19 case" is corrected to "examination (ENT-FORENSIC) in its own scoped case-evidence context". Case management (ENT-INCIDENT, M15/P25) is not implemented.

## 4. Blockers kept visible

- **PD-02 — retention and controlled disclosures: OPEN.**
  - CAP-11-02 and US-M11-002 receipt attestation stay BLOCKED and fail closed. Timelines show `receipt_attestation: BLOCKED (PD-02)`.
  - A decision proposal (alternatives A–D, security implications, actors, attestation evidence, trust assumptions, remaining obligations) is in register §5.
  - Nothing is attested, approved institutionally, or legally recognised.
- **PD-04 — local signature and verifier trust distribution: OPEN, not complete.** Not provided:
  - key custody;
  - validity periods;
  - trusted signing time (none is invented);
  - rotation;
  - revocation (vt.keyref has only SELECT and INSERT policies; confirmed in `13_db_qualification.json`);
  - historical key verification;
  - purpose binding beyond the string;
  - tenant binding (keys are platform-scoped and have no tenant column);
  - encryption-key management.

  Custody records are **UNSIGNED**. The console shows this, and `custody-check` stays at INCONCLUSIVE (exit 2).
- **Unchanged blockers:**
  - EXP-07, BB-09, BB-12, P36 and P38 remain open;
  - F04-DEP-01: PostgreSQL 16.15 is affected by CVE-2026-120154 (reported by the published F04 branch). The laboratory still runs 16.15.

## 5. Qualification of the published candidate

### Forensic case semantics: PARTIAL

- An examination is ENT-FORENSIC, with lifecycle PROPOSED, RUNNING, PAUSED, COMPLETED, FAILED, REVIEWED.
- Assignment is the "assigned investigator" boundary.
- The console separates exact evidence (digest fixed at association), runs, tool observations, examiner findings (assertions with uncertainty), derived artifacts and lifecycle history.
- ENT-INCIDENT records do not exist, and P25/M15 integration is pending.
- A COMPLETED or FAILED examination is labelled "Pending independent review".

### Database (real PostgreSQL 16.15, `13_db_qualification.json` and `test_mec05_database.py`)

- **Install and upgrade.**
  - Clean install applies [1..6]; reapplying applies [].
  - Upgrading from MEC04.02 applies [6] with the tenant row preserved and the historical ledger rows unchanged.
  - The schema fingerprint of the upgrade equals the clean install.
  - A tampered ledger row is detected as drift.
- **Row-level security.** All 16 tables have RLS enabled and FORCED, with a `current_tenant()` policy and WITH CHECK.
- **Runtime role.**
  - SELECT and INSERT only; no DELETE, TRUNCATE, REFERENCES or TRIGGER privilege.
  - Column UPDATE only on forensic_examination(status, revision), forensic_assignment(revoked_by, revoked_at), custody_action (6 columns) and custody_chain (6 columns).
  - No PUBLIC grants.
  - Not superuser, does not bypass RLS, cannot create roles or databases.
- **Foreign keys.** 42, all tenant-bound (composite or to vt.tenant).
- **Guard triggers.**
  - Every MEC05 table has one: 12 append-only, examination lifecycle, assignment, SM-07 `custody_action_guard`, and `custody_chain_guard`.
  - Guard functions are not executable by PUBLIC and are not SECURITY DEFINER.
- **Behaviour under test** (test names in the junit evidence):
  - delete is restricted;
  - immutable columns are rejected (42501);
  - SM-07 transitions and the custody head are enforced (23514, 40001);
  - a second recorded successor is rejected (23505);
  - cross-tenant FK and RLS writes are rejected (23503, 42501).
- **Findings.**
  - DR-09: a missing status-event trigger; now corrected.
  - DR-10: actor columns without FKs, following the 0001 convention.

### Entities: 26 of 52 implemented or partial

- **20 implemented and 6 partial** (DR-08 correction of 22/4). MEC05 adds 7 entities realised by 16 tables:
  - ENT-FORENSIC, ENT-PROV_EDGE, ENT-CONFLICT and ENT-CUSTODY are implemented;
  - ENT-APPROVAL, ENT-DERIVED and ENT-PROV_NODE are partial.
- Tables are not counted as entities.

### Engine G

- **Byte identity.** `__init__.py`, `common.py` and `graph.py`, the 86 upstream tests and the graph oracle are byte-identical to `research/veritrace-mathematics@abc5b7a4b4e5594502e04742524b4d075ae79ffb` (5/5 blob ids; `14_engine_g_byte_identity.txt`).
- **Licensing and provenance.** The code is first-party, from the same repository and owner. It is not third-party code, carries no separate licence notice, and is not GPL bytecode.
- **Repository licence.** The repository has no root LICENSE file. This is recorded, not changed.
- **Tests.**
  - 86/86 upstream tests pass.
  - 3 randomized differential sequences (seeds 1–3; 40 `derived_from` proposals over 9 nodes each) match the independent oracle. This is a limited scope and **not** an exhaustive equivalence claim.
- **Product behaviour.**
  - Tenant-scoped (RLS plus the per-tenant lock).
  - Typed endpoint rules (OD-G-1).
  - Intervals compared by `definitely_before`; append-only.
  - Unavailable content is reported as PARTIAL or UNRESOLVED.
  - Deterministic traversal order.
  - Bounded: projection depth 64, nodes 5,000, fan-out 500.
  - Cycle check: 10,000 nodes, fail-closed.
  - Only canonical acyclic edge types are checked for cycles; `correlates_with` may cycle.
  - Concurrency is serialized per tenant.
  - Mutants G1–G4 are killed.

### Independent custody verification

- `custody-check` keeps its 9 falsification tests (`test_each_falsification_is_detected`).
- It also detects a substituted original and refuses an unknown schema.
- Its best outcome is INCONCLUSIVE because authenticity is INDETERMINATE.
- Package trust semantics are not extended, and P24 integration stays separate.

### API and console

- 30 routes (`mec05.v1`) and 11 operation mappings, verified by import.
- Validation (8 invalid-request cases).
- Tenant scope, with 404 for foreign or unknown items.
- Idempotency: replay, conflicting reuse, and concurrent same-action recording.
- Optimistic concurrency: stale predecessor 409, one successor.
- Pagination bound: audit limit ≤ 200 with a cursor.
- Consistent authentication and authorization failures: 401, 403, and 404 when resource-scoped.
- Audit of denials in separate transactions.
- Truthful projections: PARTIAL truncation, assertions labelled.
- **Console labels distinguish:**
  - implemented laboratory functionality (banner);
  - pending review;
  - disputed custody (DISPUTED badge and conflicts);
  - missing evidence (MISSING or UNAVAILABLE observation outcomes);
  - unsigned custody records;
  - INCONCLUSIVE verification;
  - simulated versus genuine commitments.
- The F03 handoff is in `MEC05_MASTER_INTEGRATION_HANDOFF.md` §5.

## 6. Regression on the exact candidate (`8b6b5c1`, clean clone)

| Gate | Command (from `product/`) | Result | Exit |
|---|---|---|---|
| pytest | `PYTHONPATH=src python3 -m pytest -q tests` | **502/502** (315 baseline + 86 Engine G + 101 MEC05) | 0 |
| lab-up | `scripts/lab-up.sh fresh --double` | migrations [1..6] | 0 |
| E2E | `scripts/e2e_workflow.py … --registry-control http://127.0.0.1:26061` | 42/42 | 0 |
| UI | `node tests/ui/console_walkthrough.mjs …` | 26/26 | 0 |
| Recovery | `scripts/recovery_demo.py …` | 14/14 | 0 |
| Genuine guard | `scripts/e2e_workflow.py --require-genuine …` | refused | 3 (expected) |
| Audit | `python3 -m veritrace audit verify --tenant lab-alpha` | valid (107) | 0 |
| Keccak | `scripts/keccak_qualification.py` | 92/92 | 0 |
| Negatives | `negative_case_mapping.py 01_pytest_junit.xml` | 23/23 (35 tests) | — |
| Single-TAR | `VERITRACE_BATCH_ANCHORING=false scripts/lab-up.sh fresh --double; scripts/e2e_workflow.py …` | 35/35, 1 TAR POST | 0 |
| MEC05 workflow | `scripts/mec05_workflow.py … --registry-control …` | 28/28, M22 zero writes | 0 |
| Mutation | inside pytest | 10/10 killed | — |
| Performance | `scripts/mec05_performance.py` | 10 workloads, 0 failures | 0 |
| DB qualification | `scripts/mec05_db_qualification.py` | PASS | 0 |

Notes on the regression:

- **Auxiliary inventories** (E2E, UI, recovery, single-TAR, Keccak, negatives, workflow, mutation) overlap with or sit outside the 502 and are not added to it.
- **Test adjustments.** Five were reviewed: the three MEC05 adjustments preserve their assertions, and two publication changes strengthen checks. See `MEC05_PUBLICATION_REGRESSION_RESULTS.json`.
- **Performance** is not an SLA. MEC05 figures are preserved; publication p50 values (ms) on a 2 vCPU host at 2.30 GHz:
  - W1 360.6, W2 10.3, W3 9.6, W4 4.8, W4b 132.0;
  - W5 83.3 (PARTIAL, 65 nodes), W6 5.9, W7 72.0, W8 4.9, W9 19.7.
- **Concurrency (W7):** RECORDED 5, CONFLICT 35, ERROR 0, giving exactly one successor per round.
- **Replay, rollback and conflict** behaviour is verified by the custody tests listed in the regression JSON.

## 7. Acceptance (unchanged; no new PASS)

| | Counts |
|---|---|
| Canonical scenarios | 25 PASS / 1 PARTIAL / 4 BLOCKED / 0 FAIL, of 30 |
| All items | 29 PASS / 2 PARTIAL / 5 BLOCKED / 2 NOT_VERIFIED / 0 FAIL, of 38 |
| P19 / P20 / P21 | NOT_ACCEPTED / NOT_ACCEPTED / NOT_ACCEPTED |

Changes in this phase are recorded append-only (DR-01 to DR-11) and none changes an acceptance status.

## 8. Security review

- **Secret scan.** All 132 committed paths and all 81 evidence files were checked against the laboratory database passwords, the 16 principal passwords and the three Ed25519 signing-key files (hex and base64): **0 matches**. Pattern scan for private-key blocks and cloud or API tokens: 0.
- **Excluded from the repository.** `secrets.env`, `credentials.json`, `app.env` and the key files. Verification packages (zip) are excluded and hashed.
- **Licences.**
  - Engine G is first-party.
  - Existing third-party vectors keep their LICENSE files.
  - MEC05 adds no new dependency.
  - No GPL bytecode is vendored.
- **Evidence manifests.**
  - `docs/evidence/MEC05/SHA256SUMS` (tested tree).
  - `docs/evidence/MEC05_PUBLICATION/SHA256SUMS`: 82 entries, SHA-256 `a1637aeca970e9ef01e1a31da9a7a2db6ff4e8dce7b24b8c5d8fd1e65d3348e7`.
  - `docs/reports/MEC05_PUBLICATION_SHA256SUMS` (deliverables).
- **Genuine external writes: 0.** No TAR, STIX submission, chain transaction or contract deployment was made. Genuine upstream, calibration and workflow state were not touched, and the Windows block-29 stores were not accessed. MEC05 has **not** passed genuine Compellio qualification. CODEX.LOCAL.GENUINE.04 verified the earlier genuine workflow, and both authorized genuine TARs are consumed.

## 9. Concurrent integration

See `MEC05_CONCURRENT_INTEGRATION_MATRIX.json`.

- **Published:**
  - F04 (`feature/veritrace-security-hardening@8dd8114`): its patch conflicts in `api.py` and requires `ForensicService._read_original` to use the hardened vault opener.
  - F01 (`abc5b7a`): Engine G source.
  - F02 (`ml`/`nlp`/`llm`): no overlap.
  - Frontend Package A (`25e2f4cb`): the React base for F03; no F03 record is published.
- **Unpublished and not accessible:** MEC04.03, SOC-CTI.01, MEC06.

## 10. Protected branches

Checked by `git ls-remote` before and after the push:

- main and v0-foundation remain at `28968c9e`;
- hopeful-ramanujan remains at `b70c1af0`;
- frontend, research, F04 and the validation branches are unchanged.

There was no merge, no pull request and no force push.
