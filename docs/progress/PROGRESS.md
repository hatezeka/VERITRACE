# Foundation progress

| Phase | Recorded state |
|---|---|
| P00.00 | Audit complete, 14/15 acceptance criteria passed. Environment NOT_READY and gate NOT_PASSED. |
| P00.01 | Partial remediation, 19 PASS and one BLOCKED. Git initialized, isolation documented, sources verified. Readiness NOT_READY. |
| P00.02 | Partial remediation, Python 3.12.16 and pip 26.3 verified inside the project environment. Documentation READY, application development CONDITIONALLY_READY, Docker deployment NOT_READY. Engine blocked, Compose and WSL partial. Gate NOT_PASSED. |
| P01.00 | Developer authorized source analysis and requirements engineering independently of deployment readiness. See the phase report for validation and gate status. |
| P02.00 | Source research recorded. Contract and deployment gates remain open. See the [P02.00 report](../reports/P02.00_ENGINEERING_REPORT.md). |

Previous acceptance results remain as reported. P03.00 was authorized as a controlled P02.00 dependency exception. Host capacity and Engine checks blocked startup. The P03.00 gate remains open. [P03.00 report](../reports/P03.00_ENGINEERING_REPORT.md) [Blockers](BLOCKERS.md) · [P01.00 report](../reports/P01.00_ENGINEERING_REPORT.md)

P03.01 revalidated the running Docker and WSL 2 backend and reconciled BCBCTI candidate source. The standalone lab received conditional approval. The RAM condition remained unmet, and no lab started. [P03.01 report](../reports/P03.01_ENGINEERING_REPORT.md)

P03.03 passed the startup capacity gates and started the standalone containers. Anvil runs internally; Registry exits with a dotnet entrypoint I/O error. [P03.03 report](../reports/P03.03_ENGINEERING_REPORT.md)

P03.05 inventoried shared storage and defined independent backup, maintenance and dual-network proxy requirements. Shared maintenance remains approval- and backup-gated. Independent research is eligible for separate authorization. [P03.05 report](../reports/P03.05_ENGINEERING_REPORT.md)

P03.05 read-only closeout recorded. Maintenance is DEFERRED and recovery is BLOCKED. The developer authorized controlled independent progression to P05.00 Scientific Literature Review. P02, P03 and P04 remain open. The complete Master Architecture V3.0 and genuine Compellio Registry, BCBCTI and Asset Explorer integrations remain required. [P03.05 final report](../reports/P03.05_ENGINEERING_REPORT.md)

P05.00 completed independent scientific research deliverables. Phase gate remains NOT_PASSED pending approved detailed Q08 catalogs and later execution assignments. P02, P03 and P04 carry forward and Docker maintenance remains DEFERRED. P06 was not started. [P05 report](../reports/P05.00_ENGINEERING_REPORT.md)

P05.01 formalized the approved catalogs and resolved the three historical P05 documentation partials. The P05 phase gate is PASSED for research design. P02, P03 and P04 retain their existing blockers. P06 awaits separate authorization. [P05.01 closure](../reports/P05.01_ENGINEERING_REPORT.md)

P06.00 recorded competitor evidence and adoption hypotheses. Documentary and commercial evidence gaps remain; P06 phase gate is NOT_PASSED. P07 awaits authorization. [P06 report](../reports/P06.00_ENGINEERING_REPORT.md)
P06.01 closed four of five historical documentary partials. AC-P06-09 remains PARTIAL because authorized recipient authentication of exported forensic history remains unverified. P06 is NOT_PASSED. P07 is CONDITIONALLY_READY for specification after separate authorization. Customer demand, quantitative market size and commercial viability are NOT_VERIFIED. [Reconciliation](../governance/P06.01_MARKET_EVIDENCE_RECONCILIATION.md) · [Engineering report](../reports/P06.01_ENGINEERING_REPORT.md)


P07.00 specified 67 capabilities, 24 module contracts and 25 workflows under the authorized P06 dependency exception. All 34 P07 specification criteria passed. P08 is ready for separately authorized user-story work. P06 remains NOT_PASSED with AC-P06-09 assigned for reassessment by P39. P02/P03/P04 and all genuine integration evidence gates carry forward. [P07 report](../reports/P07.00_ENGINEERING_REPORT.md) · [Product specification](../product/PRODUCT_SPECIFICATION.md)


P08.00 specified 24 epics, 104 stories and 465 planned behavioral scenarios, covering all 67 P07 capabilities and 63 existing requirements. All 36 P08 specification criteria passed. P09 internal specification inputs are READY, external integration readiness is NOT_READY and phase readiness is NOT_READY because its canonical P04 prerequisite remains open. No implementation readiness is asserted. [P08 report](../reports/P08.00_ENGINEERING_REPORT.md) · [Story register](../product/USER_STORY_REGISTER.json)


P03.06B Track A completed the targeted read-only checks on 3 December 2026 CET. The 5 GiB RAM and 30 GiB C: floors failed at 4.8622 GiB and 29.4947 GiB. Recorded the exact non-Docker cache sizes, four stopped containers and their dependency order, and 23,325,573,120 bytes of VHDX source lengths. Anvil remains running privately. The Registry is blocked at exit 255 and P04 remains NOT_READY. [P03.06B report](../reports/P03.06B_ENGINEERING_REPORT.md)


P03.07 selected an authorization-gated A2 Windows-native Registry and Anvil attempt. The single C: host checkpoint passed at 5.9331 GiB available RAM and 36.0260 GiB free SSD. Verified the pinned Compellio build files and official tool metadata and recorded native execution and integrated intake requirements. No runtime was started. P03 is NOT_PASSED and P04 is NOT_READY. [P03.07 report](../reports/P03.07_ENGINEERING_REPORT.md)


P03.08 deployed the genuine pinned Registry and Foundry Anvil natively on Windows. Verified the two tool archives, 61 NuGet signatures, locked restore and 66 published artifacts. Exercised a controlled native shutdown and fresh startup. The live API at 127.0.0.1:26060 served OpenAPI, and native Anvil at 127.0.0.1:28545 reported chain ID 31337 at block 0. Read-only Registry-originated RPC remains unverified. P03 stays NOT_PASSED and P04 full integration stays NOT_READY. All 15 Docker container identities and observed states matched. [P03.08 report](../reports/P03.08_ENGINEERING_REPORT.md)


P03.09 brought all four native laboratory services online with the original P03.08 Anvil genesis intact. Authentic BCBCTI served read-only TAXII, and the audited patched Explorer rendered in Edge and forwarded a traced read-only Registry request. P03 remains NOT_PASSED because integrated container and genuine write-path evidence are open. Full P04 remains NOT_READY. All 15 Docker identities and observed states matched. [P03.09 report](../reports/P03.09_ENGINEERING_REPORT.md)

P04.01 executed 15 synthetic native TAR creations and two updates with 17 independently verified transactions. All three primary versions remain retrievable and the genuine Explorer displayed versions 3 and 1. Independent SHA-256 matched all 17 preserved Registry root payloads. RFC 8785 matched two, verifying the official-guide discrepancy. The native chain remains at block 17, all four native processes were preserved and all 15 Docker observations match. Nine external occurrences have native resolution. P02, P03 and full P04 stay open. T01 and later write experiments await separate authority. [P04.01 report](../reports/P04.01_ENGINEERING_REPORT.md)

P04.02 verified one genuine STIX-originated Registry TAR and independently anchored it in native Anvil block 18. T01 failed because the Windows FileSystem provider rejected the manifest filename after terminal TAXII status reported one success. The recorded CTI artifact and on-chain wrapper verified independently. The Explorer rendered generic TAR metadata. The nine native contract resolutions and all P04.01 findings carry forward. BCBCTI-to-Registry connectivity passed AC-P03-27. P02, P03 and full P04 remain open. Further writes and P04.03 are gated. [P04.02 report](../reports/P04.02_ENGINEERING_REPORT.md)

P04.02.01 passed the bounded native BCBCTI correction. The original block-18 receipt was recovered twice with a single local association and zero new chain writes. A distinct fresh T01 passed at block 19. Both TARs, manifests, objects and artifacts were verified after a BCBCTI-only restart. The original official source, historical T01 FAIL, nine JCS failures, existing TARs and Docker workloads were preserved. CTI08.1 has scoped resolution on the patched build. The remaining P04.02 cases await separate authorization. [P04.02.01 report](../reports/P04.02.01_ENGINEERING_REPORT.md)

P04.02.02 verified native STIX/TAR versions 1–3, duplicate suppression, all ten new commitments through block 29 and all twelve CTI artifacts. T02 is PARTIAL. Same-version conflicting content, an older version selected as current, four accepted negative fixtures and TAXII paging, status and filtering defects keep P04.02 functional completion PARTIAL. Ten native contract occurrences remain resolved and nine are open. P02, P03 and P04 stay NOT_PASSED. P04.03 is BLOCKED and W01 remains unexecuted. [P04.02.02 report](../reports/P04.02.02_ENGINEERING_REPORT.md)

P04.03L established an isolated Linux cloud laboratory from the pinned sources: Registry `341ddd7a`, the unpatched BCBCTI `0670c345` and source-built Anvil 1.5.1. It also ran the locked official Registry image by digest. The image is token-resolved IL-equivalent to the pinned source and is a Debug build. The Registry commitment is SHA-256 of the lexical root slice, and the canonicalized routes do not canonicalize; this explains the historical 17/17 and 2/17 split. The experiments found critical upstream integrity defects: silent 201 responses on failed chain updates, version-to-index drift, and loss of acknowledged writes under concurrency. They also found a one-request persistent denial of service and unauthenticated writes. T01 passes on unpatched BCBCTI on Linux, so the historical Windows FAIL was platform-specific. REG01.1 and REG03.1 were resolved on the locked image, giving 12 scoped resolutions and 7 open. P02, P03 and P04 remain NOT_PASSED. Developer decisions D-1 to D-4 are pending. [P04.03L report](../reports/P04.03L_ENGINEERING_REPORT.md) · [Ledger](ENGINEERING_LEDGER.md)

MEC03 (scoped development-order exception, Track A) built the first integrated VERITRACE product in `product/`. It implements authenticated laboratory identity, matrix-derived authorization, PostgreSQL FORCE RLS, exact-byte intake, sealing with engines A/B/D/E/F, a secure Registry gateway applying the P04.03L rules, deterministic signed packages with separation-of-duties approval, an independent verifier CLI, and a console with all 16 DASH sections. Results: 144/144 tests, E2E 29/29, UI 15/15, recovery 14/14. All Registry and chain outcomes come from the **labelled test double**. The genuine Compellio steps of the §18 milestone remain open. No canonical phase status changed. [MEC03 report](../reports/MEC03_ENGINEERING_REPORT.md) · [Exception record](../governance/MEC03_SCOPED_DEVELOPMENT_EXCEPTION.md)

MEC03.PUBLICATION reviewed the MEC03 checkpoint before publication. It found and corrected **PUB-01**: test-double commitments were presented as `VERIFIED` and `CONFIRMED_COMMITMENT` in portable artifacts. The correction is migration 0002 plus a mandatory declared upstream kind, simulated dispositions, and 9 regression tests. Clean-checkout regression: 153/153 tests, E2E 31/31, UI 15/15, recovery 14/14, and the `--require-genuine` guard refusing the double with exit 3. The secret scan of the full publication scope found nothing. The state-machine count is reconciled to 7/15 partial. Genuine Compellio remains unexercised; a Codex Local handoff is prepared. No canonical phase changed. [Publication report](../reports/MEC03_PUBLICATION_REPORT.md) · [Handoff](../handoff/MEC03_CODEX_LOCAL_GENUINE_RUNTIME_HANDOFF.md) · [Substitution register](../governance/MEC03_ARCHITECTURE_SUBSTITUTION_REGISTER.md)

MEC04 binds Registry commitments to chain evidence in the product gateway and the independent verifier.

**What a VERIFIED commitment now requires:**

- a successful receipt;
- exactly one `Updated(0, checksum)` event in the creation transaction;
- the provisioned genesis, runtime and creation code;
- matching Registry receipt routes;
- an explicitly declared laboratory confirmation rule.

**Compatibility and display.** Migration 0003 is forward-only, and package and trust move to v1. Legacy rows
and v0 packages are never treated as confirmed. The API and console report eight assurance dimensions
separately and show no green state for simulated, pending or legacy evidence.

**Regression (labelled TEST DOUBLE only):** 208/208 tests, E2E 38/38, UI 20/20, recovery 14/14.

**Engine C/K differential:** 0 mathematical discrepancies, with obligations O1–O6 for F01.

**Status.** Genuine validation is handed to Codex Local, which may proceed with one calibration TAR and one
workflow TAR once the candidate is published. No canonical phase changed, and P22, P23 and P24 are not
accepted. [MEC04 report](../reports/MEC04_ENGINEERING_REPORT.md) · [Contract](../reports/MEC04_VERIFICATION_CONTRACT.md) · [Handoff](../handoff/MEC04_CODEX_LOCAL_HANDOFF.md)

MEC04.PUBLICATION published the MEC04 verification core on `claude/hopeful-ramanujan-wxxgeb`. The tested
product is `70c3303`, product tree `520dd4d2…`.

**Key-trust correction.** Signer trust is now tenant-scoped. The check found that a trust file scoped to
another tenant was accepted before the fix.

**Scope.** The creation-only scope is documented and fails closed for updates.

**Regression** (clean clone, TEST DOUBLE): 217/217 tests, E2E 40/40, UI 20/20, recovery 14/14, single-TAR
E2E 35/35, and the genuine guard refused with exit 3.

**Acceptance:** 11 PASS, 9 PARTIAL, 0 FAIL, 0 BLOCKED, 2 NOT_VERIFIED.

**Still open.** Genuine Compellio validation is pending with Codex Local. No phase status changed.
[Publication report](../reports/MEC04_PUBLICATION_REPORT.md) · [Codex Local handoff](../handoff/MEC04_CODEX_LOCAL_HANDOFF.md) · [F01 handoff](../handoff/MEC04_F01_INTEGRATION_HANDOFF.md)

**MEC04.01** corrected DEF-PUB-01 with forward-only migration 0004. The owner-role administrative lookup
works again; the runtime role and PUBLIC remain denied.

**Key trust and Keccak.** Key trust now fails closed on lifecycle state, purpose, conflicting entries and
time-bounded keys. Validity periods stay blocked on PD-04. Keccak-256 is qualified against 92 independent
vectors, including genuine Anvil-computed values.

**Regression:** 244/244 tests, E2E 40/40, UI 20/20, recovery 14/14, single-TAR 35/35.

**Status.** The genuine workflow is ready for Codex Local (fresh install or in-place upgrade). Genuine
validation is still pending. No phase changed. [MEC04.01 report](../reports/MEC04.01_ENGINEERING_REPORT.md) · [Handoff](../handoff/MEC04.01_CODEX_LOCAL_HANDOFF.md)

**MEC04.02** corrected the genuine Registry representation defect behind CODEX.LOCAL.GENUINE.03.

**Correction.** The gateway and the independent verifier now read both raw routes with
`Accept: text/plain`. They accept only text/plain UTF-8 and compare exact bytes. An unsupported representation
is never INVALID and never VERIFIED.

**Requalification.** Migration 0005 adds a read-only requalification record. The original INVALID is kept,
the record is immutable and tenant-scoped, and requalifying requires the custodian role. Zero redispatch is
enforced.

**Regression:** 315/315 tests (244 baseline), E2E 42/42, UI 20/20, recovery 14/14, single-TAR 35/35.

**Status.** Genuine requalification is still pending with Codex Local; the in-place path was rehearsed on
the TEST DOUBLE. No phase changed. [MEC04.02 report](../reports/MEC04.02_ENGINEERING_REPORT.md) · [Handoff](../handoff/MEC04.02_CODEX_LOCAL_HANDOFF.md)

**MEC05 (local branch `feature/veritrace-mec05-forensics-provenance-custody`, uncommitted)** implemented the P19–P21
product capabilities in the isolated laboratory.

- **Forensics.** Examinations with assigned investigators and independent review, and read-only reproducible runs.
  Tool observations, examiner findings, derived artifacts and timeline revisions are separate records.
- **Provenance.** The provenance graph is persisted on PostgreSQL using the unmodified Package C Engine G.
- **Custody.** SM-07 custody uses a separate approver, a predecessor lock and an integrity gate.
- **Migration 0006.** Adds 7 canonical entities, bringing the total to 26 of 52.

**Regression:** 502/502 tests, E2E 42/42, UI 26/26, recovery 14/14, single-TAR 35/35, MEC05 workflow 28/28, and
10 of 10 mutants killed.

**Status.** P19, P20 and P21 are **not accepted**. US-M11-002 is blocked by PD-02. No commit or push was made.
[MEC05 report](../reports/MEC05_ENGINEERING_REPORT.md) · [Handoff](../handoff/MEC05_INTEGRATION_HANDOFF.md)

**MEC05.PUBLICATION** published MEC05 without force to the dedicated branch
`feature/veritrace-mec05-forensics-provenance-custody`. The qualified commit is `8b6b5c1` (product tree `8e0b1d30`); the base is `b70c1af`.

- **Corrections made during publication.** Each is recorded append-only in the
  [decision register](../reports/MEC05_DEVELOPER_DECISION_REGISTER.md):
  - `forensic_status_event` gets an append-only trigger (DR-09). Migration 0006 is now `b0dc5e0a…3360`.
  - Entities are 26 of 52 = 20 implemented + 6 partial (DR-08).
  - The console now labels unsigned custody records and examinations pending review.
- **Regression on a clean clone of the exact commit:** 502/502, E2E 42/42, UI 26/26, recovery 14/14, single-TAR 35/35,
  MEC05 workflow 28/28, Keccak 92, negatives 23/23, mutation 10/10, DB qualification PASS.
- **Status.** Developer decisions §4.1–4.7 are mapped to OD-MEC05-01..04, 06 and 07 and conditionally accepted.
  OD-MEC05-05 and OD-G-1..6 remain OPEN. No acceptance status changed: P19, P20 and P21 are NOT_ACCEPTED.

[Publication report](../reports/MEC05_PUBLICATION_REPORT.md) · [Master handoff](../handoff/MEC05_MASTER_INTEGRATION_HANDOFF.md)

**COMPETITION.01 (branch `feature/veritrace-competition-finalization`, from `integration/veritrace-total-remediation@a8b2dae`, 9 December 2026 CET)** prepared the Challenge 3 submission candidate.

- Restored the declared F04 `vault_guard` and `inventory` 1.0.0 components that were missing from the integrated tree. The F04 suite passes 44/44 and F05 SC-20 passes.
- Added the guarded genuine competition run and its sanitized record tool (D-05). It was rehearsed on the TEST DOUBLE only; no genuine write was made.
- F05 harness runs on `a8b2dae` and `4999056`: 1,457 sealed cases, 1,436 PASS, 6 FAIL (all BB-03 equivalent manifest renderings, fail-closed), 14 BLOCKED, 1 NOT_VERIFIED. This is an AI evaluation by a session that also edited the branch, not P38.
- Filled the official report template (3 pages) and added reviewer run instructions to the root README.

**Regression:** 557/557 product tests on PostgreSQL 16.15, e2e 42/42 (TEST DOUBLE), F04 44/44. The React console was not rebuilt in this session (no package network); it is unchanged.

**Status.** No phase acceptance changed. D-01, D-03, D-04 and D-05 and decisions AUTH-01, CR-07 and CR-09 are open. [Submission status](../competition/SUBMISSION_STATUS.md) · [F05 runs](../evidence/F05_INTEGRATED_RUN/README.md)

**PHASE-COMPLETION.01 (branch `feature/veritrace-phase-completion`, from the competition branch, 9 December 2026 CET)** closed the remaining cloud-reachable F05 failures and two product gaps.

- P24: the verifier computes H_M = SHA-256(JCS(M)) (CR-07 option a). BB-03 passes.
- P18/P35: laboratory encryption at rest for vault objects (AES-256-GCM, location-bound, `LAB_ONLY_NOT_PD04`), migration 0013. F05 finds no plaintext canary.
- P35/P37: per-caller general API quota (SC-10), laboratory default pending CR-11.
- P25: the SM-09 incident lifecycle is persisted and listable; refused actions are audited durably.

**Regression:** 589/589 with and without vault encryption; e2e 42/42 with encryption; F04 44/44. F05 run `D-phase-8907e45`: 1,457 cases, 1,442 PASS, 0 FAIL, 14 BLOCKED, 1 NOT_VERIFIED (AI evaluator that also edited the branch; not P38).

**Status.** No canonical phase status changed; observed states are proposed in [the phase reconciliation](../architecture/PHASE_STATUS_RECONCILIATION.md). Genuine-service work is in the [Codex Local work order](../handoff/CODEX_LOCAL_PHASE_UNBLOCK_HANDOFF.md).

**Cloud consolidation, 9 December 2026 CET.** The cumulative branch integrates the pinned Cloud P18 and P25–P28 work, the F01 numeric admission correction, migration 0016 for shared login accounting, and the P33 handoff custody controls. Both vault profiles passed the same 647 product cases. The separate reference suite passed 80 cases and all 43 executed defensive F04 cases passed. P01, P05, P07 and P08 retain formal acceptance. [Cloud consolidation evidence](../evidence/CLOUD_CLOSEOUT/README.md)

The follow-up integrates authenticated incident, SOC, CTI and BCBCTI console workflows, hardens concurrent audit appends and CTI projection scope, and extends the shared job repository with durable NLP admission through migration 0017. Public NLP execution and review remain unqualified. [Consolidated qualifications](../evidence/CLOUD_CLOSEOUT/CONSOLIDATED_REGRESSION.json)
