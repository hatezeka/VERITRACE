# Cloud engineering ledger

This ledger records Claude Cloud work under the CODEX.CLOUD.MASTER.ENGINEERING directive. Classifications are COMPLETED, PARTIAL, BLOCKED, NOT_STARTED and NOT_VERIFIED. Source files alone never make a task complete.

## Session 2026-12-07 — branch `claude/hopeful-ramanujan-wxxgeb`

**Baseline verification.** The repository is private. `main` and `feature/veritrace-v0-foundation` are both at `28968c9e`, and every package reference in directive §9 matches its remote head exactly. No commits newer than those references exist on the remote. The working tree was clean, and no concurrent edits were visible in this checkout.

| Task | Phase / module | Status | Prerequisites | Files | Acceptance and tests | Outcome | Next action |
|---|---|---|---|---|---|---|---|
| Linux laboratory from pinned sources | P03 / M-Registry gateway lab | COMPLETED (lab) | Directive §11 P03 | `infrastructure/compellio/linux-lab/*` | Lock parity 61/61 and 8/8; services ready on loopback | Reproducible runbook in the lab README | Ratify D-1 |
| Locked Registry image runtime and source-to-image | P03, P04 / REG01.2 | PARTIAL | P03.01 exception (ratification D-1) | `docs/evidence/P04.03L/PROVENANCE/*` | IL 306/306; mutation control flagged 1 method | Authenticated build provenance still open | Verify the SLSA signature and builder when a verifier tool is permitted |
| Checksum representation | P02 / REG01.3, CMP-05 | COMPLETED (representation) | — | E1 evidence; `SOURCE_REGISTER.md` | 19/19 root slice; JCS 2/12; J01 matches Windows | Upstream intent clarification pending | D-2 |
| Wire errors and limits | P02 / REG01.1 | COMPLETED | — | E2 | Matrix recorded on the locked image | Defects D-REG-05 and D-REG-08 logged | — |
| Chain-failure mapping | P02, P04 / REG03.1 | COMPLETED (characterized) | — | E3 | Silent 201 reproduced twice | Critical defect D-REG-01/02 | D-3 |
| Find bounds | P02 / REG06.1 | PARTIAL | Approved sizing envelope | E4 | Up to 108 payloads | Open | Define the sizing envelope |
| Concurrency | P04 / W01 analogue | COMPLETED (characterized) | — | E5 | 5/5 trials show acknowledged loss | Critical defect D-REG-03 | D-3 |
| BCBCTI T01, unpatched, Linux | P04 / T01 | COMPLETED (PASS with artifact-serving limitation) | — | E7 | 6/6 criteria | D-CTI-01..04 logged | Run CTI01.x invalid-input cases |
| Commitment verifier primitive | P04 (P24 candidate) | COMPLETED (lab scope) | — | `registry_commitment.py`, tests | 14/14; mutation rejection; E3 replay on both runs | Not product-qualified | Qualify for P22 and P24 after phase entry |
| CTI01.1 / CTI01.2 invalid-input contract | P02 | NOT_STARTED in Linux lab | — | — | — | — | Add E9 with the P04.02.02 negative fixtures |
| PARTIAL-criteria remediation register (35 prototype items) | §15 | NOT_STARTED | Qualified review of the prototype branches | — | — | — | Build the register from the package branches |
| CVE-2025-69872 (`diskcache==5.6.3`, B03 path) | §16 | NOT_STARTED | B03 branch review | — | — | — | Reachability analysis on `research/veritrace-llm` |
| P09 acceptance baseline | P09 | BLOCKED | P04 | — | — | — | — |
| P10 engineering environment | P10 | NOT_STARTED (formal) | Prerequisite graph | — | The Linux lab README is a partial reproducibility input | — | — |
| V1.0 phases P11–P24 | V1.0 | NOT_STARTED | V0.0 gate | — | — | — | — |

**Security findings this session.** Upstream: D-REG-01..09 and D-CTI-01..04 (see the report). VERITRACE: none, as no product code exists yet. Evidence was screened for all Anvil development keys, with 0 hits.

**Integration impact.** Six design obligations for the Registry gateway (P22, P23, P24) are recorded in the report. No mock adapter was introduced.

**Remaining blockers.** These are D-1 to D-4, all Windows infrastructure blockers (unchanged) and AC-P06-09 (unchanged, 31 PASS / 1 PARTIAL preserved).

## Continuation 01 — publication review (GIT.02)

| Task | Status | Outcome |
|---|---|---|
| Pre-push review of `efa1ed8` | COMPLETED | 14/14 tests on the exact candidate. No secrets, personal data or binaries. 11/11 canonical hashes unchanged. Append-only governance. [Review](../evidence/GIT.02/PUBLICATION_REVIEW.json) |
| Authorization reconciliation (§7) | COMPLETED | E2 oversize, E3, E5 and E6 deviated from the P04 protocol. Their evidence is labelled and REG03.1 is held PROVISIONAL pending D-5. [Record](../governance/P04.03L_AUTHORIZATION_RECONCILIATION.md) |
| Harness protocol gate | COMPLETED | E3, E5, E6 and oversize E2 are refused without `--approved-protocol` |
| Verifier uniqueness defect | COMPLETED (fix) | A repeated-content binding could be falsely VERIFIED. It now returns INDETERMINATE. 15/15 tests, including the mutation check. |

## Continuation 04 — MEC04 chain binding (local checkpoints `3c6bb55`…`78eabe4`, not pushed)

| Task | Requirement / phase | Status | Evidence | Result | Open | Next |
|---|---|---|---|---|---|---|
| Receipt verification | P22/P24 (REG03 analogue) | PARTIAL (test double) | `registry/binding.py`, `veritrace_verify/chainbind.py`; N01–N05, N17 | Reverted, missing, foreign or inconsistent receipts never VERIFIED | Genuine receipt through the product | Codex Local workflow TAR |
| Event binding | P22/P24 | PARTIAL (test double) | N06–N10; topic0 corroborated by genuine P04.01 logs | Exactly one `Updated(0, c)` in the creation tx | Genuine run | Codex Local |
| Genesis identity | P22/P24 | PARTIAL | config and trust pins; readiness `chain_trust`; `observe-network` | Provisioned, never learned; unpinned → MANUAL_REVIEW | Genuine genesis provisioning | Codex Local calibration |
| Registry receipt-route cross-check | P22/P23 | PARTIAL | REG09/REG10 shapes observed in genuine P04.01; N20–N22 | Contradiction → REGISTRY_MISMATCH | Genuine run | Codex Local |
| Confirmation policy | P22/P24 | PARTIAL (lab rule only) | `LAB_ANVIL_INCLUSION`, chain 31337, explicit declaration | No production policy | Production finality decision | P22/P24 |
| Migration 0003 / versioning | P22 | COMPLETED (lab) | hash-preservation and upgrade tests; package v1, trust v1, legacy-v0 | Legacy rows not reclassified | — | — |
| Console/API truthfulness | DASH-09/10 | COMPLETED (lab) | eight assurance dimensions; UI 20/20 | No green for simulated/pending/legacy | — | — |
| Engine C/K differential | F01 coordination | COMPLETED (assessment) | `docs/reports/MEC04_ENGINE_CK_DIFFERENTIAL.md` | 0 mathematical discrepancies; O1–O6 | F01 obligations | F01 |
| Creation-code pin | P22 | NOT_VERIFIED | source-derived 8,690 B / `e3da2f68…` | — | First genuine creation tx | `observe-creation` in calibration |
| Regression | — | COMPLETED | `docs/reports/MEC04_REGRESSION_RESULTS.json` | 208/208, E2E 38/38, UI 20/20, recovery 14/14, no-batch 33/33 | — | — |

**Security findings.** Four product defects found and fixed in-session: an HTTP 500 on intent detail; evidence
completeness (binding checks recorded only on failure); a default laboratory confirmation policy in the
verifier; and an extra batch TAR per item that conflicted with single-TAR authorizations. A presentation
defect (a simulated VERIFIED state rendered green) was also fixed. Residuals: the gateway and verifier carry
identical Keccak copies; key trust has no tenant or validity binding. Upstream D-REG-01/02/03 remain
contained, not fixed.

**Remaining blockers.** Genuine runtime validation needs Codex Local's calibration and workflow TARs. The
candidate must be published (separate authorization) before Codex Local can check it out. The DEV-MEC03-1..6
substitutions are unchanged.

## Continuation 05 — MEC04.PUBLICATION (published to `claude/hopeful-ramanujan-wxxgeb`)

| Task | Status | Evidence | Result |
|---|---|---|---|
| Ancestry and product identity | COMPLETED | `MEC04_PUBLICATION_REPORT.md` §1 | Linear on `798bf2b`; tested product `70c3303`, tree `520dd4d2…` |
| Key-trust assessment | COMPLETED (fail-closed correction) | `docs/evidence/MEC04_PUBLICATION/KEY_TRUST` | Cross-tenant signer authorization existed at `78eabe4`; corrected in `de769d0` with tenant-scoped trust |
| Creation-only scope | COMPLETED (lab) | contract §8; 2 tests | Updates are unsupported and fail closed |
| Migration 0003 roles and RLS | COMPLETED (lab) | `test_migration_0003_columns_keep_runtime_role_and_rls_restrictions` | FORCE RLS; no widened grants |
| Regression at the candidate | COMPLETED | `MEC04_REGRESSION_RESULTS.json` P1–P11 | 217/217, E2E 40/40, UI 20/20, recovery 14/14, single-TAR 35/35, guard exit 3 |
| Security and licence review | COMPLETED | report §6–§7 | No secrets, keys, tokens, dumps, private AI data or vendored bytecode |
| Codex Local handoff | COMPLETED | `docs/handoff/MEC04_CODEX_LOCAL_HANDOFF.md` | Executable; the calibration procedure was rehearsed |
| F01 handoff | COMPLETED | `docs/handoff/MEC04_F01_INTEGRATION_HANDOFF.md` | O1–O6 versioned |
| Genuine runtime | NOT_VERIFIED | — | Pending Codex Local: one calibration TAR, one workflow TAR |

New pre-existing defect: **DEF-PUB-01**. `vt.admin_tenant_by_slug` is not executable by `veritrace_owner`
because the grant was absorbed at the ownership transfer. Owner-side slug lookups fail. It is not fixed;
fixing it needs a forward-only migration. Open findings: key validity periods; the duplicated Keccak
implementation; PD-04.

## Continuation 06 — MEC04.01 (corrective checkpoint `f271244`, product tree `92dfcb99…`)

| Task | Status | Evidence | Result |
|---|---|---|---|
| DEF-PUB-01 | COMPLETED (lab) | migration 0004; 5 database tests | Root cause: `ALTER … OWNER` rewrote the owner's self-grant to the new owner. Fixed by a grant issued as the function owner. No PUBLIC, runtime-role or BYPASSRLS change. |
| Key lifecycle trust | COMPLETED (fail-closed) | 12 tests | Lifecycle state is mandatory; retired or revoked keys rejected; time-bounded keys INDETERMINATE |
| Key validity periods | BLOCKED | — | Needs a trusted signing time and an approved policy (PD-04) |
| Keccak qualification | COMPLETED | `docs/evidence/MEC04.01/KECCAK_QUALIFICATION.json`; 10 tests | 92 independent vectors pass for both copies |
| Creation-code digest | COMPLETED (historical genuine corroboration) | 22 genuine creation transactions | `e3da2f68…` observed; calibration confirmation still expected |
| Regression | COMPLETED | `docs/reports/MEC04.01_REGRESSION_RESULTS.json` | 244/244 (217 baseline), E2E 40/40, UI 20/20, recovery 14/14, single-TAR 35/35, guard exit 3 |
| Upgrade compatibility | COMPLETED (TEST DOUBLE) | `UPGRADE_REHEARSAL` | In-place 0004 with a pending calibration gives VERIFIED; 1 DISPATCH; no upstream restart |
| Genuine runtime | NOT_VERIFIED | — | Codex Local |

## Continuation 07 — MEC04.02 (corrective checkpoint `08d6567`, product tree `dfb7b9c4…`)

| Task | Status | Evidence | Result |
|---|---|---|---|
| Raw-route root cause | COMPLETED | report §1; `UPGRADE_REHEARSAL/03` | ASP.NET `ActionResult<string>` negotiation under the gateway's JSON-first `Accept`; Codex artifacts unavailable in Cloud |
| Gateway correction | COMPLETED (lab) | 27 representation tests; E2E 13h | `Accept: text/plain`; text/plain UTF-8 only; exact bytes; `REGISTRY_REPRESENTATION_UNSUPPORTED` retryable |
| Verifier correction | COMPLETED (lab) | `_raw_get` tests; `verify-commitment` tests | Same rules, independent code; trimming removed |
| Read-only requalification | COMPLETED (lab) | migration 0005; 15 tests; rehearsal | Separate immutable record; original INVALID retained; custodian only; zero dispatches |
| Regression | COMPLETED | `MEC04.02_REGRESSION_RESULTS.json` | 315/315 (244 baseline), E2E 42/42, UI 20/20, recovery 14/14, single-TAR 35/35, guard exit 3, Keccak 92/92 |
| Canonical disposition of a requalified intent | BLOCKED | — | Needs developer approval; product reports `REQUALIFIED_*_ORIGINAL_INVALID_RETAINED` |
| Genuine requalification | NOT_VERIFIED | — | Codex Local, in place, no replacement calibration |

## Continuation 08 — MEC05 (local, uncommitted; snapshot product tree `9ba1ee17…`)

| Task | Status | Evidence | Result |
|---|---|---|---|
| P19–P21 obligation extraction | COMPLETED | `MEC05_REQUIREMENT_TRACEABILITY.json` | 7 stories, 30 scenarios, SM-07, IF-11/12/13/30; denominator unchanged |
| P19 digital forensics | IMPLEMENTED (lab) | 28 tests, workflow M3–M12 | examinations, runs, observations, findings, derived artifacts, timeline, export |
| P20 provenance graph | IMPLEMENTED (lab) | 12 tests + 86 upstream Engine G tests | Engine G byte-identical; persisted; oracle-equal DAG decisions; concurrent cycle guard |
| P21 chain of custody | IMPLEMENTED (lab) | 21 tests, 12 verifier tests | SM-07 in service and database; 8-way concurrency gives exactly 1 recorded |
| US-M11-002 receipt attestation | BLOCKED | — | PD-02 unresolved |
| Migration 0006 | COMPLETED (lab) | 5 database tests | forward-only; FORCE RLS; least privilege; 0001–0005 byte-identical |
| Mutation testing | COMPLETED | 10 mutants | 10 killed |
| Regression | COMPLETED | `MEC05_REGRESSION_RESULTS.json` | 502/502; E2E 42/42; UI 26/26; recovery 14/14; single-TAR 35/35 |
| Phase acceptance P19–P21 | NOT_VERIFIED | — | independent validation (EXP-07, BB-09/12, P36/P38) pending |

### MEC05.PUBLICATION

| Task | Status | Evidence | Result |
|---|---|---|---|
| Identity and baseline verification | COMPLETED | report §1 | tested `9ba1ee17` → final `c24fdda4`, which differs only in ENTITY_COVERAGE; published product tree `8e0b1d30` |
| Decision mapping | COMPLETED | decision register | §4.1–4.7 → OD-MEC05-01..04, 06, 07; OD-MEC05-05 open; CC-1..CC-4 reported |
| Database qualification | COMPLETED (lab) | `13_db_qualification.json` | PASS after DR-09 |
| Regression on exact commit | COMPLETED | `MEC05_PUBLICATION_REGRESSION_RESULTS.json` | 502/502 and all auxiliary gates |
| Concurrent integration | COMPLETED | `MEC05_CONCURRENT_INTEGRATION_MATRIX.json` | F04 patch conflict in api.py; MEC04.03, SOC-CTI.01 and MEC06 unpublished |
| Publication | COMPLETED | report §10 | non-force push to the dedicated branch only |
