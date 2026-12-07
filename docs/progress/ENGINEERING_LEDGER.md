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
