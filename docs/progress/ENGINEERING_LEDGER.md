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
