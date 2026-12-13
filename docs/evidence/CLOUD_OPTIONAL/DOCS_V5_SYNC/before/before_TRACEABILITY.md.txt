# Report traceability: statement → evidence

This table maps each statement in the PoC report ([report/content.py](report/content.py), rendered by
[report/build.py](report/build.py) into the official template v1.2) to the repository evidence that supports it.
It also gives the claim ID in [VERIFIED_CLAIMS_REGISTER.json](../commercialization/VERIFIED_CLAIMS_REGISTER.json)
and the official requirement IDs. Paths are relative to the repository root.

**Code under review:**
- tag `veritrace-challenge3-submission` → commit `c4bc920`, product tree `0fab8fa`. The AUTH-02 genuine run was
  made on this commit, and only on it.
- tag `veritrace-challenge3-submission-v2` → annotated tag `d99f0b4` → commit `3ff008c`, product tree
  `d05f4a4`. v2 adds three optional paths.
  - TAR Profile `@context` is genuine: run A under AUTH-03 was made on this commit.
  - BCBCTI product submission and the Shadownet testnet path were verified only against TEST DOUBLEs.
  - The AUTH-02 run was not repeated on v2.
  Unless a tenant registers a TAR profile, v2 builds the evidence-manifest payload exactly as `c4bc920` does
  (`RegistryGateway._payload`; `test_manifest_record_without_a_registered_profile_carries_no_context`).
- tag `veritrace-challenge3-submission-v3` → annotated tag `445c5ba` → commit `afda8e2`, product tree `4d2a7ba`.
  v3 adds the record network label, the wider rehearsal guard and the demo-video presenter
  ([INTEGRATION_OPTIONAL](../evidence/INTEGRATION_OPTIONAL/README.md), IO3: 729/729, 42/0). Run B under AUTH-05
  (BCBCTI product submission) and run C under AUTH-04 (Etherlink Shadownet) were made on this commit; both are
  published as PARTIAL results.
- tag `veritrace-challenge3-submission-v4` → annotated tag `2479f8d` → commit `ae97db9`, product tree `7f7398a`.
  v4 adds:
  - bounded `eth_getLogs` scans in the gateway and the independent verifier;
  - BCBCTI status tracking through the upstream reconciliation cycle, with `INDETERMINATE` (not `MISSING`) while
    the tenant's own submission is pending;
  - the video-kit and report owner-field updates.

  It is regression-tested in [INTEGRATION_OPTIONAL](../evidence/INTEGRATION_OPTIONAL/README.md) (IO4: 737/737 in
  both vault profiles, 42/0, 46/0, BCBCTI double 10/0, frontend gates; capped simulated Shadownet 39/0).
  - Run B again, under AUTH-06 (BCBCTI product submission), was made on this commit: 10 steps, 0 failures.
  - Run C again, under AUTH-07 (Etherlink Shadownet), was made on this commit as well. It is published as PARTIAL
    because of an upstream Registry error.
- branch `integration/veritrace-total-remediation`, which carries all four tags. Its later commits add documents and
  evidence only.

**Status labels:**
- **Genuine**: the genuine Compellio Registry or BCBCTI on a local laboratory chain.
- **Laboratory**: the product against the labelled TEST DOUBLE or in the synthetic fixture.
- **Implemented, TEST DOUBLE only**: the code path exists and passes its tests and end-to-end runs against a labelled
  TEST DOUBLE, but no genuine run has used it.
- **Hypothesis**: market or commercial assumptions with no customer evidence.
- **OWNER**: only the owner can complete it.

## Identity and submission (SUB)

| Report item | Evidence or action | IDs | Status |
|---|---|---|---|
| Team or applicant, members and roles, contact email | `[OWNER: …]` placeholders in the identity table | SUB-03, Q01, Q09 | OWNER (D-01) |
| Code repository | Both tags and the branch above. [REVIEWERS.md](../../REVIEWERS.md) is the reviewer guide | SUB-04, Q02 | Both tags pushed. Visibility and Compellio access: OWNER (D-03); see [COMPELLIO_INVITATION.md](COMPELLIO_INVITATION.md) |
| Demo video | [VIDEO_SCRIPT.md](VIDEO_SCRIPT.md) | SUB-05 | OWNER records and uploads it (D-04) |
| Template, at most 4 pages, PDF | `build.py` checks the template digest `E822DE6B…1B54`. The page count needs a render (see [SUBMISSION_STATUS.md](SUBMISSION_STATUS.md)) | SUB-02, SUB-06 | Docx rebuilt; final PDF after the OWNER fills the fields |
| Submission channel and deadline | [SUPPORT_CHANNEL_QUESTION.md](SUPPORT_CHANNEL_QUESTION.md) | SUB-07, Q02 | OWNER |

## Section 1: scope and features

| Report statement | Evidence | IDs | Status |
|---|---|---|---|
| Intake and seal: exact bytes and SHA-256, forced row-level security, AES-256-GCM laboratory key, RFC 8785 manifest signed with Ed25519, hash chain with signed checkpoints | [MEC05 publication report](../reports/MEC05_PUBLICATION_REPORT.md). [WP2 vault hardening](../evidence/VSCODE/WP2/README.md). [WP7 regression](../evidence/VSCODE/WP7/README.md): 681/681 with vault encryption off and on | VC-L01 | Laboratory (lab key, `LAB_ONLY_NOT_PD04`) |
| Registry commitment: durable intent before dispatch, `POST /api/v1/TAR`, exact-byte raw-route reads, chain binding, a 201 response alone is not proof, read-only reconciliation | [MEC04.02 report](../reports/MEC04.02_ENGINEERING_REPORT.md). [Genuine record](../evidence/COMPETITION_GENUINE/RECORD.json): `intent.attempts` (one DISPATCH, then OBSERVE, `RESOLVED_MATCHED_EFFECT`), `bindings`, `assurance`. [WP4 single-flight](../evidence/VSCODE/WP4/README.md) | VC-G06, CMP-02, CMP-07, BLK-01, BLK-02 | Genuine (laboratory chain) |
| Package and approval: second person required; self-approval refused and audited | Genuine run steps 9a–9e in [WP8_GENUINE_RUN.json](../evidence/VSCODE/WP8/WP8_GENUINE_RUN.json) (`results.competitionLog`) | VC-L01 | Genuine run, laboratory users |
| Independent verification: one changed byte gives FAILED, an unreachable chain gives INCONCLUSIVE, a simulated commitment gives VERIFIED_SIMULATED | Genuine run steps 10–13a (VERIFIED exit 0; FAILED exit 1 for 12a–12e; INCONCLUSIVE exit 2 for 12f and 13a). Rehearsal records: `VERIFIED_SIMULATED` exit 4 ([WP8](../evidence/VSCODE/WP8/README.md)) | VC-L03 | Genuine and Laboratory |
| Investigation records: forensic examinations, provenance graph, custody state machine with independent approval; STIX prepared for BCBCTI | [MEC05 publication report](../reports/MEC05_PUBLICATION_REPORT.md) | VC-L04 | Laboratory; custody records UNSIGNED (PD-04) |
| Registry checksums matched RFC 8785 in 2 of 17 cases, so the verifier hashes the raw-route bytes | [CHECKSUM_COMPARISON.json](../evidence/P04.01/CHECKSUM_COMPARISON.json), [P04.01 report](../reports/P04.01_ENGINEERING_REPORT.md) | VC-G03, CMP-05 | Genuine |
| Acknowledged updates without an on-chain commitment, and lost writes under concurrency | [P04.03L report](../reports/P04.03L_ENGINEERING_REPORT.md) | VC-G05, CMP-04, CMP-07 | Genuine (official image, laboratory) |
| Genuine Registry: 15 TARs, one updated twice, 17 transactions verified, versions 1–3, Asset Explorer views | [P04.01 report](../reports/P04.01_ENGINEERING_REPORT.md), [RESULTS.json](../evidence/P04.01/RESULTS.json), [EXPLORER_EVIDENCE.json](../evidence/P04.01/EXPLORER_EVIDENCE.json) | VC-G01, VC-G02, CMP-02–04 | Genuine (3 Dec 2026, historical laboratory) |
| Genuine BCBCTI: STIX indicator → TAR on chain; versions 1–3; duplicate suppression | [P04.02 report](../reports/P04.02_ENGINEERING_REPORT.md), [P04.02.02 report](../reports/P04.02.02_ENGINEERING_REPORT.md) | VC-G04 | Genuine (historical laboratory) |
| **Product workflow on the genuine Registry:** 34 steps without failure on the first tag (`c4bc920`, product tree `0fab8fa`; not repeated on v2); TAR `urn:tar:eip155.31337:0x5fbdb231…0aa3` v1, block 1, transaction `0x732ac80b…0416f`; standalone verifier VERIFIED | [COMPETITION_GENUINE](../evidence/COMPETITION_GENUINE/README.md) (generator output, `sha256sum -c SHA256SUMS`), [run context](../evidence/COMPETITION_GENUINE/run-context/README.md), [WP8](../evidence/VSCODE/WP8/README.md) | D-05, SUB-01, EVAL-01, CMP-02, BLK-03 | Genuine (AUTH-02: one disposable laboratory, 1 TAR) |
| Integrated build on v2: 717/717 tests with encryption off and on; 42/42 end-to-end steps against the TEST DOUBLE, 46/46 with `--tar-profile`; console Vitest 663/663 and Playwright 461 passed, 0 failed (279 skipped) | [INTEGRATION_OPTIONAL](../evidence/INTEGRATION_OPTIONAL/README.md): `IO2_BACKEND_DEFAULT.json`, `IO2_BACKEND_ENCRYPTED.json`, `IO2_E2E_BUNDLED_DOUBLE.json`, `IO2_E2E_TAR_PROFILE.json`, `IO2_FRONTEND_R2/`. That README also records the two frontend failures found on the way and their causes. The first tag's figures were 681/681 and 42/42 ([WP7](../evidence/VSCODE/WP7/README.md)) | VC-L02 (superseded figures), EVAL-01 | Laboratory |
| F05: 1,457 sealed cases, 1,442 pass, none fail, on an earlier integration candidate; the same result on the v2 backend | Published figure: [F05_INTEGRATED_RUN](../evidence/F05_INTEGRATED_RUN/README.md), run E (`5cb6b0d` merged with `807cd4a`). The Cloud run on `d262ee8`, whose `product/src`, `product/tests` and `product/lab` trees are identical to v2's, gave 1,457 / 1,442 PASS / 0 FAIL / 14 BLOCKED / 1 NOT_VERIFIED ([CLOUD_OPTIONAL/REGRESSION](../evidence/CLOUD_OPTIONAL/REGRESSION/README.md); its harness crashed while writing `performance.json` after `summary.json`) | VC-R03 | Laboratory; not independent human evaluation |
| **TAR Profile on the genuine Registry (run A):** on tag v2, the evidence-manifest profile TAR `urn:tar:eip155.31337:0x5fbdb2315678afecb367f032d93f642f64180aa3` (block 1, transaction `0xd742e4ac…8c91af`), then the manifest TAR `urn:tar:eip155.31337:0xe7f1725e7734ce288f8367e1bb143e90bb3f0512` (block 2, transaction `0x0fdeb8d3…846bb1`) whose `@context` is the profile TAR. 38 steps, 0 failures; standalone verifier VERIFIED, exit 0; `profile_reference` VALID. The profile TAR's URN string equals the AUTH-02 manifest TAR's because each disposable chain starts empty; the genesis (`0x68a1cf94…` vs `0xf2be2a70…`) and the transactions differ | [COMPETITION_GENUINE_PROFILE](../evidence/COMPETITION_GENUINE_PROFILE/README.md) (generator output, `sha256sum -c SHA256SUMS`), [run context](../evidence/COMPETITION_GENUINE_PROFILE/run-context/README.md) with the verbatim AUTH-03 text, [VSCODE/AUTH03](../evidence/VSCODE/AUTH03/README.md) (rehearsal and run records). TEST DOUBLE evidence: [CLOUD_OPTIONAL/TAR_PROFILE](../evidence/CLOUD_OPTIONAL/TAR_PROFILE/README.md), `IO2_E2E_TAR_PROFILE.json` (46/0) | CMP-06 | Genuine (AUTH-03, local chain: 2 TARs, the full allowance) |
| BCBCTI submission from the product (prepare, second-person approval, single dispatch, status tracking, manifest reconciliation). Run B on v3: genuine BCBCTI (pinned image, network-isolated fixture) accepted one submission (HTTP 202, `external_writes=1`, second dispatch 409); the chain shows exactly 1 contract creation; BCBCTI status listed the item as pending with an `x_bcbcti_registry_receipt_id`. Status and manifest were not reconciled within the run (steps 6a, 6b FAIL; likely cause, unconfirmed: BCBCTI's 5-minute Production reconciliation, laboratory stopped about 70 s after the dispatch). Run B again on v4 (AUTH-06, `ReconciliationFrequency` 00:00:05, `--track-timeout 420`): 10 steps, 0 failures. HTTP 202, `external_writes=1`, second dispatch 409, exactly 1 contract creation; 6a `MANIFEST_PENDING`; BCBCTI's manifest lists the exact version with TAR `urn:tar:eip155.31337:0x5fbdb231…0aa3` v1; 6b `INDETERMINATE` (`OBSERVED_PENDING_M12_REGISTRY_AND_CHAIN_VERIFICATION`): the TAR is not yet verified against the Registry and chain | [BCBCTI_PRODUCT_SUBMISSION_GENUINE_V4](../evidence/BCBCTI_PRODUCT_SUBMISSION_GENUINE_V4/README.md) (10/0), [VSCODE/AUTH06](../evidence/VSCODE/AUTH06/README.md); [BCBCTI_PRODUCT_SUBMISSION_GENUINE](../evidence/BCBCTI_PRODUCT_SUBMISSION_GENUINE/README.md) (PARTIAL), [VSCODE/AUTH05](../evidence/VSCODE/AUTH05/README.md); TEST DOUBLE: [CLOUD_OPTIONAL/BCBCTI_SUBMISSION](../evidence/CLOUD_OPTIONAL/BCBCTI_SUBMISSION/README.md), `IO2_BCBCTI_DOUBLE.json` (10/0, then 42/0) | BCB-01, BCB-02, CAP-17-01 | Genuine submission reconciled with BCBCTI's manifest (AUTH-06, 10/0); TAR verification (M12) pending. AUTH-05: genuine dispatch, reconciliation not observed |
| Public testnet path, Etherlink Shadownet (chain 127823). Run C on v3: one genuine profile TAR written on Shadownet (contract `0xf2e45e8b…5dc3`, block 7800786, transaction `0x184bf869…4f92`, receipt status 1, wallet nonce 0 → 1); binding checks passed for chain, genesis, code presence and code identity, and the Registry raw version matched the payload. Step 5d stopped at `MANUAL_REVIEW` / `BLOCKCHAIN_UNAVAILABLE`: the public node refused `eth_getLogs` from block 0 (`-32062 Block range is too large`), a product defect in `transport.py:195` and `chainbind.py:67`, fixed in v4. No manifest TAR, no record, no verifier run. Run C again on v4 (AUTH-07): the genuine Compellio Registry sent the deployment transaction, which succeeded on chain (contract `0xaf3b6b9b…d908`, block 7801841, transaction `0x192689dd…943d`, receipt status 1, wallet nonce 1 → 2), then failed with `NullReferenceException` in `TARContract.DeployAsync` (line 130) and answered HTTP 500. The cause inside the Registry is not confirmed; the same call succeeded in AUTH-04. `getChecksum(0)` equals VERITRACE's profile payload, but the Registry did not record the TAR. VERITRACE did not resend and stopped fail-closed at `MANUAL_REVIEW` / `EFFECT_NOT_LOCATED_NONEXECUTION_UNPROVEN`. No manifest TAR, no record, no verifier run | [COMPETITION_TESTNET_V4](../evidence/COMPETITION_TESTNET_V4/README.md) (PARTIAL), [VSCODE/AUTH07](../evidence/VSCODE/AUTH07/README.md); [COMPETITION_TESTNET](../evidence/COMPETITION_TESTNET/README.md) (PARTIAL), [VSCODE/AUTH04](../evidence/VSCODE/AUTH04/README.md); capped simulated Shadownet: `IO4_REHEARSAL_CAPPED_SHADOWNET*.json` (39/0); simulated: [CLOUD_OPTIONAL/TESTNET](../evidence/CLOUD_OPTIONAL/TESTNET/README.md) (42/0 and 46/0), `IO2_TESTNET_HELPER.json` (6/6, offline) | BLK-04, BLK-05 | Genuine public-testnet writes (AUTH-04, AUTH-07); binding not completed: AUTH-04 by a product defect since fixed in v4, AUTH-07 by an upstream Registry error |
| Partial or planned: production keys, SOC views, ML/NLP/LLM in product, Explorer in the workflow, containers and TLS. BCBCTI in the product workflow: one genuine submission reconciled with BCBCTI's manifest (AUTH-06); the TAR it names is not verified (M12). Public testnet: no completed binding on Shadownet (AUTH-04, AUTH-07) | [BLOCKERS.md](../progress/BLOCKERS.md), [MEC05 decision register](../reports/MEC05_DEVELOPER_DECISION_REGISTER.md) | VC-P02, VC-P03, VC-P04 | Stated as not done |
| Run it: `lab-up.sh fresh --double`, `e2e_workflow.py` (`--tar-profile`), `veritrace_verify`; `fresh --registry --rpc` with laboratory pins; `competition_genuine_run.sh` | [REVIEWERS.md](../../REVIEWERS.md), [WP5](../evidence/VSCODE/WP5/README.md) | SUB-04, CMP-01 | Laboratory instructions |

## Sections 2 and 3: market, innovation and impact

| Report statement | Evidence | IDs | Status |
|---|---|---|---|
| Users, buyers; no customer interviews yet | [E01 market analysis](../commercialization/E01_MARKET_ANALYSIS.md), [E02 strategy](../commercialization/E02_COMMERCIALIZATION_STRATEGY.md) | EVAL-02 | Hypothesis |
| 10 commercial banks and 12 insurers in Kosovo | [E01_SOURCE_REGISTER.json](../commercialization/E01_SOURCE_REGISTER.json) (E01-S09, Central Bank of Kosovo) | EVAL-02 | Sourced count, not market size |
| Tools in use today; VERITRACE consumes their exports | [E01 market analysis](../commercialization/E01_MARKET_ANALYSIS.md) | EVAL-02 | Desk research |
| 90-day pilot, about 15 person-days, barriers | [E02 strategy](../commercialization/E02_COMMERCIALIZATION_STRATEGY.md) | EVAL-02 | Plan |
| Break-even at roughly 8–14 paying organisations; no price, no revenue | [E02_MODEL_RESULTS.md](../commercialization/E02_MODEL_RESULTS.md) (managed 7.9, self-hosted 14.0) | EVAL-02 | Hypothesis (model output) |
| What is new; who benefits; how impact is measured; next steps | Section 1 evidence above; [claim/evidence matrix](../commercialization/CLAIM_EVIDENCE_MATRIX.csv) | SUB-06 | Claims trace to section 1; impact measures are a pilot plan |

## Not claimed

The report makes none of these claims:
- legal admissibility;
- production finality, a testnet or mainnet anchor;
- operational AI (ML, NLP or LLM), Assets or Organizations;
- signed custody;
- formal acceptance.

The genuine evidence uses a local Anvil chain (31337) under a laboratory confirmation policy.
