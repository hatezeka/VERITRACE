# BlockJump Challenge 3 — submission status

Deadline: **Sunday 13 December 2026, 23:59 CET** (Challenge v1.2).
Official files re-verified on 9 December 2026: Challenge v1.2 `9335B52C…F9DF`, Template v1.2 `E822DE6B…1B54`,
Guide v1.1 `A19211EA…F742` all match [the source register](../governance/SOURCE_REGISTER.md) (closes D-06).

**Submitted** (owner, 13 December 2026): the organizers' Google Form was sent with the three links (report PDF on
Google Drive, repository, video); the confirmation email was received.
- **Visibility** (owner, 13 December 2026): the repository is **public**. Checked from Cloud the same day: the GitHub
  API reports `public`, the repository page answers 200 without sign-in, and tag v5 is listed by an anonymous
  `git ls-remote`. Reviewers need no invitation.
- **Repository access** (owner, 12 December 2026, before it was made public): the owner invited the Compellio
  reviewer account `oic2026-compellio` as a collaborator, as the organizer notice of 2 December asks
  ([ORGANIZER_NOTICES.md](ORGANIZER_NOTICES.md)). The permission is `write`, the only collaborator permission GitHub
  offers on a personal repository.
- **Default branch** (owner): switched to `integration/veritrace-total-remediation`.
- **Checked by VS Code, read-only, through the GitHub API on 12 December:**
  - the repository was private (until 13 December);
  - the default branch is `integration/veritrace-total-remediation`;
  - the invitation exists (created 08:59:56 UTC);
  - `oic2026-compellio` was not yet in the collaborators list on 12 December. Acceptance is for the owner to
    confirm in Settings → Collaborators; Cloud cannot read that list.

VS Code changed no repository setting and contacted nobody outside the project.

## Deliverables

| Required | State | Where | Remaining |
|---|---|---|---|
| Report, ≤ 4 pages, official template, PDF | Rebuilt on 12 December from `content.py` for tag v5: the BCBCTI submission with its TAR binding VERIFIED (AUTH-08), the complete Shadownet run (AUTH-09) and the two earlier PARTIAL Shadownet runs, the market "Why now" paragraph, and F05 on v5. Rebuilt on 13 December with the demo video URL (`3f80f68`), then with the outreach sentence, the public-repository line and without the template's footer reminder (branch `cloud/report-outreach`); document properties set to title "VERITRACE - PoC report (BlockJump Challenge 3)" and author Hata Zeka, page text unchanged (branch `cloud/final-check-fixes`): **no placeholder left**, 4 pages (LibreOffice, Cloud) | [report/VERITRACE_PoC_Report.docx](report/VERITRACE_PoC_Report.docx), evidence [CLOUD_OPTIONAL/CHECKLIST_V5](../evidence/CLOUD_OPTIONAL/CHECKLIST_V5/README.md) | PDF shared from Google Drive by link and submitted (owner) |
| Code repository, Compellio access if private | Five tags on `integration/veritrace-total-remediation` (see [Tags](#tags)): `veritrace-challenge3-submission` (`c4bc920`), `-v2` (`3ff008c`), `-v3` (`afda8e2`), `-v4` (`ae97db9`) and `-v5` (`6ed1c4e`), all pushed. Public repository since 13 December 2026 (owner); `oic2026-compellio` also invited on 12 December 2026 (owner); default branch `integration/veritrace-total-remediation` (owner). Reviewer guide [REVIEWERS.md](../../REVIEWERS.md) | [Access note draft](COMPELLIO_INVITATION.md) | Public since 13 December 2026 (owner); access needs no invitation (D-03 closed) |
| Demo video, ≤ 2:00, working PoC | Script for tag v5 and the recorded genuine runs, including AUTH-08 and AUTH-09. Cards regenerated for v5 with `--testnet-recorded --bcbcti-recorded`; the presenter's scene 4 shows the v5 records | [VIDEO_SCRIPT.md](VIDEO_SCRIPT.md), [video/cards/](video/cards/) | Recorded and uploaded by the owner: https://youtu.be/1SrrTTBZKvs Unlisted, opens without sign-in, 113 s (1:53) on YouTube (D-04 closed) |
| Registry API integration (no score without it) | **Genuine product run done on the first tag, `c4bc920` (D-05, AUTH-02).** **Genuine run A (TAR Profile) done on v2 (AUTH-03).** **Genuine BCBCTI product submission on v5 (AUTH-08): 10 steps, 0 failures, TAR binding `VERIFIED`** (Registry MATCH, chain BOUND); on v4 (AUTH-06) 10/0 with the binding pending. **Shadownet on v5 (AUTH-09): complete, 38/0, verifier VERIFIED**; earlier AUTH-04 (v3) and AUTH-07 (v4) PARTIAL. Earlier genuine Registry and BCBCTI laboratory runs: P04.01–P04.02.02 | [COMPETITION_GENUINE](../evidence/COMPETITION_GENUINE/README.md), [BCBCTI_PRODUCT_SUBMISSION_GENUINE_V5](../evidence/BCBCTI_PRODUCT_SUBMISSION_GENUINE_V5/README.md), [COMPETITION_TESTNET_V5](../evidence/COMPETITION_TESTNET_V5/README.md) | none |

Rebuild the report after editing `content.py`. The official template is not in Git; see
[docs/official/README.md](../official/README.md) and the [source register](../governance/SOURCE_REGISTER.md).
`build.py` refuses any file other than SHA-256 `E822DE6B…1B54`. The F05 figures are from the run on tag v5 in
[CLOUD_OPTIONAL/CHECKLIST_V5](../evidence/CLOUD_OPTIONAL/CHECKLIST_V5/README.md).

```bash
python3 docs/competition/report/build.py <official template v1.2>.docx docs/competition/report/VERITRACE_PoC_Report.docx \
  "F05_CASES=1,457" "F05_PASS=1,442"
```

## Tags

| Tag | Points to | What it contains | Genuine evidence |
|---|---|---|---|
| `veritrace-challenge3-submission` | annotated tag `eb7d752` → commit `c4bc920`, product tree `0fab8fa` | The WP7 freeze: the product, the verifier and the guarded genuine-run tooling | The AUTH-02 genuine run below was made on this commit |
| `veritrace-challenge3-submission-v2` | annotated tag `d99f0b4` → commit `3ff008c`, product tree `d05f4a4` (pushed 11 December) | Everything in the first tag, plus the merged `cloud/optional-completion` (up to `bec436d`), the INTEGRATION_OPTIONAL regression evidence and this document update. The additions are: TAR Profile `@context` (CMP-06), BCBCTI product submission (CAP-17-01; BCB-01, BCB-02), the Shadownet testnet path (BLK-04, BLK-05), migrations 0018–0019, and six new backend routes bound in the console route table (API-only; no console section calls them) | Genuine run A (AUTH-03, TAR Profile) was made on this commit; see below. BCBCTI submission and the Shadownet path were tested only against TEST DOUBLEs. Unless a tenant registers a TAR profile, the evidence-manifest payload is built exactly as on `c4bc920` |
| `veritrace-challenge3-submission-v3` | annotated tag `445c5ba` → commit `afda8e2`, product tree `4d2a7ba` (pushed 11 December) | v2 plus the record network label, the wider rehearsal guard and the demo-video presenter (IO3: 729/729, 42/0) | Runs B (AUTH-05) and C (AUTH-04) were made on this commit; both are PARTIAL |
| `veritrace-challenge3-submission-v4` | annotated tag `2479f8d` → commit `ae97db9`, product tree `7f7398a` (pushed 12 December) | v3 plus bounded `eth_getLogs` scans (gateway and verifier), BCBCTI tracking through the upstream reconciliation cycle, the video-kit and report owner-field updates (IO4: 737/737 in both vault profiles, 42/0, 46/0, BCBCTI double 10/0, frontend gates, capped simulated Shadownet 39/0) | Run B again (AUTH-06): 10/0. Run C again (AUTH-07): PARTIAL, upstream Registry error |
| `veritrace-challenge3-submission-v5` | annotated tag `7563b6e` → commit `6ed1c4e`, product tree `c7abf8c` (pushed 12 December) | v4 plus the BCBCTI TAR binding through the Registry and chain (BCB-03), the loopback receipt relay for the Registry's single receipt read, the one-command reviewer quickstart and the checklist fixes (IO5: 743/743 in both vault profiles, 42/0, 46/0, BCBCTI double 10/0 with VERIFIED_SIMULATED, relay 11/11, capped simulated Shadownet 39/0, frontend gates, clean install PASSED) | Run B (AUTH-08): 10/0, binding VERIFIED. Run C (AUTH-09): complete, 38/0, verifier VERIFIED |

v2 results on the integrated build ([INTEGRATION_OPTIONAL](../evidence/INTEGRATION_OPTIONAL/README.md)):
- backend 717/717 with vault encryption off and on;
- e2e 42/0, and 46/0 with `--tar-profile`;
- BCBCTI double 10/0;
- testnet helper 6/6;
- F04 v1.0 42/44 (the known `_Throttle` ImportError) and v1.1 44/44;
- ESLint 0/0, build OK, Vitest 663/663;
- Playwright incidents 4/0, and standard 461 passed, 0 failed.

The README records both frontend failures found on the way and their causes. The report keeps F05 run E as the
published figure. Cloud's F05 run on `d262ee8`, whose backend is identical to v2's, gave the same
1,457 / 1,442 / 0 FAIL.

Genuine runs A (TAR Profile), B (BCBCTI) and C (Shadownet testnet) each had their own written authorization. Each
was made once, with no retry:
- **AUTH-03** (owner, 11 December 2026, 17:18 CET): run A on v2. Passed; 2 of 2 TAR creations used (see below).
- **AUTH-05** (owner, 11 December 2026): run B on v3. PARTIAL; the one submission was used.
- **AUTH-04** (owner, 11 December 2026): run C on v3. PARTIAL; 1 of 2 creations used.
- **AUTH-06** and **AUTH-07** (owner decision of 12 December 2026, 09:44 CET): runs B and C again on v4.
  - AUTH-06: 10/0; the one submission was used.
  - AUTH-07: PARTIAL; 1 of 2 creations used.
- **AUTH-08** (owner, 12 December 2026, 15:45 CET): run B on v5. 10/0, binding VERIFIED; the one submission was used.
- **AUTH-09** (owner, 12 December 2026, 15:53 CET): run C on v5. Complete, 38/0; 2 of 2 creations used.
- No further genuine write is authorized.

The `GENUINE_RUN_ATTEMPTED` markers of WP8 and AUTH-03 to AUTH-09, the AUTH-02 records and `COMPETITION_GENUINE/` stay unchanged.

## Genuine run B (BCBCTI product submission): VERIFIED on v5 (AUTH-08); 10/0 on v4 (AUTH-06); PARTIAL on v3 (AUTH-05)

**AUTH-08, 12 December 2026, on v5** (`6ed1c4e`, product tree `c7abf8c`). Same set-up as AUTH-06. 10 steps, 0
failures; HTTP 202, `external_writes=1`, a second dispatch refused with 409, exactly 1 contract creation. 6b is
**`VERIFIED` / `M12_REGISTRY_AND_CHAIN_VERIFIED`**: the stored `stixBundle` wrapper references this tenant's object
digest, the Registry is `MATCH`, the chain is `BOUND` with `MATCHES_PINNED_CODE`, upstream kind `GENUINE_LAB`.
Evidence: [BCBCTI_PRODUCT_SUBMISSION_GENUINE_V5](../evidence/BCBCTI_PRODUCT_SUBMISSION_GENUINE_V5/README.md).

**AUTH-06, 12 December 2026, on v4** (`ae97db9`, product tree `7f7398a`). The run used option (b): the pinned
`compellio/bcbcti` image in the network-isolated fixture, with its own Registry and Anvil, and
`ReconciliationFrequency` set to 00:00:05. The driver ran with `--track-timeout 420`.
- **Steps:** 10, with 0 failures.
- **Submission:** HTTP 202, `external_writes=1`; a second dispatch was refused with 409. The chain shows exactly 1
  contract creation.
- **Status tracking:** 6a reached `MANIFEST_PENDING`.
- **Manifest:** BCBCTI's manifest lists the exact version with TAR
  `urn:tar:eip155.31337:0x5fbdb2315678afecb367f032d93f642f64180aa3`, version 1.
- **Binding:** 6b is `INDETERMINATE` (`OBSERVED_PENDING_M12_REGISTRY_AND_CHAIN_VERIFICATION`). The TAR is not yet
  verified against the Registry and chain.
- **Afterwards:** the WRITE lines were removed.

Evidence: [BCBCTI_PRODUCT_SUBMISSION_GENUINE_V4](../evidence/BCBCTI_PRODUCT_SUBMISSION_GENUINE_V4/README.md) and
[VSCODE/AUTH06](../evidence/VSCODE/AUTH06/README.md).

**AUTH-05, 11 December 2026, on v3: PARTIAL.** The submission was accepted and the chain shows 1 contract creation.
Status and manifest were not reconciled within the run: BCBCTI Production reconciles every 5 minutes, and the
laboratory stopped about 70 s after the dispatch. Evidence:
[BCBCTI_PRODUCT_SUBMISSION_GENUINE](../evidence/BCBCTI_PRODUCT_SUBMISSION_GENUINE/README.md).

## Genuine run C (Etherlink Shadownet testnet): complete on v5 (AUTH-09); PARTIAL on v3 (AUTH-04) and v4 (AUTH-07)

**AUTH-09, 12 December 2026, on v5: complete.** Profile TAR `urn:tar:eip155.127823:0xcb987799…0555` (block
7805125) and manifest TAR `urn:tar:eip155.127823:0x0c365ef3…5b59` (block 7805128); the Registry answered 201 for
both. 38 steps, 0 failures; the standalone verifier returned `VERIFIED` (exit 0, `genuine_anchoring` true) under
`PUBLIC_TESTNET_DEPTH` (3 confirmations, not finality). The Registry's chain URL pointed at the loopback receipt
relay (`infrastructure/compellio/testnet/receipt_relay.py`), which only delays a null receipt answer; it held
nothing in this run. The key stayed outside the repository. Evidence:
[COMPETITION_TESTNET_V5](../evidence/COMPETITION_TESTNET_V5/README.md) and [VSCODE/AUTH09](../evidence/VSCODE/AUTH09/README.md).

The two earlier runs below used wallet `0x6a974aa27ffb3979649d6dae3534ce42d5585a3f`, the pinned Registry and the outbound fixture
variant. Each created one genuine TAR contract on Shadownet (chain 127823), and neither completed the binding.
The AUTH-07 cause is now located: the pinned Registry reads the deployment receipt once, 4 s after sending
(`TARContract.DeployAsync`, lines 116–130), and dereferences a null receipt on a slow chain.

**AUTH-07, 12 December 2026, on v4: PARTIAL.**
- **What the Registry did.** The genuine Compellio Registry sent the deployment transaction, which succeeded on
  chain: contract `0xaf3b6b9b41c13c1c39028e6d7a4843451e2ad908`, block 7801841, transaction
  `0x192689dd…943d`. The Registry then failed with `NullReferenceException` in `TARContract.DeployAsync` (line 130)
  and answered HTTP 500 "Contract deployment failed ... enough funds". The wallet had 4.86 XTZ. The cause inside
  the Registry is not confirmed. The same call succeeded in AUTH-04.
- **The orphan TAR.** `getChecksum(0)` equals the profile payload's SHA-256: the orphan TAR commits exactly
  VERITRACE's profile payload, and the Registry did not record it.
- **What VERITRACE did.** It did not resend. It stopped at `MANUAL_REVIEW` / `EFFECT_NOT_LOCATED_NONEXECUTION_UNPROVEN`,
  because the Registry holds no record to bind. This is the designed fail-closed path.
- **What follows.** No manifest TAR, no record and no verifier run. The wallet nonce went from 1 to 2.
- **Explorer.** The transaction and contract pages each returned 200.

Evidence: [COMPETITION_TESTNET_V4](../evidence/COMPETITION_TESTNET_V4/README.md) and
[VSCODE/AUTH07](../evidence/VSCODE/AUTH07/README.md).

**AUTH-04, 12 December 2026, on v3: PARTIAL.** It created one profile TAR, contract `0xf2e45e8b…5dc3` in block
7800786. Step 5d stopped because the public node refused `eth_getLogs` from block 0. That was a product defect, and
v4 fixes it with a bounded scan (IO4: capped simulated Shadownet 39/0). Evidence:
[COMPETITION_TESTNET](../evidence/COMPETITION_TESTNET/README.md).

## Genuine run A (TAR Profile): done on 11 December 2026 under AUTH-03

`competition_genuine_run.sh` ran once on `veritrace-challenge3-submission-v2` (`3ff008c`, product tree `d05f4a4`). It
ran with `VERITRACE_GENUINE_TAR_PROFILE=1` and `RECORD_DIR=../docs/evidence/COMPETITION_GENUINE_PROFILE`, in a
disposable laboratory: the pinned Registry image and Anvil 1.5.1 on chain 31337, loopback only, in the VS Code
fixture. A TEST DOUBLE rehearsal ran first. It refused at the guarded preflight with 0 TAR posts, and its procedure
passed 39/0, with steps 5c, 5d, 7a and 10d passing.

Results:
- preflight: every check OK;
- workflow: 38 steps, 0 failures;
- profile TAR `urn:tar:eip155.31337:0x5fbdb2315678afecb367f032d93f642f64180aa3` v1, block 1;
- manifest TAR `urn:tar:eip155.31337:0xe7f1725e7734ce288f8367e1bb143e90bb3f0512` v1, block 2; its `@context` is
  the profile TAR;
- independent verifier: VERIFIED, exit 0;
- `profile_reference`: VALID;
- `genuine_label_supported: true`.

The profile TAR's URN string equals the AUTH-02 manifest TAR's, because each disposable chain starts empty. The
genesis and transaction hashes differ.

**AUTH-03:** the chain afterwards shows 2 contract creations, so 2 of 2 TAR creations are used and none remain.

**AUTH-02:** its records, the WP8 marker and `COMPETITION_GENUINE/` are unchanged; the harness hashed them before
and after.

**Where the evidence is:**
- [COMPETITION_GENUINE_PROFILE](../evidence/COMPETITION_GENUINE_PROFILE/README.md), with its run context and the
  verbatim authorization;
- [VSCODE/AUTH03](../evidence/VSCODE/AUTH03/README.md), with the rehearsal, the run and the harness.

## Genuine product run (D-05): done on 10 December 2026 under AUTH-02

`competition_genuine_run.sh` ran once on the first tag (`c4bc920`), against a disposable laboratory. The laboratory used the pinned
Registry image and a local Anvil chain, loopback only, in the VS Code fixture. Results:

- preflight: every check OK;
- workflow: 34 steps, 0 failures;
- TAR `urn:tar:eip155.31337:0x5fbdb2315678afecb367f032d93f642f64180aa3` v1, block 1;
- independent verifier: VERITRACE VERIFIED, exit 0.

**AUTH-02:** 1 of 2 TAR creations used; the remaining one is not used.

**AUTH-01:** both its allowances were consumed earlier, and it was not touched.

**Where the evidence is:** the record and run context are in
[COMPETITION_GENUINE](../evidence/COMPETITION_GENUINE/README.md), and the rehearsals and tools in
[VSCODE/WP8](../evidence/VSCODE/WP8/README.md). The report bullet "Product workflow on the genuine Registry"
carries the TAR, block and transaction. The earlier TEST DOUBLE rehearsal stays in
[COMPETITION_REHEARSAL](../evidence/COMPETITION_REHEARSAL/README.md).

## Decisions only the developer can make

| ID | Decision | Options | Effect |
|---|---|---|---|
| AUTH-01 | Conditional allowance of up to two genuine workflow TARs on the retained local Registry and Anvil | Record the owner's exact authorization in the run's `AUTHORIZATION.txt` and observe all stop rules | The exact published C0 and the new laboratory must pass preflight before execution |
| ID-01 | Applicant identity for the report table (D-01) | Team name, members and roles, one contact email; eligibility (Kosovo residency, one team per person) | Report cannot be submitted without it |
| CR-07 | Verifier behaviour for a JCS-equivalent manifest | **Implemented as option (a)** on `feature/veritrace-phase-completion` (BB-03 24/24 PASS); confirm or revert | Confirmation |
| CR-09 / PD-04 | Encryption at rest for vault objects | **Laboratory encryption implemented** (AES-256-GCM, lab key, `LAB_ONLY_NOT_PD04`); production key custody still needs PD-04 | Confirm the laboratory exception |
| CR-11 | Approved API quota, latency envelope, RPO/RTO | The laboratory quota default is 600 requests/min per caller, burst 120 | Lets F05 judge SC-10, BB-18 and EXP-12 |

## Changes made on this branch

- F04 components `vault_guard` and `inventory` restored (declared but missing); the F04 suite goes from a
  collection error to 44/44 and F05 SC-20 to PASS.
- Guarded genuine-run script and sanitized record tool, with 16 tests and a labelled TEST DOUBLE rehearsal.
- F05 harness runs before and after the fix: [F05_INTEGRATED_RUN](../evidence/F05_INTEGRATED_RUN/README.md).
- E01/E02 commercialization records brought onto the branch; report filled in the official template.
- Product suite: 557/557 on a real PostgreSQL 16 lab; e2e 42/42 against the TEST DOUBLE.

## Changes on `feature/veritrace-phase-completion` (9 December, afternoon)

- Verifier: H_M over JCS(M) (CR-07a). BB-03 PASS.
- Vault: laboratory encryption at rest for originals, derived artifacts and packages; migration 0013.
- API: per-caller general quota (SC-10).
- Incidents: durable SM-09 lifecycle, list route, refusals audited durably.
- F05 run D: 1,457 cases, **1,442 PASS, 0 FAIL**, 14 BLOCKED, 1 NOT_VERIFIED. Suite 589/589 with and without
  vault encryption; e2e 42/42 with encryption on; F04 44/44.
- Report rebuilt (3 pages) with these figures; [40-phase reconciliation](../architecture/PHASE_STATUS_RECONCILIATION.md).
