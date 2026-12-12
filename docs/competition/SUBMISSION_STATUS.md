# BlockJump Challenge 3 — submission status

Deadline: **Sunday 13 December 2026, 23:59 CET** (Challenge v1.2). Plan to submit by midday on the 13th.
Official files re-verified on 9 December 2026: Challenge v1.2 `9335B52C…F9DF`, Template v1.2 `E822DE6B…1B54`,
Guide v1.1 `A19211EA…F742` all match [the source register](../governance/SOURCE_REGISTER.md) (closes D-06).

Nothing has been submitted.
- **Repository access** (owner, 12 December 2026): the repository stays private. The owner invited the Compellio
  reviewer account `oic2026-compellio` as a collaborator, as the organizer notice of 2 December asks
  ([ORGANIZER_NOTICES.md](ORGANIZER_NOTICES.md)). The permission is `write`, the only collaborator permission GitHub
  offers on a personal repository.
- **Default branch** (owner): switched to `integration/veritrace-total-remediation`.
- **Checked by VS Code, read-only, through the GitHub API on 12 December:**
  - the repository is private;
  - the default branch is `integration/veritrace-total-remediation`;
  - the invitation exists (created 08:59:56 UTC);
  - `oic2026-compellio` is not yet in the collaborators list.

VS Code changed no repository setting and contacted nobody outside the project.

## Deliverables

| Required | State | Where | Remaining |
|---|---|---|---|
| Report, ≤ 4 pages, official template, PDF | Rebuilt on 12 December from `content.py`. It covers the v4 tag, the genuine BCBCTI submission (AUTH-06, 10/0) and the two PARTIAL Shadownet runs, and states the repository access. **One highlighted field remains: the demo video URL.** **Not rendered:** this host has no LibreOffice, Word or pandoc. By a count of the document text, it has 1,518 words in 50 paragraphs and one figure, against 1,397 words for the v3-era build by the same count. The last rendered build had 1,162 words and was 3 pages, so the page count must be checked. | [report/VERITRACE_PoC_Report.docx](report/VERITRACE_PoC_Report.docx); text in [report/content.py](report/content.py); [traceability](TRACEABILITY.md) | OWNER: add the video URL, rebuild, export the PDF and confirm it is at most 4 pages. If it runs over, shorten `content.py`, not the evidence. |
| Code repository, Compellio access if private | Four tags on `integration/veritrace-total-remediation` (see [Tags](#tags)): `veritrace-challenge3-submission` (`c4bc920`), `-v2` (`3ff008c`), `-v3` (`afda8e2`) and `-v4` (`ae97db9`), all pushed. Private repository; `oic2026-compellio` invited on 12 December 2026 (owner); default branch `integration/veritrace-total-remediation` (owner). Reviewer guide [REVIEWERS.md](../../REVIEWERS.md) | [Access note draft](COMPELLIO_INVITATION.md) | OWNER: confirm that `oic2026-compellio` accepted the invitation (D-03) |
| Demo video, ≤ 2:00, working PoC | Script for tag v4 and the recorded genuine runs. Cards regenerated for v4 with `--bcbcti-recorded` only | [VIDEO_SCRIPT.md](VIDEO_SCRIPT.md), [video/cards/](video/cards/) | OWNER: record, export, upload and test the link (D-04) |
| Registry API integration (no score without it) | **Genuine product run done on the first tag, `c4bc920` (D-05, AUTH-02).** v2 did not repeat it. **Genuine run A (TAR Profile) done on v2 (AUTH-03).** **Genuine BCBCTI product submission done on v4 (AUTH-06): 10 steps, 0 failures**; the TAR it names is not yet verified (M12). **Shadownet: two genuine writes (AUTH-04 on v3, AUTH-07 on v4), PARTIAL**; neither completed the binding. Earlier genuine Registry and BCBCTI laboratory runs: P04.01–P04.02.02 | [COMPETITION_GENUINE](../evidence/COMPETITION_GENUINE/README.md), [P04.01](../reports/P04.01_ENGINEERING_REPORT.md), [P04.02.02](../reports/P04.02.02_ENGINEERING_REPORT.md) | OWNER: ask whether a local chain is enough ([support-channel draft](SUPPORT_CHANNEL_QUESTION.md), Q11) |

Rebuild the report after editing `content.py`. The official template is not in Git; see
[docs/official/README.md](../official/README.md) and the [source register](../governance/SOURCE_REGISTER.md).
`build.py` refuses any file other than SHA-256 `E822DE6B…1B54`. The F05 figures are from run E in
[F05_INTEGRATED_RUN](../evidence/F05_INTEGRATED_RUN/README.md).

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
- No further genuine write is authorized.

The `GENUINE_RUN_ATTEMPTED` markers of WP8 and AUTH-03 to AUTH-07, the AUTH-02 records and `COMPETITION_GENUINE/` stay unchanged.

## Genuine run B (BCBCTI product submission): 10/0 on v4 under AUTH-06; PARTIAL on v3 under AUTH-05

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

## Genuine run C (Etherlink Shadownet testnet): PARTIAL on v3 (AUTH-04) and on v4 (AUTH-07)

Both runs used wallet `0x6a974aa27ffb3979649d6dae3534ce42d5585a3f`, the pinned Registry and the outbound fixture
variant. Each created one genuine TAR contract on Shadownet (chain 127823), and neither completed the binding.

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
