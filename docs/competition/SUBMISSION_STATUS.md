# BlockJump Challenge 3 — submission status

Deadline: **Sunday 13 December 2026, 23:59 CET** (Challenge v1.2). Plan to submit by midday on the 13th.
Official files re-verified on 9 December 2026: Challenge v1.2 `9335B52C…F9DF`, Template v1.2 `E822DE6B…1B54`,
Guide v1.1 `A19211EA…F742` all match [the source register](../governance/SOURCE_REGISTER.md) (closes D-06).

Nothing has been submitted, no repository permission was changed and nobody outside the project was contacted.

## Deliverables

| Required | State | Where | Remaining |
|---|---|---|---|
| Report, ≤ 4 pages, official template, PDF | Rebuilt on 11 December from `content.py` for both tags and run A, with five highlighted `[OWNER: …]` fields: identity, repository access and video URL. **Not rendered:** this host has no LibreOffice, Word or pandoc. The last rendered build (1,162 words) was 3 pages. This one has 1,407 words in 50 paragraphs: 173 words more than the 10 December build, which had 1,234 words in 48 paragraphs. It adds the v2 figures and the TAR Profile run. | [report/VERITRACE_PoC_Report.docx](report/VERITRACE_PoC_Report.docx); text in [report/content.py](report/content.py); [traceability](TRACEABILITY.md) | OWNER: fill the fields, rebuild, export the PDF and confirm it is at most 4 pages. If it runs over, shorten `content.py`, not the evidence. |
| Code repository, Compellio access if private | Two tags on `integration/veritrace-total-remediation` (see [Tags](#tags)): `veritrace-challenge3-submission` (`c4bc920`) and `veritrace-challenge3-submission-v2` (`3ff008c`), both pushed. Reviewer guide [REVIEWERS.md](../../REVIEWERS.md) | [Access note draft](COMPELLIO_INVITATION.md) | OWNER: visibility, default-branch setting and Compellio access (D-03) |
| Demo video, ≤ 2:00, working PoC | Script for the tag and the recorded genuine run | [VIDEO_SCRIPT.md](VIDEO_SCRIPT.md) | OWNER: record, export, upload and test the link (D-04) |
| Registry API integration (no score without it) | **Genuine product run done on the first tag, `c4bc920` (D-05, AUTH-02).** v2 did not repeat it. **Genuine run A (TAR Profile) done on v2 (AUTH-03).** BCBCTI submission and the Shadownet testnet were tested only against TEST DOUBLEs. Earlier genuine Registry and BCBCTI laboratory runs: P04.01–P04.02.02 | [COMPETITION_GENUINE](../evidence/COMPETITION_GENUINE/README.md), [P04.01](../reports/P04.01_ENGINEERING_REPORT.md), [P04.02.02](../reports/P04.02.02_ENGINEERING_REPORT.md) | OWNER: ask whether a local chain is enough ([support-channel draft](SUPPORT_CHANNEL_QUESTION.md), Q11) |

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

Genuine runs on v2 (A: TAR Profile, B: BCBCTI, C: Shadownet testnet) each need their own written authorization.
- **AUTH-03** (owner, 11 December 2026, 17:18 CET) authorizes run A only. It allows one disposable laboratory from
  the pinned image with Anvil 1.5.1 on chain 31337, at most 2 TAR creations (the evidence-manifest profile and
  one manifest), and no retry. Run A was made once and passed; both TAR creations were used (see below).
- **B and C are not authorized.**

The `GENUINE_RUN_ATTEMPTED` marker of WP8, the AUTH-02 records and `COMPETITION_GENUINE/` stay unchanged.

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
