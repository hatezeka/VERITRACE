# BlockJump Challenge 3 — submission status

Deadline: **Sunday 13 December 2026, 23:59 CET** (Challenge v1.2). Plan to submit by midday on the 13th.
Official files re-verified on 9 December 2026: Challenge v1.2 `9335B52C…F9DF`, Template v1.2 `E822DE6B…1B54`,
Guide v1.1 `A19211EA…F742` all match [the source register](../governance/SOURCE_REGISTER.md) (closes D-06).

Nothing has been submitted, no repository permission was changed and nobody outside the project was contacted.

## Deliverables

| Required | State | Where | Remaining |
|---|---|---|---|
| Report, ≤ 4 pages, official template, PDF | Filled template renders to **3 pages** | [report/VERITRACE_PoC_Report.docx](report/VERITRACE_PoC_Report.docx); text in [report/content.py](report/content.py) | Fill the yellow placeholders, rebuild, export to PDF |
| Code repository, Compellio access if private | Submission branch `feature/veritrace-competition-finalization` with reviewer run instructions at the top of the root README | — | Tag the final commit; make it the default branch or merge to `main`; grant Compellio read access (D-03) |
| Demo video, ≤ 2:00, working PoC | Shot list ready | [storyboard](../commercialization/DEMO_STORYBOARD.md) | Record, export, upload, test the link (D-04) |
| Registry API integration (no score without it) | Genuine Registry and BCBCTI proven in the native laboratory (P04.01–P04.02.02); integrated product proven against the labelled TEST DOUBLE | [P04.01](../reports/P04.01_ENGINEERING_REPORT.md), [P04.02.02](../reports/P04.02.02_ENGINEERING_REPORT.md) | One guarded genuine product run (D-05) |

Rebuild the report after editing `content.py`:

```bash
python3 docs/competition/report/build.py <official template v1.2>.docx VERITRACE_PoC_Report.docx \
  "F05_CASES=1,457" "F05_PASS=1,436"
```

## Genuine product run (D-05)

On the Codex Local workstation with the pinned Registry and Anvil running and `upstream.env` declaring
`GENUINE_LAB` with batch anchoring off:

```bash
cd product
VERITRACE_GENUINE_WRITE_AUTHORIZATION="<developer, date, 1 workflow TAR>" scripts/competition_genuine_run.sh
```

It stops before any write unless readiness reports the genuine laboratory with pinned chain trust, writes exactly
one manifest TAR, verifies it independently and writes `docs/evidence/COMPETITION_GENUINE` only if every check
holds. A TEST DOUBLE rehearsal of the same procedure is in
[COMPETITION_REHEARSAL](../evidence/COMPETITION_REHEARSAL/README.md). Copy the TAR ID, version, block and
transaction from the generated README into the report bullet "Product workflow on the genuine Registry".

## Decisions only the developer can make

| ID | Decision | Options | Effect |
|---|---|---|---|
| AUTH-01 | Authorize one genuine workflow TAR on the local Anvil chain for D-05 and the video | Yes, recorded in the run's `AUTHORIZATION.txt` / No, use recorded P04 evidence and the fallback wording | Without it, the video cannot show the product writing to the genuine Registry |
| ID-01 | Applicant identity for the report table (D-01) | Team name, members and roles, one contact email; eligibility (Kosovo residency, one team per person) | Report cannot be submitted without it |
| CR-07 | Verifier behaviour for a JCS-equivalent but re-formatted manifest | (a) recompute H_M = SHA-256(JCS(M)) so equivalent renderings verify; (b) approve the current strict canonical-bytes package profile as a recorded deviation | Closes BB-03 and SC-09 either way; (b) needs no code change |
| CR-09 / PD-04 | Encryption at rest for vault objects | Implement with an approved key-custody policy after the competition / record an approved laboratory exception now | Closes SC-06; the report already states it as a limitation |

## Changes made on this branch

- F04 components `vault_guard` and `inventory` restored (declared but missing); the F04 suite goes from a
  collection error to 44/44 and F05 SC-20 to PASS.
- Guarded genuine-run script and sanitized record tool, with 16 tests and a labelled TEST DOUBLE rehearsal.
- F05 harness runs before and after the fix: [F05_INTEGRATED_RUN](../evidence/F05_INTEGRATED_RUN/README.md).
- E01/E02 commercialization records brought onto the branch; report filled in the official template.
- Product suite: 557/557 on a real PostgreSQL 16 lab; e2e 42/42 against the TEST DOUBLE.
