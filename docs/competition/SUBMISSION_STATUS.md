# BlockJump Challenge 3 — submission status

Deadline: **Sunday 13 December 2026, 23:59 CET** (Challenge v1.2). Plan to submit by midday on the 13th.
Official files re-verified on 9 December 2026: Challenge v1.2 `9335B52C…F9DF`, Template v1.2 `E822DE6B…1B54`,
Guide v1.1 `A19211EA…F742` all match [the source register](../governance/SOURCE_REGISTER.md) (closes D-06).

Nothing has been submitted, no repository permission was changed and nobody outside the project was contacted.

## Deliverables

| Required | State | Where | Remaining |
|---|---|---|---|
| Report, ≤ 4 pages, official template, PDF | Filled template renders to **3 pages** | [report/VERITRACE_PoC_Report.docx](report/VERITRACE_PoC_Report.docx); text in [report/content.py](report/content.py) | Fill the yellow placeholders, rebuild, export to PDF |
| Code repository, Compellio access if private | Intended submission branch `integration/veritrace-total-remediation`, with reviewer instructions in the root README | — | Qualify and authorize submission, then establish reviewer access (D-03) |
| Demo video, ≤ 2:00, working PoC | Shot list ready | [storyboard](../commercialization/DEMO_STORYBOARD.md) | Record, export, upload, test the link (D-04) |
| Registry API integration (no score without it) | Genuine Registry and BCBCTI proven in the native laboratory (P04.01–P04.02.02); integrated product proven against the labelled TEST DOUBLE | [P04.01](../reports/P04.01_ENGINEERING_REPORT.md), [P04.02.02](../reports/P04.02.02_ENGINEERING_REPORT.md) | One guarded genuine product run (D-05) |

Rebuild the report after editing `content.py`. Every figure must come from the exact frozen candidate (the
Cloud head's 641/641, 42/42 and 1,442/1,457 are not results of the cumulative branch):

```bash
python3 docs/competition/report/build.py <official template v1.2>.docx VERITRACE_PoC_Report.docx \
  "F05_CASES=<cases on the final candidate>" "F05_PASS=<passing cases on the final candidate>"
```

## Genuine product run (D-05)

On the Codex Local workstation with the pinned Registry and Anvil running and `upstream.env` declaring
`GENUINE_LAB` with batch anchoring off:

```bash
cd product
VERITRACE_GENUINE_WRITE_AUTHORIZATION="$(cat /path/to/owner-authorization.txt)" scripts/competition_genuine_run.sh
```

AUTH-01 permits at most two local genuine TAR creations in total, subject to the exact published, qualified C0
checkpoint, the new-laboratory requirement and all owner stop rules. The script attempts one manifest TAR per
invocation. The historical calibration and workflow allowances were both consumed. A TEST DOUBLE rehearsal is in
[COMPETITION_REHEARSAL](../evidence/COMPETITION_REHEARSAL/README.md). Copy the TAR ID, version, block and
transaction from the generated README into the report bullet "Product workflow on the genuine Registry".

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

## Changes on `feature/veritrace-cloud-phases` (9 December, evening)

Every change starts from a reproduced problem with before/after evidence; see
[the problem register](../problems/CLOUD_PROBLEM_REGISTER.json) (PRB-CL-01..25) and
[the integration inventory](../handoff/CLOUD_PHASES_INTEGRATION_INVENTORY.md).

- **P25:** durable alert lifecycle and windowed detection. Handoff recipients must be distinct eligible principals,
  and an approved handoff reaches MEC05 custody only with a separate custodian and the recipient's acceptance.
- **P27:** durable CTI activation and matching. The collection audience is enforced on matches (a TLP leak was
  fixed), CAP-17-03 grants are available, and TLP:RED is explicitly BLOCKED (contract proposal for the integration
  owner).
- **P28:** read-only BCBCTI status, manifest and content-addressed artifact checks, against a TEST DOUBLE only.
- **P26:** EXP-05 synthetic pilot, then a preregistered sensitivity analysis. A fixed 40 s window does as well or
  better than the adaptive window under the synthetic model, so the pilot is not general evidence. PD-08 stays
  open.
- **P18:** upload staging is sealed with a per-upload in-memory key, closing the plaintext window that Codex
  reproduced at C0.
- **Qualification:**
  - suite 641/641 with and without vault encryption;
  - e2e 42/42 with encryption on;
  - F05 run E: 1,457 cases, 1,442 PASS, 0 FAIL.
- **Blocker before freezing a submission candidate (PRB-CL-25, integration owner).** F04 is 40/44 on C0 as
  published, from the shared login accounting, so F05 control SC-20 FAILS. The report carries a highlighted
  placeholder until the suite is 44/44 on the final build.
