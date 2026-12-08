# VERITRACE FOUNDATION.CLOSEOUT — qualification package

Branch `qualification/veritrace-foundation-closeout`, created from `28968c9e35f5a7b7231825e94e3bf8bea0950558` (main = feature/veritrace-v0-foundation). Architecture V3.0. Prepared 8 December 2026.

**This package changes no phase status.** P01, P05, P07 and P08 are formally accepted and were not repeated. P02, P03, P04, P06, P09 and P10 are prepared for closure; every promotion below is a candidate that needs the named owner decision. No external system was written, no vendor or Compellio contact was made, no shared CI and no other branch was modified, and no unpublished Codex evidence was assumed.

## Contents

| Deliverable | File |
|---|---|
| Phase-closure matrix | [PHASE_CLOSURE_MATRIX.md](PHASE_CLOSURE_MATRIX.md) |
| P02–P04 criterion-to-evidence map | [p02-p04/P02_P04_CLOSURE.md](p02-p04/P02_P04_CLOSURE.md), [JSON](p02-p04/CRITERION_EVIDENCE_MAP.json) |
| P06 preservation | [p06/P06_PRESERVATION.md](p06/P06_PRESERVATION.md) |
| P09 acceptance baseline and traceability | [p09/P09_ACCEPTANCE_BASELINE.md](p09/P09_ACCEPTANCE_BASELINE.md), [JSON](p09/P09_ACCEPTANCE_BASELINE.json), [465-row CSV](p09/P09_ACCEPTANCE_TRACEABILITY.csv), [generator](p09/build_acceptance_baseline.py) |
| P10 engineering-environment qualification | [p10/P10_ENGINEERING_ENVIRONMENT_QUALIFICATION.md](p10/P10_ENGINEERING_ENVIRONMENT_QUALIFICATION.md), [tools](p10/tools), [entry points](p10/entry_points.json), [CI candidates](p10/ci-candidates), [executed results](p10/results) |
| Owner decision register | [decisions/DECISION_REGISTER.md](decisions/DECISION_REGISTER.md), [JSON](decisions/DECISION_REGISTER.json) |
| Source disagreements | [SOURCE_DISAGREEMENTS.md](SOURCE_DISAGREEMENTS.md) |
| Evidence requests | [EVIDENCE_REQUESTS.md](EVIDENCE_REQUESTS.md) |
| Evidence index (exact commits and SHA-256 of every cited file) | [EVIDENCE_INDEX.json](EVIDENCE_INDEX.json) |
| Publication review | [PUBLICATION_REVIEW.json](PUBLICATION_REVIEW.json), [SHA256SUMS](SHA256SUMS) |

## Where V0.0 stands

| Phase | Canonical | Candidate after decisions only |
|---|---|---|
| P02 | 28 PASS / 2 PARTIAL | 29 / 1 |
| P03 | 25 PASS / 11 PARTIAL | 30 / 6 |
| P04 | 4 PASS / 10 FAIL / 1 PARTIAL / 1 UNEXECUTED (16 cases) | unchanged; FAILs preserved, closure needs dispositions plus two authorized runs |
| P06 | 31 PASS / 1 PARTIAL | unchanged (AC-P06-09) |
| P09 | NOT_READY (P04 prerequisite) | baseline complete: 63 / 104 / 465, full coverage |
| P10 | PLANNED | foundation 31/31 PASS; product suite 502/502 twice; 9 suites need hash-locked provisioning |

## Shortest evidence-backed path to closing V0.0

1. **Decide, no execution:** V0-01 to V0-09 and V0-15. Effect: P02 29/1, P03 30/6, contract ledger 18 resolved / 1 open, and a disposition rule for the nine upstream JCS failures and the historical T01 failure. Policy decisions PD-01..PD-08 are not needed for V0.0 if V0-15 is approved.
2. **Authorize two bounded laboratory runs (V0-10):** C02-T02I with an added update-during-outage case, and C02-W01, in a fresh isolated project with synthetic data and a local chain, plus one canonical T01 on the selected BCBCTI image. This closes the last unexecuted P04 case, the T02 remainder and REG03.1.
3. **Close the provenance items:** build the Explorer image from the pinned source and audited patch (V0-12) and revise the compose publication design (V0-13). With V0-04 and V0-07 this can take P02 to 30/30, and it leaves P03 with only the Windows-specific criteria.
4. **Windows host (longest item, V0-11):** complete the P03.05 restoration prerequisites — independent encrypted destination, consistent backups, verified restores, owner approvals, CET window — then verify AC-P03-05, 06, 07, 14 and 29. The only way to skip this is an explicit scope change, which this package does not recommend.
5. **Accept P04**, then authorize P09 using the prepared baseline, then P10 after approving provisioning, CI and an integration line (V0-16) and running the candidates green.
6. **P06 (V0-14):** send the drafted Axon inquiry if authorized; carry AC-P06-09 to P39 if no attributable answer arrives. Optionally return the Codex Local genuine block-2 artifacts (ER-01).

## Decisions needed from the owner

V0.0 closure path (detail and alternatives in the register): **V0-01** cloud-lab scope · **V0-02** AC-P02-18 and AC-P03-23 sufficiency · **V0-03** ledger meaning of RESOLVED · **V0-04** REG01.2 without a publisher signature · **V0-05** REG06.1 laboratory envelope · **V0-06** weight of out-of-protocol E3/E5/E6 evidence · **V0-07** BCBCTI runtime and integrated exception · **V0-08** Registry representation policy and J-case disposition · **V0-09** re-execution rule · **V0-10** authorize C02-T02I and C02-W01 · **V0-11** Windows restoration · **V0-12** Explorer artifact · **V0-13** compose design · **V0-14** AC-P06-09 · **V0-15** P09 acceptance units · **V0-16** P10 provisioning, CI and integration line.

Policy register (not on the V0.0 path): DR-01 identity and authority (PD-01) · DR-02 receipt attestation (PD-02) · DR-03 collector enrollment (PD-03) · DR-04 key custody, validity, trusted time, rotation and revocation (PD-04) · DR-05 retention and recovery targets (PD-02, PD-05) · DR-06 model policy (PD-06) · DR-07 hosting policy (PD-07) · DR-08 gap and batch timing (PD-08) · DR-09 mathematical and detection obligations · DR-10 OD-I-8 · DR-11 production confirmation policy.
