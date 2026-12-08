# V0.0 phase-closure matrix

Prepared 8 December 2026 against baseline `28968c9` (main = feature/veritrace-v0-foundation) and the support branches listed in [EVIDENCE_INDEX.json](EVIDENCE_INDEX.json). No phase status is promoted by this record. "Candidate" means the evidence supports a change if the named owner decision is taken.

Formally accepted, not reassessed here: **P01, P05, P07, P08**.

| Phase | Canonical denominator and status | Candidate after decisions only | Still needs execution or external input | Blocking decisions |
|---|---|---|---|---|
| **P02** External API documentation and specification | 30 criteria: **28 PASS / 2 PARTIAL** (AC-P02-18, AC-P02-23). Gate NOT_PASSED. Contract ledger 19 occurrences: 10 RESOLVED_NATIVE / 9 OPEN | **29 / 1** (AC-P02-18). Ledger **18 / 1** with V0-03, V0-04 and V0-05 | AC-P02-23: Explorer artifact image (V0-12) and compose publication revision (V0-13). Ledger REG03.1: protocol-conformant C02-T02I run | V0-02, V0-03, V0-04, V0-05, V0-07, V0-12, V0-13 |
| **P03** Compellio sandbox setup | 36 criteria: **25 PASS / 11 PARTIAL**. Gate NOT_PASSED | **30 / 6** (AC-P03-15, 16, 23, 24, 30) | AC-P03-05, 06, 07, 14, 29 need the Windows host after storage restoration (encrypted independent destination, consistent backups, verified restores, owner approvals, CET window). AC-P03-12 needs the Explorer image | V0-01, V0-02, V0-07, V0-11, V0-12, V0-13 |
| **P04** Compellio integration proof | 16 canonical cases: **4 PASS / 10 FAIL / 1 PARTIAL / 1 UNEXECUTED**. Gate NOT_PASSED | Unchanged counts. The 10 FAILs are preserved; 9 of them measure the pinned upstream and cannot change by re-execution | C02-T02I (interruption) and C02-W01 (serialized writers), one canonical T01 on the selected image, and the genuine block-2 workflow artifacts from Codex Local (ER-01) | V0-06, V0-07, V0-08, V0-09, V0-10 |
| **P06** Competitor analysis | 32 criteria: **31 PASS / 1 PARTIAL** (AC-P06-09). Gate NOT_PASSED | Unchanged | An attributable Axon statement (questions 1–4 and 8 of the existing draft) or an authorized witnessed assessment. No vendor was contacted | V0-14 |
| **P09** Acceptance criteria | No AC-P09 identifiers exist. Roadmap criterion: deliverable verified against linked requirements with dated evidence. Phase NOT_READY (canonical P04 prerequisite) | Baseline prepared: 63 requirements (13 competition-mandatory, 48 internal-mandatory), 104 stories, 465 scenarios, 921 scenario evidence items, 20 controls, 18 BB, 12 EXP, 7 gates; full coverage, 0 orphans | P04 closure, then explicit P09 authorization | V0-15 (and P04's) |
| **P10** Repository and engineering environment | Roadmap criterion only. Status PLANNED; depends on P09 | Foundation clean checkout **31 PASS / 0 FAIL** (1 INFO, 1 NOT_PRESENT for out-of-band official files). Entry points: product suite **502/502 twice** on fresh PostgreSQL 16 clusters; linux-lab 15/15 twice; 9 suites PREREQUISITE_MISSING offline | Hash-locked provisioning (wheelhouse or egress), CI adoption, integration line, then a green run on the approved runner | V0-16 |

## Critical path

P04 is the only phase whose closure needs new state-changing execution, and P09 → P10 cannot be authorized until P04 closes. P03's Windows criteria are the longest item but do not gate P04's case executions, which run in an isolated laboratory.

```
V0-01..V0-09 decisions ─┬─> P02 29/1 ─(V0-12, V0-13)─> P02 30/30
                        ├─> P03 30/6 ─(V0-11 restoration + V0-13, V0-12)─> P03 36/36
ER-01 Codex artifacts ──┤
V0-10 T02I + W01 ───────┴─> P04 dispositions complete ─> P09 (V0-15) ─> P10 (V0-16)
V0-14 ──> P06 31/32 carried to P39, or 32/32 on an attributable answer
```

Details: [P02–P04 map](p02-p04/P02_P04_CLOSURE.md) · [P06](p06/P06_PRESERVATION.md) · [P09](p09/P09_ACCEPTANCE_BASELINE.md) · [P10](p10/P10_ENGINEERING_ENVIRONMENT_QUALIFICATION.md) · [Decisions](decisions/DECISION_REGISTER.md) · [Disagreements](SOURCE_DISAGREEMENTS.md) · [Evidence requests](EVIDENCE_REQUESTS.md)
