# Phase status reconciliation — 40 roadmap phases (9 December 2026 CET)

**For developer review. Nothing here changes a canonical status.** `ENGINEERING_ROADMAP.json` still holds the
approved statuses; most of them predate the MEC, F and SOC-CTI tracks. This page sets each canonical status
beside the observed state on `feature/veritrace-phase-completion@8907e45`, the evidence for it, and who can
close what remains. Approving a status change is a developer decision under the engineering governance.

Observed-state vocabulary: **ACCEPTED** (canonical gate passed), **LAB_VERIFIED** (implemented, tests and an
evidence run on the integrated build, not formally accepted), **PARTIAL** (part of the phase exists),
**RESEARCH** (prototype outside the product), **NOT_STARTED**.

Owners of the remaining work: **C** Claude Cloud (code and tests here), **X** Codex Local (genuine
services, see the [work order](../handoff/CODEX_LOCAL_PHASE_UNBLOCK_HANDOFF.md)), **D** developer decision,
**H** independent humans.

| Phase | Canonical | Observed | Evidence | Remaining | Owner |
|---|---|---|---|---|---|
| P01 Official challenge analysis | DOCUMENTATION_GATE_PASSED | ACCEPTED | P01.00 report; official hashes re-verified 9 Dec | — | — |
| P02 External API specification | PARTIAL | PARTIAL | 10 of 19 contract occurrences resolved natively | 9 open occurrences; Registry RFC 8785 clarification | X, D |
| P03 Compellio sandbox | BLOCKED | PARTIAL | Native Registry, Anvil, BCBCTI, Explorer (P03.08–P03.09) | Container deployment; Docker storage recovery (DEFERRED) | X, D |
| P04 Compellio integration proof | BLOCKED | PARTIAL | 29 genuine transactions (P04.01–P04.02.02) | Genuine run of the integrated product (C1); P04.03 | X, D |
| P05 Scientific literature review | DESIGN_RECONCILED | ACCEPTED | P05.01 gate passed for research design | — | — |
| P06 Competitor analysis | PLANNED | PARTIAL | P06.00/P06.01; E01 market analysis | AC-P06-09 recipient verification; customer interviews | D, H |
| P07 Product specification | PLANNED | ACCEPTED (spec) | 34/34 P07 criteria | — | — |
| P08 User stories | PLANNED | ACCEPTED (spec) | 36/36 P08 criteria | — | — |
| P09 Acceptance criteria | PLANNED | PARTIAL | Behavioral scenarios, F05 harness | Canonical entry gate is P04 | X |
| P10 Engineering environment | PLANNED | LAB_VERIFIED | Locks, lab scripts, 589-test suite, F05 harness | PostgreSQL ≥ 16.16 (C5); CI outside the lab | X |
| P11 Database foundation | PLANNED | LAB_VERIFIED | Migrations 0001–0013, FORCE RLS | — (formal acceptance) | D |
| P12 Identity and authentication | PLANNED | LAB_VERIFIED | Sessions, throttle, F04 suite | SC-02 expiry/revocation cases | C |
| P13 Multi-tenancy and authorization | PLANNED | LAB_VERIFIED | Role matrix, uniform 404, BB-12 | Generic M03 grants and approvals | C |
| P14 Secure collectors | PLANNED | LAB_VERIFIED | MEC06 enrollment and signed intake | Real collector deployment | X |
| P15 Evidence ingestion | PLANNED | LAB_VERIFIED | Exact-byte intake, replay identity | — | — |
| P16 Hashing and signatures | PLANNED | LAB_VERIFIED | EXP-01–04 PASS; Wycheproof vectors | PD-04 production keys | D |
| P17 Hash chains and Merkle trees | PLANNED | LAB_VERIFIED | Signed checkpoints, RFC 9162 batches | — | — |
| P18 Evidence vault | PLANNED | LAB_VERIFIED | **Encryption at rest (lab key), 9 Dec**; F05 canary not found | Retention (SC-18); PD-04 key custody | C, D |
| P19 Digital forensics | PLANNED | LAB_VERIFIED | MEC05 workflow 28/28 | Signed findings (PD-04); incident link | D |
| P20 Provenance graph | PLANNED | LAB_VERIFIED | Engine G persisted | Tombstone/withheld projection (PD-02) | D |
| P21 Chain of custody | PLANNED | LAB_VERIFIED | SM-07 with independent approval | Receipt attestation (PD-02) | D |
| P22 Registry gateway | PLANNED | LAB_VERIFIED (double) | Gateway rules 1–6, e2e 42/42 | Genuine run of this build (C1) | X |
| P23 Registry recovery | PLANNED | LAB_VERIFIED (double) | Read-only reconciliation, requalification | Genuine outage evidence | X |
| P24 Independent verification | PLANNED | LAB_VERIFIED | **BB-03 and BB-04 PASS, 9 Dec** | Genuine verify-commitment (C1) | X |
| P25 SOC/SIEM engine | PLANNED | PARTIAL | Event intake, rules, alerts; **incident lifecycle and list, 9 Dec** | Event/alert list views; SOC dashboard data | C |
| P26 Missing evidence detection | PLANNED | PARTIAL | Engine H replay boundary | EXP-05 evaluation and comparator | C, H |
| P27 Cyber threat intelligence | PLANNED | PARTIAL | CTI intake with version quarantine | Correlation, queries, EXP-09 adjudication | C, H |
| P28 BCBCTI integration | PLANNED | PARTIAL | Genuine BCBCTI in the lab; product GET-only client | Genuine read through the product (C4); write path | X, C |
| P29 Machine learning | PLANNED | PARTIAL | Evidence-bound ML availability; B01 research | EXP-10 on gated datasets | C, H |
| P30 NLP | PLANNED | RESEARCH | B02 prototype | Product wiring and evaluation | C |
| P31 LLM and RAG | PLANNED | RESEARCH | B03 prototype; F04 ai_guard | Model runtime; EXP-11 two human adjudicators | C, H |
| P32 Cyber Trust Intelligence Engine | PLANNED | PARTIAL | F01 engines wired into the product | Integrated scoring evaluation | C |
| P33 Frontend | PLANNED | PARTIAL | React console: 2 live, 8 partial, 6 without backend | Bind the new incident routes; rebuild needs package network | C |
| P34 End-to-end integration | PLANNED | PARTIAL | One integration branch; F05 freeze class still pre-final | Final freeze after C1 | X, D |
| P35 Security hardening | PLANNED | PARTIAL | F04 44/44; strict JSON; vault encryption; API quota | TLS (SC-01), containers (SC-14), key rotation (SC-17) | C, X, D |
| P36 Scientific validation | PLANNED | PARTIAL | EXP-01–04 PASS | EXP-05–12 need data, comparators, adjudicators | H, D |
| P37 Performance and recovery | PLANNED | PARTIAL | Recovery 14/14; bounded load | Approved latency, RPO and RTO (CR-11) | D |
| P38 Independent black-box evaluation | PLANNED | PARTIAL | AI harness: 1,442 PASS, 0 FAIL of 1,457 | Independent human evaluator | H |
| P39 Commercial strategy and report | PLANNED | PARTIAL | E01/E02; report in the official template | Customer discovery; identity table | D |
| P40 Final demo and submission | PLANNED | PARTIAL | Submission branch, reviewer README | Genuine run (C1), video (C3), repository access | X, D |

**Summary.** 4 phases are accepted at their canonical gate (P01, P05, P07 and P08 at specification level).
15 are laboratory-verified on the integrated build and await formal acceptance or genuine-service evidence. 19
are partial and 2 are research prototypes. None is NOT_STARTED. The genuine run (C1) alone moves P04, P22, P23,
P24 and P40 forward; independent humans (H) are the only path for P36 and P38.

Proposed decision for the developer: approve recording the "Observed" column as an additional, non-canonical
field in `ENGINEERING_ROADMAP.json` (`observedState`, `observedEvidence`), leaving `status` as approved.
