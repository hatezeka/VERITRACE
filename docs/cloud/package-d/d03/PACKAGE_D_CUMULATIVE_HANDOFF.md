# Package D cumulative handoff (D01 + D02 + D03)

Package D prepares validation mechanisms. **It has executed nothing against the integrated VERITRACE product, because that product does not exist yet (P34 has not been reached).** The machine-readable view is `PACKAGE_D_VALIDATION_COVERAGE_MATRIX.json`.

## Where each sub-package lives

| Sub-package | Branch / commit | Code | Documents | Relationship |
|---|---|---|---|---|
| D01 Scientific validation | `claude/nice-dirac-5rvncf` @ `d9cf9f6b` (published) | `prototypes/validation/scientific/` | `docs/cloud/package-d/d01/` | branched from baseline `28968c9e` |
| D02 Black-box evaluation | `claude/kind-franklin-cn3oby` @ `a5db5bdf` (published) | `prototypes/validation/black-box/` | `docs/cloud/package-d/d02/` | branched from baseline; D01 is **not** an ancestor |
| D03 Security, performance, recovery, gates | `claude/peaceful-ptolemy-gzlkhz`, **uncommitted workspace** | `prototypes/validation/security-performance/` | `docs/cloud/package-d/d03/` | built on the baseline; publication not authorized |

The three sub-packages sit on separate branches and have disjoint paths. Combining them needs an authorized merge strategy; D03 merges nothing. D01 and D02 were read only, through `git show`, and were not modified.

## What is prepared

| Area | Mechanism | Units | Published or engineered result | Formal status |
|---|---|---|---|---|
| Scientific experiments (D01) | Experiment harnesses and oracles | **12** (EXP-01..EXP-12) | 197 tests; 67/67 faults; 24/24 mutants; 33 PASS / 1 PARTIAL | NOT_VERIFIED (integrated product required) |
| Black-box scenarios (D02) | Scenario harnesses, target adapter contract, unknown-input generation | **18** (BB-01..BB-18) | 106 tests; 106/106 faults; 34/34 mutants; 429 generated / 425 scored / 4 diagnostic; 38 PASS / 2 PARTIAL | NOT_VERIFIED (independent evaluator on integrated product required) |
| Security controls (D03) | Harnesses with independent oracles and faulty variants | **20** (SC-01..SC-20) | 20/20 harness PASS; 184 cases; 108/108 faulty variants detected | BLOCKED (all 20) |
| Performance (D03) | Bounded benchmark runner; 16 workload definitions | 8 local reference benchmarks executed; 11 product workloads BLOCKED | measurements in `D03_PERFORMANCE_RESULTS.json` | BLOCKED; NFR thresholds pending |
| Recovery (D03) | Outbox crash/restart/reconcile fixture; backup and restore | 5 scenarios; 3 faulty variants | harness PASS; 3/3 detected | BLOCKED; RPO/RTO not approved |
| Release gates (D03) | Evidence checker, 88 derived items | GATE-01..GATE-07 | checker validated on 7 synthetic inventories; actual repository BLOCKED for all 7 | NOT_PASSED (all 7) |
| D03 engineering totals | — | — | 132 tests (3.12 and 3.13); 36/36 mutants; 44 PASS / 2 PARTIAL | — |

The test counts are separate inventories. They must not be summed into one integrated suite.

## What is still required for formal results

1. The integrated product (P34) with approved interfaces. IF-28..IF-32 are unapproved, IR-01..IR-52 are proposed, and the IF-26/IF-27 wire schemas are not refined.
2. Genuine integrations with the Compellio Registry, BCBCTI and Compellio Asset Explorer. P03 and P04 are BLOCKED.
3. Approved thresholds and policies: NFR-02..07, NFR-09 (RPO/RTO), NFR-16, rate limits, retention periods, replay window and advisory sources.
4. Decisions on the open items: PD-04, OD-JCS-1, OD-K-7, OD-K-9, OD-CHAIN-1, OD-MERKLE-1/2, OD-ED-1, C01-07.
5. PostgreSQL for SC-05 under the approved P11 schema.
6. Independent evaluator execution for the D02 scenarios and for formal gate evidence. B03-EVAL-3 stays under its owners' control.
7. Remediation decisions on the open dependency items:
   - diskcache CVE-2025-69872 (B03 runtime lock);
   - OpenSSL 4.1.1 bundled in the cryptography wheel, not assessed;
   - llama.cpp, not assessed.

## Recommended order once the product exists

1. Use D03 SC-02, SC-03, SC-04 and SC-05 to confirm identity, authorization and tenant isolation first, because every other check relies on them.
2. Run the D02 black-box scenarios through its target adapter contract.
3. Run the D01 experiments.
4. Run the D03 performance and recovery checks on genuine services.
5. Feed all resulting evidence, with independent reviewers, into the D03 gate checker.
