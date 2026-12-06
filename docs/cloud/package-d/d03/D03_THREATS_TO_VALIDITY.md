# D03 threats to validity

## Construct validity

- **Harness PASS is not control PASS.** Each target is a small synthetic implementation of one rule set, written to make a control testable. A PASS shows that the oracle, the cases and the negative variants can tell a correct implementation from the listed incorrect ones. It says nothing about M01..M24, which do not exist yet.
- **The fixture formats and thresholds are D03 inventions.** These are D03-TOK-1, D03-BLOB-1, D03-REC-1, D03-AUDIT-1, D03-REPLAY-1, D03-GG-1, the 300 s replay window, the rate-limit bucket and the 30/10-day retention values. They are not approved policy. A product built on other approved values needs re-parameterised oracles.
- **Negative variants are enumerated, not exhaustive.** Detecting 108/108 listed faults does not bound the faults that were not listed. Defects outside the listed families, such as timing side channels, concurrency races in a real database or protocol downgrade, are not covered.
- **SC-05 has no live check.** No PostgreSQL server was available, and developer databases were deliberately not used. Only static DDL assessment and evidence-claim classification exist.
- **SC-13 is incomplete.** OSV was unreachable, npm identities were not supported by the route, and native bundled libraries were not assessed.
- **SC-14 is static only.** No image, runtime or kernel configuration was inspected.
- **SC-15 runs no model.** It checks grounding decisions over fixed inputs, not model behaviour.

## Internal validity

- **Shared authorship.** The same session wrote the oracle and the target for most controls, so the two can share an error. The following reduce this risk but do not remove it:
  - external known answers (RFC 8032, FIPS-197 C.3, the canonical role matrix, RFC 9162);
  - the rule that targets may not import the evaluator;
  - required detection of faulty variants;
  - killed oracle mutants.

  Independent review is required.
- **Mutation coverage is targeted.** The 36 mutants were chosen by hand at decision points; they are not exhaustive. The three survivors in round 1 show that the earlier tests had gaps, and similar gaps may remain elsewhere.
- **Coverage is not exhaustive.** Coverage is 93.91% of statements and 87.74% of branches. Code that runs in the bounded subprocesses is instrumented only through dedicated in-process tests.
- **Harness defects were found and fixed during the work** (engineering report §4). Each was diagnosed and fixed without weakening an assertion. All are recorded.

## External validity

- **Performance figures come from bounded micro-workloads.** They ran on one shared cloud container (4 vCPU) with 5 repetitions in each of 3 runs. They are not integrated-product throughput or latency, and they do not evaluate any NFR threshold. NFR-02..07, NFR-09 and NFR-16 numerical targets are THRESHOLD_PENDING_VALIDATION. Neighbour load, CPU frequency and the virtual machine affect the results. The run-to-run spread is reported as min/median/max; for example, 64 KiB×4 hashing ranged from 17,157 to 23,929 ops/s.
- **Recovery uses a mock external ledger and SQLite.** Recovery times of 0.04–0.10 s are fixture measurements, not RTO. The NFR-09 RPO/RTO values are not approved.
- **Reproduction was within one workspace.** It covered 3 sequential runs on 2 interpreters, using the same kernel and the same hardware class. This is not independent-machine reproduction.
- **Only Linux was verified.** rlimits and `setsid` are POSIX features; Windows and macOS are not supported by the bounded runner.

## Conclusion validity

- **Historical figures are restated, not re-executed.** Packages C, B01, B02, B03, A, D01 and D02 are separate inventories. Summing them, as in "3,328 tests", would not describe one integrated suite.
- **Release-gate states describe the evidence inventory D03 could assemble.** They are not a canonical gate decision. The canonical status remains NOT_PASSED.
