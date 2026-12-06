# D03 run report

Harness outcomes are laboratory results against controlled synthetic fixtures. They are not
formal security-control, P35/P37 or release-gate results.

## Security controls

| Control | Harness | Oracle self-check | Negative controls | Cases | Faulty detected | Formal |
|---|---|---|---|---|---|---|
| SC-01 | PASS | PASS | PASS | 7 | 3/3 | BLOCKED |
| SC-02 | PASS | PASS | PASS | 17 | 6/6 | BLOCKED |
| SC-03 | PASS | PASS | PASS | 2 | 4/4 | BLOCKED |
| SC-04 | PASS | PASS | PASS | 11 | 6/6 | BLOCKED |
| SC-05 | PASS | PASS | PASS | 1 | 6/6 | BLOCKED |
| SC-06 | PASS | PASS | PASS | 9 | 6/6 | BLOCKED |
| SC-07 | PASS | PASS | PASS | 11 | 4/4 | BLOCKED |
| SC-08 | PASS | PASS | PASS | 4 | 4/4 | BLOCKED |
| SC-09 | PASS | PASS | PASS | 31 | 7/7 | BLOCKED |
| SC-10 | PASS | PASS | PASS | 8 | 4/4 | BLOCKED |
| SC-11 | PASS | PASS | PASS | 14 | 5/5 | BLOCKED |
| SC-12 | PASS | PASS | PASS | 10 | 5/5 | BLOCKED |
| SC-13 | PASS | PASS | PASS | 6 | 5/5 | BLOCKED |
| SC-14 | PASS | PASS | PASS | 1 | 9/9 | BLOCKED |
| SC-15 | PASS | PASS | PASS | 15 | 9/9 | BLOCKED |
| SC-16 | PASS | PASS | PASS | 9 | 5/5 | BLOCKED |
| SC-17 | PASS | PASS | PASS | 8 | 5/5 | BLOCKED |
| SC-18 | PASS | PASS | PASS | 9 | 6/6 | BLOCKED |
| SC-19 | PASS | PASS | PASS | 6 | 5/5 | BLOCKED |
| SC-20 | PASS | PASS | PASS | 5 | 4/4 | BLOCKED |

## Bounded benchmarks (local reference computations)

| Benchmark | Exec | Median ops/s | p50 ms | p95 ms | p99 ms | ok/fail/timeout | Peak RSS KiB |
|---|---|---|---|---|---|---|---|
| content-hashing-1MiB | COMPLETED | 1465.651 | 0.670972 | 0.723076 | 0.898986 | 1000/0/0 | 28260 |
| content-hashing-64KiB-c4 | COMPLETED | 22874.825 | 0.13636 | 0.22163 | 0.31897 | 10000/0/0 | 30768 |
| signature-verification | COMPLETED | 9360.973 | 0.103916 | 0.117558 | 0.135533 | 10000/0/0 | 28260 |
| merkle-proof-verification-65536 | COMPLETED | 82936.021 | 0.010947 | 0.015594 | 0.027783 | 10000/0/0 | 32816 |
| jcs-canonicalization-1000 | COMPLETED | 239.794 | 4.131716 | 4.350867 | 4.603831 | 500/0/0 | 28260 |
| manifest-processing-1000 | COMPLETED | 1205.023 | 0.803319 | 0.89106 | 1.395647 | 1000/0/0 | 28260 |
| audit-chain-verify-1000 | COMPLETED | 189.234 | 5.216589 | 5.802991 | 6.623431 | 250/0/0 | 28260 |
| failure-and-timeout-accounting | COMPLETED | 493.342 | 0.000243 | 0.002804 | 0.003579 | 300/55/30 | 28260 |

## Resource limits

- memory-within-limit: expected COMPLETED, observed COMPLETED (PASS)
- memory-above-RLIMIT_AS: expected RESOURCE_LIMIT, observed RESOURCE_LIMIT (PASS)
- cpu-above-RLIMIT_CPU: expected RESOURCE_LIMIT, observed RESOURCE_LIMIT (PASS)
- wall-clock-timeout: expected TIMEOUT, observed TIMEOUT (PASS)
- file-size-above-RLIMIT_FSIZE: expected RESOURCE_LIMIT, observed RESOURCE_LIMIT (PASS)
- output-above-cap: expected OUTPUT_LIMIT, observed OUTPUT_LIMIT (PASS)

## Recovery (harness PASS, formal BLOCKED)

- clean-run: first run COMPLETED (None), invariants hold; duplicates 0, loss 0, unresolved 0
- crash-after-external-before-local: first run CRASHED (SIGKILL), invariants hold; duplicates 0, loss 0, unresolved 0
- crash-before-external: first run CRASHED (SIGKILL), invariants hold; duplicates 0, loss 0, unresolved 0
- transient-external-failures-retried: first run COMPLETED (None), invariants hold; duplicates 0, loss 0, unresolved 0
- retry-limit-exhausted: first run COMPLETED (None), invariants hold; duplicates 0, loss 0, unresolved 0
- faulty `blind_retry`: DETECTED in ['crash-after-external-before-local']
- faulty `mark_done_first`: DETECTED in ['crash-before-external']
- faulty `no_recovery`: DETECTED in ['crash-after-external-before-local', 'crash-before-external']

## Release gates (checker validation PASS)

| Gate | Actual repository assessment | Canonical formal status |
|---|---|---|
| GATE-01 | BLOCKED | NOT_PASSED |
| GATE-02 | BLOCKED | NOT_PASSED |
| GATE-03 | BLOCKED | NOT_PASSED |
| GATE-04 | BLOCKED | NOT_PASSED |
| GATE-05 | BLOCKED | NOT_PASSED |
| GATE-06 | BLOCKED | NOT_PASSED |
| GATE-07 | BLOCKED | NOT_PASSED |

## Dependencies

- Unique packages: 282; advisory-source checked 85, unchecked 197; OSV UNREACHABLE:URLError; INCOMPLETE: not a complete vulnerability assessment
- Advisories found: 2; live positive control: {'advisoryCount': 22, 'detected': True, 'note': 'known-vulnerable version queried only; not installed or executed', 'package': 'cryptography==3.3.1', 'status': 'OK'}
