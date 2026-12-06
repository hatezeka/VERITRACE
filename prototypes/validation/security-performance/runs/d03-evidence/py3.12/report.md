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
| content-hashing-1MiB | COMPLETED | 1452.761 | 0.675685 | 0.7356 | 0.773294 | 1000/0/0 | 28092 |
| content-hashing-64KiB-c4 | COMPLETED | 17157.249 | 0.165738 | 0.340886 | 0.490018 | 10000/0/0 | 30624 |
| signature-verification | COMPLETED | 9355.518 | 0.10399 | 0.11788 | 0.138478 | 10000/0/0 | 28092 |
| merkle-proof-verification-65536 | COMPLETED | 84483.053 | 0.010962 | 0.013997 | 0.028027 | 10000/0/0 | 32724 |
| jcs-canonicalization-1000 | COMPLETED | 235.427 | 4.127302 | 4.712097 | 6.582165 | 500/0/0 | 28092 |
| manifest-processing-1000 | COMPLETED | 1197.532 | 0.808272 | 0.974065 | 1.162273 | 1000/0/0 | 28092 |
| audit-chain-verify-1000 | COMPLETED | 190.718 | 5.19634 | 5.629199 | 6.29945 | 250/0/0 | 28092 |
| failure-and-timeout-accounting | COMPLETED | 494.701 | 0.000247 | 0.002104 | 0.00322 | 300/55/30 | 28092 |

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
