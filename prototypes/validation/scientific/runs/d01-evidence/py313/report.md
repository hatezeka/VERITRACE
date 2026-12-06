# D01 harness run report

Harness validation only. A harness PASS means the oracle passed its known answers, the harness reference implementation was scored correct and every deliberately wrong implementation was detected. It is not a P36 result: every formal status is BLOCKED or NOT_EXECUTED.

| Experiment | Title | Harness | Formal | Cases | Ref. mismatches | Faults detected | Engine checks | Extra checks |
|---|---|---|---|---|---|---|---|---|
| EXP-01 | Original Evidence Content Integrity | PASS | BLOCKED | 37 | 0 | 4/4 | package-c:engine-A-raw PASS (37/37) | - |
| EXP-02 | Metadata Integrity | PASS | BLOCKED | 51 | 0 | 4/4 | package-c:engine-B-jcs FAIL (50/51) | EXP02-REGISTRY-REDERIVATION PASS |
| EXP-03 | Digital Signature Verification | PASS | BLOCKED | 72 | 0 | 4/4 | package-c:engine-F-ed25519 PASS (68/68) | - |
| EXP-04 | Merkle Proof Verification | PASS | BLOCKED | 547 | 0 | 5/5 | package-c:engine-E-merkle PASS (373/373) | EXP04-PKG-0016 PASS; EXP04-PKG-0013 PASS |
| EXP-05 | Missing Evidence Detection | PASS | BLOCKED | 120 | 0 | 5/5 | - | - |
| EXP-06 | Registry Reliability | PASS | BLOCKED | 10 | 0 | 4/4 | - | - |
| EXP-07 | Evidence Provenance and Chain of Custody | PASS | BLOCKED | 42 | 0 | 5/5 | - | - |
| EXP-08 | SOC/SIEM Detection | PASS | BLOCKED | 54 | 0 | 6/6 | - | - |
| EXP-09 | CTI Quality and Correlation | PASS | BLOCKED | 71 | 0 | 8/8 | - | - |
| EXP-10 | Machine Learning Evaluation | PASS | BLOCKED | 58 | 0 | 8/8 | - | d-b01-01-analytic-reproduction PASS; opened-holdout-rejection PASS |
| EXP-11 | NLP and LLM Evaluation | PASS | BLOCKED | 84 | 0 | 9/9 | - | b03-01-historical-ratio-consistency PASS |
| EXP-12 | Performance and Resource Efficiency | PASS | BLOCKED | 31 | 0 | 5/5 | - | benchmark-repetitions PASS; limit-enforcement PASS |

## Failures, disagreements and validation issues

- EXP-02: package-c:engine-B-jcs disagreed on 1 case(s): [{"caseId": "EXP02-0027", "stratum": "numbers", "problem": "wrong result", "detail": "engine {'accepted': False, 'reason': 'UnsupportedValue'}"}]

## Reproduction

```bash
cd prototypes/validation/scientific
python -m veritrace_d01 run-all --configs configs --out runs/latest
```

Each result carries a manifest with the source commit, implementation, configuration, dataset and reference-answer digests, dependency versions, runtime and seed. `python -m veritrace_d01 verify-manifest <result.json>` re-derives the result digest.
