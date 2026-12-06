# D01 threats to validity

These threats apply to the **harness** and to any future formal run that uses it. D01 produced no formal experimental result, so no threat here weakens a claimed product result. Each one limits what the harness evidence can show.

## Internal validity

| ID | Threat | Mitigation in D01 | Residual |
|---|---|---|---|
| TV-I1 | **Labels are fixed by construction.** The synthetic fixtures and their expected answers come from the same generator, so a generator bug can make the oracle and the reference agree on a wrong answer. | Per-experiment oracle self-checks against external truth: NIST/RFC 8032/RFC 9162/RFC 8785 vectors, brute force, exact `Fraction` arithmetic, generator-truth assertions. Four findings in D01 came from these checks disagreeing (F-D01-01..04, EXP-12 p95). | Real. Fixture categories reflect the author's model of each failure mode. |
| TV-I2 | **Shared code between oracle and SUT.** In EXP-07, the oracle and the reference SUT share the endpoint, tenant-scope, identity and support classification code. Cycles, ancestry, path counts and custody sequences use separate algorithms. | Generator-truth checks per family, plus 5 deliberate faults that must be detected. | A defect in the shared classification could pass undetected. An independent re-implementation, or an evaluator review, is recommended (OD-PROV-1 in the handoff). |
| TV-I3 | **Faults are author-chosen.** Detecting the 67 deliberate faults (summed across the twelve experiments) shows sensitivity only to those defects. | Faults target documented failure modes (ties, ordering, boundaries, cross-tenant joins, injection). Mutation testing adds 24 mutants on the harness itself. | Unknown defect classes remain. |
| TV-I4 | **Undefined values.** Some metrics are undefined for degenerate cases. | They are reported as `undefined` with a reason, never as 0 or 1, and the fault `undefined-as-zero` is checked. | Pooling rules across undefined units are an open decision (OD-ML-2). |
| TV-I5 | **Timing noise** (EXP-12, EXP-08 latency). | Warm/cold repetitions, median/MAD/CV; values kept out of the digest. | The single 4-CPU container is not representative of the product deployment. |

## Construct validity

| ID | Threat | Note |
|---|---|---|
| TV-C1 | The harness's reference SUTs are **not VERITRACE**. A harness PASS says nothing about product behaviour. | Formal status stays BLOCKED or NOT_EXECUTED. Product targets are recorded as unavailable. |
| TV-C2 | The **EXP-06 Registry is a labelled mock**. Compellio's real retry, nonce, finality and error behaviour is unknown. | The mock is named `MOCK_REGISTRY_HARNESS_ONLY_NOT_COMPELLIO_BEHAVIOUR`. Its results do not support CMP-07 or CMP-08. |
| TV-C3 | **EXP-08 rules** (`HARNESS-RULES-D01-v1`) are harness rules, not an approved VERITRACE rule catalog (none exists). The threshold, window and correlation values are placeholders, labelled "NOT an approved threshold/window". | OD-SOC-1..3 |
| TV-C4 | **Ranking relevance** in EXP-09 and EXP-11 is constructed, not human-judged. | Human adjudication protocol in the evaluator guide |
| TV-C5 | **EXP-11 RAG claim support** uses quote containment of "subject fact". This is a strict, mechanical proxy for entailment. | OD-RAG-1. Paraphrased support is scored UNSUPPORTED. |
| TV-C6 | **The Merkle width policy** for odd leaves is policy-dependent (OD-MERKLE-2). Some vectors match only one policy. | Each policy is tested against its matching vector set. The product policy is not yet fixed. |

## External validity

| ID | Threat | Note |
|---|---|---|
| TV-E1 | No qualified dataset (DS01–DS08 are METADATA_VERIFIED, DS09 CEIB is PROPOSED; none is qualified for formal use). The synthetic strata are small (10–547 cases per experiment) and not representative. | Formal runs need qualified intake, with provenance and licence recorded. |
| TV-E2 | Only Linux was tested, only Python 3.12 and 3.13, on a single host class. | |
| TV-E3 | Historical B01 and B03 evidence was produced by other agents on other hosts. D01 re-checks only its internal consistency. | Evidence level `HISTORICAL_PUBLISHED_PROTOTYPE_EVIDENCE`, `rerunHere: false` |

## Conclusion validity

| ID | Threat | Note |
|---|---|---|
| TV-S1 | **Multiple comparisons.** Several metrics are reported per experiment. | Primary metrics and corrections must be preregistered (OD-STAT-1). The harness computes the metrics but does not decide which one is primary. |
| TV-S2 | **Dependent cases.** Events within a trace, and spans within a document, are not independent. | Cluster bootstrap by unit with a `min_units` guard. Below the guard the interval is `undefined`. |
| TV-S3 | **Holdout contamination.** | Six opened holdout digests are rejected (B01 ×2, B02 ×2, B03, B03-EVAL-2). The unopened B03-EVAL-3 was not accessed. A holdout that was not registered cannot be detected (see the evaluator guide). |

## Disagreements preserved, not resolved

- **OD-JCS-1.** Package C engine B rejects integers above 2^53. The D01 JCS oracle accepts them under the RFC 8785 I-JSON note. The disagreement is recorded as 1 engine mismatch in EXP-02. It is not resolved, because the choice belongs to the specification owner.
- **D-B01-01.** The historical B01 abstention policy v1 makes some decision regions unreachable. D01 reproduces this analytically and does not re-tune anything.
