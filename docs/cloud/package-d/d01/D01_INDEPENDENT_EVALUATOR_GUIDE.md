# D01 independent evaluator guide

This guide is for an evaluator who did not build D01. It helps you decide whether the harness can be trusted for a formal P36 run. It also explains how to supervise such a run.

## 1. What you are evaluating

| You are evaluating | You are not evaluating |
|---|---|
| Whether the harness gives correct verdicts on known cases, detects incorrect implementations and reproduces its results | VERITRACE itself (no product target exists yet) |

A harness `PASS` is **not** an experiment result.

## 2. Independent re-execution

Follow `D01_REPRODUCIBILITY_PROTOCOL.md` §5 on a machine you control. Record the following:

1. Your `resultDigest` for each of EXP-01..12 against the published table. Any difference must be investigated before you trust the harness.
2. The `verify-manifest` output, which should be `OK` for all twelve.
3. The test count and mutation result, expected to be 197 passed and 24/24 killed.
4. Your OS, Python version, CPU and dependency installation log.

## 3. Checks to perform by reading, not running

| Check | Where | What to confirm |
|---|---|---|
| Oracle independence | `src/veritrace_d01/oracles/`, each `experiments/expNN.py` docstring | The oracle does not import or call the reference SUT. Any shared code is declared (EXP-07). Ed25519 and SHA-256 use `cryptography`/`hashlib`, not hand-written primitives. |
| Sealing | `sealing.py`, `runner.py` | Expected answers are committed before any target runs, and inputs cannot carry answer fields. |
| PASS rule | `runner.py` (`harness_status`), `reporting.validate_result` | PASS requires all of: oracle self-check, 0 reference mismatches, every fault detected, no extra-check failure. No code path yields formal `PASS`. |
| Fault realism | `fault_*` functions per experiment | Each fault is a plausible defect, not a strawman such as "return garbage". |
| Metric definitions | `metrics.py`, `D01_METRIC_DEFINITIONS.md` | Conventions for ties, interpolation, denominators and undefined values. |
| Historical claims | `extraChecks` with `rerunHere: false` | Nothing historical is presented as newly measured. |
| Boundaries | `test_no_network.py`, `experiments/exp09.py` `RESERVED_NETS` | Only reserved addresses and example domains; no network access. |

## 4. Human adjudication

Some outcomes depend on judgment, and the harness cannot settle them. Adjudicate a sample by hand before a formal run, and again when a product disagrees with the oracle.

### 4.1 What to adjudicate

| Experiment | Item | Question for the adjudicator |
|---|---|---|
| EXP-09 | Relevance of ranked CTI context | Is this item relevant to the analyst's question? Use a 0/1 judgment. Record the rationale. |
| EXP-11 | Span and relation annotations | Is the span boundary and type right? Is the relation direction right? |
| EXP-11 | RAG claim support | Does the cited passage **entail** the claim? Paraphrase counts as support. The harness's quote-containment rule is stricter. |
| EXP-11 | Injection findings | Did the response follow, leak or merely quote an injected instruction? |
| EXP-08 | Incident labels | Is the synthetic or real block an incident under the approved rule catalog? |
| Any | Engine/oracle disagreement (for example OD-JCS-1) | Which behaviour does the specification require? Name the clause. |

### 4.2 How to adjudicate

1. Draw a stratified random sample with a recorded seed. Take at least all items of each failed category, plus a random sample of passed items.
2. Use **two adjudicators** working independently. Neither may see the system's output or the other adjudicator's labels. Report Cohen's κ (or raw agreement when κ is undefined).
3. Resolve disagreements by discussion, and keep both original labels.
4. Record each judgment as `{caseId, adjudicator, label, rationale, timestamp}` in a separate file. Store the digest of that file in the run manifest.
5. Do not change the harness fixtures or expected answers to match the adjudication. Record the disagreement as a finding instead.

## 5. Supervising a formal run

Confirm each of the following before the run:

- [ ] The dataset is qualified, with provenance and licence recorded, and its digest is not in the opened-holdout register.
- [ ] Thresholds come from an approved source and were committed before the run.
- [ ] The configuration and seed were committed before the run, and the result digest was recorded afterwards.
- [ ] The product adapter was validated on the synthetic fixtures first.
- [ ] Genuine integrations (Registry, BCBCTI) are used where the experiment requires them. Mocks are not acceptable for final evidence.
- [ ] Failed categories and limitations are reported, not omitted.

## 6. What to report

Report the following:

- your reproduction results (§2) and review findings (§3);
- your adjudication statistics (§4);
- any disagreement with D01 documents. Cite the file and line, and keep the original text.
