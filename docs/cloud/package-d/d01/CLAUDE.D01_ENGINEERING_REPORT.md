# CLAUDE.D01 engineering report: scientific experiment harness

| Field | Value |
|---|---|
| Status | Implemented and harness-validated. 32 criteria PASS, 2 PARTIAL. **Formal experiments BLOCKED.** |
| Branch | `claude/nice-dirac-5rvncf` (see §8, D01-01) |
| Baseline | `28968c9e35f5a7b7231825e94e3bf8bea0950558` |
| Publication | **Not committed or pushed.** Changes are retained in the cloud workspace and await authorization. |
| Machine-readable results | `D01_RESULTS.json`, `D01_EXPERIMENT_COVERAGE_MATRIX.json`, `D01_EVIDENCE_TRACEABILITY.json` |

## 1. Summary

D01 delivers an executable harness for all twelve canonical experiments in `prototypes/validation/scientific/`:

- Python, about 9.2k lines including tests;
- 197 tests;
- 24 targeted mutants.

For each experiment, the harness verifies three things:

1. its oracle against known answers;
2. that a reference implementation scores 0 mismatches against sealed expected answers;
3. that every deliberately incorrect implementation is detected (67/67 overall).

All twelve harnesses PASS on Python 3.12.3 and 3.13.18, with identical result digests.

**What D01 does not show.** D01 does not measure VERITRACE. No integrated product, approved threshold, qualified dataset, genuine Registry or BCBCTI access, or independent evaluator exists, so every formal status is `BLOCKED`. Neither P36 nor any release gate is complete.

## 2. Harness results (design vs verified behaviour)

| Exp. | Cases | Oracle self-check | Ref. mismatches | Faults detected | Engine / extra checks | Formal |
|---|---|---|---|---|---|---|
| EXP-01 | 37 | 4/4 | 0 | 4/4 | Package C engine A 37/37 | BLOCKED |
| EXP-02 | 51 | 21/21 | 0 | 4/4 | Package C engine B **50/51 (OD-JCS-1)**; Registry rederivation PASS | BLOCKED |
| EXP-03 | 72 | 2/2 | 0 | 4/4 | Package C engine F 68/68 | BLOCKED |
| EXP-04 | 547 | 3/3 | 0 | 5/5 | Package C engine E 373/373; PKG-0016, PKG-0013 PASS | BLOCKED |
| EXP-05 | 120 | 6/6 | 0 | 5/5 | Engine H not executed (interface mapping open, OD-H-*) | BLOCKED |
| EXP-06 | 10 | 10/10 | 0 | 4/4 | **Mock Registry only**; genuine Registry BLOCKED | BLOCKED |
| EXP-07 | 42 | 15/15 | 0 | 5/5 | — | BLOCKED |
| EXP-08 | 54 | 39/39 | 0 | 6/6 | — | BLOCKED |
| EXP-09 | 71 | 8/8 | 0 | 8/8 | Genuine BCBCTI BLOCKED | BLOCKED |
| EXP-10 | 58 | 11/11 | 0 | 8/8 | D-B01-01 analytic reproduction PASS; opened-holdout rejection PASS | BLOCKED |
| EXP-11 | 84 | 6/6 | 0 | 9/9 | B03.01 historical ratio consistency PASS (74 triples) | BLOCKED |
| EXP-12 | 31 | 6/6 | 0 | 5/5 | Benchmark repetitions PASS; limit enforcement PASS | BLOCKED |

### Interpreting the synthetic metric values

These values validate the pipeline only. They are not product estimates.

| Experiment | Synthetic result | What the harness demonstrates |
|---|---|---|
| EXP-08 | Single-event baseline: P 0.538, R 1.0. Correlation rules: P 1.0, R 0.714. | It reports failed categories (correlation-edge-exceeded, slow-attack) instead of hiding them. |
| EXP-09 | precision@5: context 0.85 vs exact match 0.45, with constructed relevance | — |
| EXP-12 | EDF vs fixed-size anchors per event, per trace: +0.075, +0.025, +0.05, 0.0 | Paired, per-trace reporting |

## 3. Architecture

### Pipeline

The pipeline runs in this order: configuration validation, deterministic fixtures, then sealing, which comprises three mechanisms:

- a salted commitment;
- the answer-field guard;
- the opened-holdout register.

It continues with the oracle self-check, isolated bounded workers, reveal and scoring, classification, and finally the manifest with its digest.

### Components

| Component | Description |
|---|---|
| Oracles | Independent of the reference SUTs. SHA-256 and Ed25519 come from `hashlib` and `cryptography`; no primitive is hand-written. JCS and Merkle are checked against RFC vectors. EXP-08 uses brute force and EXP-10 exact `Fraction` arithmetic. EXP-12 uses an independent per-item table. |
| Adapters | Subprocess callable, external command, read-only Package C engines at `abc5b7a4`, and unavailable product targets |
| Reports | `summary.json`, `metrics.csv` and `report.md`, regenerated from stored results. `validate_result` re-checks each stored PASS against the recorded runs. |

ML (EXP-10), NLP (EXP-11 spans and relations), retrieval, and LLM/RAG (EXP-11 claims and injection) use separate scorers, inputs and metrics. No model is loaded, trained or run.

## 4. Verification performed

| Check | Result |
|---|---|
| Tests | 197 passed on 3.12.3, 197 passed on 3.13.18 |
| Coverage | statements 97.1% (4830/4974), branches 94.45% (1600/1694) |
| Mutation | 24/24 killed on both versions; the unmutated baseline passes; kills require a failing test |
| Reproducibility | `resultDigest` identical across repeated runs and across Python versions for 12/12; `verify-manifest` OK 12/12 |
| Qualification | Packages A, B01, B02, B03/B03.01 and C match their published tips. 21 canonical document pins match. |
| Network isolation | The EXP-09 harness passes with sockets disabled. Only reserved addresses and example domains are used. |
| Dependencies | Hash-pinned lock reused from Package C. PyPI advisory data: 0 advisories for 13 packages; positive control: 22 advisories for `cryptography` 3.3.1. **OSV blocked (403), not widened; pip-audit not run; bundled OpenSSL 4.1.1 not assessed. PARTIAL.** |
| Resources | Worker peak RSS about 52 MB; run-all worker time about 9.2 s; memory-limit probe about 244 MB under a 256 MB cap; hang becomes TIMEOUT, CPU spin becomes RESOURCE_LIMIT_OR_CRASH |

## 5. Findings found and fixed during D01 (harness defects, not product defects)

| ID | Defect | Detected by | Fix |
|---|---|---|---|
| F-D01-01 | EXP-05 credited late-after-close arrivals as on time | harness self-review during development | definition corrected |
| F-D01-02 | EXP-03 oracle trusted the envelope-declared domain | harness self-review during development | the oracle uses the expected domain |
| F-D01-03 | EXP-09 accepted `999.0.2.1` as a domain | harness self-review during development | an alphabetic TLD is required |
| F-D01-04 | EXP-11 counted a quoted injected directive as support | harness self-review during development | the quote must state "subject fact" |
| F-D01-05 | EXP-12 hand-computed expectations wrong (p95 5.8 vs 5.9; overlap corruption never generated) | new independent oracle | per-item oracle plus generation-time assertions |
| F-D01-06 | `resultDigest` was not reproducible (random seal salt; timing values) | repeated runs | stable digest body; salt published and re-verified |
| F-D01-07 | Mutant `exp01-exact-bytes` survived | mutation check | "appended newline" fixture added |
| — | Input fields `verdict` (EXP-09) and `labels` (EXP-10) tripped the answer-leak guard | guard | fields renamed; the guard was not weakened |

## 6. Preserved disagreements and historical evidence

**OD-JCS-1.** Package C engine B rejects integers above 2^53. The D01 oracle accepts them. One EXP-02 mismatch is preserved for the specification owner.

**D-B01-01.** The B01 v1 abstention band makes decision regions unreachable. This is reproduced analytically, and the v2 logit band reaches them. There was no re-tuning and no holdout access.

**Other historical evidence.** The Package A vs Package C disposition differences (12/96), the B03.01 ratios, and Packages B02 and C are all referenced with `rerunHere: false`.

**Boundaries respected:**

- B03-EVAL-3 not accessed;
- B03-EVAL-2 not rerun;
- the B01 holdout not reopened;
- CyNER not used;
- no models or datasets downloaded;
- no Registry or blockchain writes;
- no developer-laboratory contact;
- no network permission changes.

## 7. Open decisions (owner action required before formal runs)

| ID | Decision |
|---|---|
| OD-JCS-1 | number admission above 2^53 |
| PD-04 | key lifecycle |
| OD-ED-1 | small-order and mixed-order keys |
| OD-MERKLE-1 | authenticated tree size |
| OD-MERKLE-2 | node width |
| OD-A04-03, OD-A04-04 | proof-bound classification and conflicting trusted references |
| PD-08 | gap timing and latency budget |
| OD-H-1..9 | Package C engine H interface |
| OD-G-1..6 | provenance endpoint types |
| OD-PROV-1 | flat-ledger comparator and independent classification re-implementation (new in D01) |
| OD-SOC-1..3 | rule catalog, thresholds, source-hour denominator |
| OD-CTI-1..3 | relevance protocol, ranking weights, `validUntil` boundary |
| PD-06, PD-07 | B01 decisions |
| OD-ML-1 | ECE bins |
| OD-ML-2 | AP convention and pooling of undefined units |
| OD-NLP-1 | partial-match convention |
| OD-RAG-1 | entailment adjudication |
| OD-RAG-2 | claim segmentation |
| OD-PERF-1..3 | cost weights, per-priority deadlines, shared Registry and BCBCTI concurrency |
| OD-STAT-1 | primary metrics and multiplicity correction (new in D01) |

## 8. Acceptance criteria

| ID | Result | Basis |
|---|---|---|
| D01-01 | **PARTIAL** | The baseline is verified. The directive's branch `research/veritrace-scientific-validation` does not exist. The session's binding instruction requires `claude/nice-dirac-5rvncf`, and the work is uncommitted there. The owner must confirm the branch before publication. |
| D01-02 | PASS | 12/12 experiments mapped to 11 requirements; catalog hash verified |
| D01-03 | PASS | 5 published packages qualified as historical evidence |
| D01-04, D01-05 | PASS | framework and configuration validation |
| D01-06 … D01-17 | PASS | EXP-01 … EXP-12 harnesses (EXP-06 within available scope: mock only) |
| D01-18, D01-19, D01-20 | PASS | oracles, metrics, 67/67 faults, 24/24 mutants |
| D01-21, D01-22 | PASS | no data acquired; historical and negative findings preserved |
| D01-23, D01-24 | PASS | manifests; holdout register (unregistered holdouts undetectable) |
| D01-25, D01-26, D01-27, D01-28, D01-29 | PASS | methodology documents, evidence levels, reports, tests, evaluator guide |
| D01-30 | **PARTIAL** | reproducibility verified; dependency audit incomplete (OSV, pip-audit, OpenSSL) |
| D01-31, D01-32, D01-33, D01-34 | PASS | handoff; file ownership; remote refs unchanged; no formal or release claim |

A PASS here applies only to the D01 criterion. It does not apply to the corresponding scientific experiment.

## 9. Change footprint

All changes are untracked, and no tracked file was modified. They are confined to:

- `prototypes/validation/scientific/`: source, configs, schemas, tests, tools, hash-pinned lock files, and retained evidence in `runs/d01-evidence/` with a SHA-256 list in `runs/d01-evidence.sha256`. `runs/scratch/` is gitignored.
- `docs/cloud/package-d/d01/`: these ten documents.

## 10. Next required action

1. The owner reviews the changes and decides the branch name.
2. Separate authorization is given to commit and publish.
3. Owners resolve the open decisions and prerequisites in `D01_INTEGRATION_HANDOFF.md`. Formal P36 execution follows only after that.

D02, D03 and Package E were not started.
