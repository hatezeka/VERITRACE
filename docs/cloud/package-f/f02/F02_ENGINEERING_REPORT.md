# F02 engineering report: AI, ML, NLP, LLM/RAG and trust-boundary integration

- **Package:** F02
- **Phases:** P29, P30, P31, P32 (preparation only)
- **Modules:** M18, M19, M20, M21 (boundary only)
- **Date:** 2026-12-08
- **Branch:** `feature/veritrace-f02-ai-integration`, local and uncommitted
- **Baseline:** commit `b70c1af0ba56bfada13df6faade7bfa9e3a850ef` on `claude/hopeful-ramanujan-wxxgeb` (MEC04.02); product tree `dfb7b9c4973a6e4ac2344c5374614d3c76848a21` (verified)

**Status: implemented and tested in a laboratory workspace. Not committed, not published, not integrated into product routes, not independently evaluated.** No canonical phase status, acceptance record or release gate was changed.

## 1. What was done

F02 adds one isolated Python package, `product/src/veritrace_ai`, together with its tests, its harnesses and these records.

The three Package B reference implementations are carried byte-for-byte as `product/src/veritrace_b01`, `veritrace_b02` and `veritrace_b03`:

- 73 files in total;
- every file is verified against its git blob on `research/veritrace-ml@8002504`, `research/veritrace-nlp@0326e45` and `research/veritrace-llm@8f69be1` (`REFERENCE_PROVENANCE.json`).

Every F02 change lives in `veritrace_ai`. Engine I is **not** copied: it belongs to F01 and P32, and is loaded from `research/veritrace-mathematics@abc5b7a` through `VERITRACE_ENGINE_I_SRC`.

| Component | Path | Purpose |
|---|---|---|
| IN-06 envelope and validator | `veritrace_ai/contracts.py` | One result shape, `veritrace.f02.ai_result.v1`, for ML, NLP and LLM. It carries model and version, input and evidence references, verified spans or features, confidence semantics, limitations, decision policy, human review, fact-versus-interpretation class and protected integrity outcomes. `validate_result` enforces rules V-01 to V-14 independently of the producers, and every service calls it before a result leaves the service. |
| Capability guard | `authz.py` | 14 AI operations mapped read-only onto the canonical role-capability matrix (`veritrace.permissions.matrix()`). Uses the product's uniform Forbidden / NotVisible responses, tenant and evidence-grant checks, and separation of duties. `OPERATIONS` is not edited. |
| SM-12 job | `jobs.py` | The canonical transition table, with append-only history. |
| Audit sink | `audit.py` | Allow-listed, sanitized audit events; contains no evidence or model text. `ProductAuditSink` targets `veritrace.audit.append`. |
| ML (M18) | `ml/artifact.py`, `ml/engine.py`, `ml/train.py`, `ml/service.py`, `ml/synthetic.py` | Pickle-free JSON model artifact for B01's three model families, plus the derived B01 inference engine, the B01-protocol trainer, the model registry (CANDIDATE → VALIDATED → APPROVED with a distinct approver), scoped inference and drift observation. |
| NLP (M19) | `nlp/service.py`, `nlp/assertions.py`, `nlp/adapters.py` | B02 behind the authorization guard: input-digest precondition, bounded chunking and segmentation, independent span re-verification, assertion supplement, documentation-range annotation, adjudication records and the B02 → B03 assertion adapter. |
| LLM/RAG (M20) | `rag/service.py` | B03 behind the authorization guard: per-tenant stores, digest-checked admission, protected checks, provider policy (no model by default), envelope mapping with span re-verification, and review by a distinct principal. |
| Trust boundary (M21) | `trust_boundary.py` | IN-06 envelope → Engine I `ModelAssessment`. Evaluates T(e,p) both with and without the AI inputs and raises `NoncompensationViolation` if any protected output differs. |
| Frontend projection | `projection.py` | `veritrace.f02.ai_projection.v1`, with mandatory runtime labels and banners. |

## 2. Defects found and corrected (new F02 observations)

| ID | Component | Observation | Correction |
|---|---|---|---|
| DEF-F02-ML-01 | B01 `inference.py` | It imports `skops` at import time, so the engine cannot load where `skops` is absent. `skops` is not installed and cannot be installed (no package network). | A JSON-only artifact format plus a derived engine. Parity with scikit-learn 1.9.1 is exact (max \|Δ\| ≤ 3.4e-16 on the sealed test sets; 9 parametrized differential tests covering 18 fitted models). |
| DEF-F02-ML-03 | F02 artifact, found by the F02 differential test | My first Isolation Forest evaluator counted root depth as 0. scikit-learn counts it as 1, so scores were off by up to 0.046. | Corrected; the differential test now covers this. |
| DEF-F02-ML-04 | F02 trainer | The duplicate guard digest included absolute timestamps, so a replay of a training unit at a later time was not detected. | Made time-shift invariant; tested with BS-M18-001-E. |
| DEF-F02-ML-05 | F02 ML service | A unit with a NaN timestamp crashed the input-digest computation. | Non-canonical input is now digested safely, and the engine returns INVALID. |
| DEF-F02-NLP-01 | B02 context cues | Finite reporting verbs with a third-party subject ("Researchers suspect …", "Experts say …") come back as STATED / SOURCE_AUTHOR. | A downgrade-only supplement, rules S-1 to S-4, with the B02 original preserved (§4.2). |
| DEF-F02-NLP-02 | B02 runtime (SD-B03-01) | Context analysis is roughly quadratic in unbroken clause length: 0.03 s at 1,000, 0.58 s at 5,000 and over 40 s at 100,000 characters per call. | Paragraph and sentence chunking, plus segmentation of unbroken runs over 2,000 characters. 100 KB of unbroken text now takes 6.5 s, down from a timeout. |
| DEF-F02-NLP-03 | B02 indicators | RFC 5737 documentation addresses are labelled PRIVATE. | An additive `f02AddressClass = DOCUMENTATION_RANGE` annotation; the B02 field is kept. |
| DEF-F02-NLP-04 | F02 supplement and envelope, found by profiling | A deep copy of the assertion cue lists, and a full-document UTF-8 encode for every span, made F02 itself superlinear. | Shallow copy only when a rule fires; one encode per document. 1.9 MB prose went from 23.8 s to 11.1 s. |
| DEF-F02-CON-01 | F02 `span_support`, found by an F02 test | A byte range that split a multi-byte character raised UnicodeDecodeError. | The span is now marked unverified instead. |
| DEF-F02-TST-01 | F02 tests, found by the combined regression run | The F02 helpers were imported as `conftest` and shadowed the product's `tests/conftest.py`, causing 4 collection errors. | Helpers moved to `tests/f02/f02_helpers.py`, and `tests/f02` made a package. |

## 3. Tests actually executed

All runs used Python 3.13.18, NumPy 2.5.3, scikit-learn 1.9.1 and SciPy 1.18.1 on 2 vCPUs (Intel Xeon 2.30 GHz) with 7.8 GiB RAM, against a local laboratory PostgreSQL 16 cluster.

| Run | Command | Result | Exit |
|---|---|---|---|
| Original product suite, before F02 | `PYTHONPATH=src python3 -m pytest -q tests` | 315 passed | 0 |
| Final combined (product + F02) | `PYTHONPATH=src VERITRACE_ENGINE_I_SRC=… python3 -m pytest -q tests` | **438 passed** (315 original + 123 F02) | 0 |
| F02 alone | `python3 -m pytest -q tests/f02` | 123 passed | 0 |
| Mutation, initial | `scripts/f02_mutation.py` | 18 of 25 applicable killed. M02, M03, M13, M14, M22, M23 and M24 survived. | 0 |
| Mutation, final | same | **27 of 27 killed** | 0 |
| B01 research subset (byte-identical code) | pytest without the 6 `hypothesis` modules | 29 passed | 0 |
| B02 research subset | pytest without the 4 `hypothesis` modules | 60 passed, 3 skipped | 0 |
| B03 research subset | pytest without the 4 `hypothesis` modules | 285 passed | 0 |

The 123 F02 tests break down as follows:

- 49 for the contract, authorization and SM-12;
- 28 for ML;
- 19 for NLP;
- 16 for RAG;
- 9 for the trust boundary;
- 2 for provenance.

They cover unit, integration, negative, boundary, tenant-isolation, model-version, schema, leakage, attribution, citation, abstention, prompt-injection, differential and property-style behaviour. The property-style tests use seeded generators because `hypothesis` is not installed. The `hypothesis`-based modules of the Package B suites were **not** executed here.

**Mutation corrective iteration.** The seven survivors from the first round exposed gaps in the tests:

- **Masked rules (M02, M03):** neighbouring rules hid the removal of V-09 sub-rules.
- **Manifest edit (M13):** no test edited the manifest while keeping its file digests consistent.
- **Caller claim (M14):** no test covered a caller-supplied integrity claim without a protected check.
- **Foreign-tenant check (M22):** a real exposure. Without the filter, another tenant's INVALID check would have been relabelled into the caller's tenant.
- **Equivalent mutant (M23):** replaced by a stronger V-10 rule (model-produced findings require a model runtime) and a new mutant M27.
- **Noncompensation (M24):** never exercised; it is now tested with a deliberately compensating engine double.

Both rounds are preserved: `F02_MUTATION_RESULTS_INITIAL.json` and `F02_MUTATION_RESULTS.json`.

## 4. Scientific evaluation (EXP-10 and EXP-11, F02 portions)

The protocol for each experiment was recorded before it was run. Every figure in this section is same-author and non-independent.

### 4.1 EXP-10, ML: synthetic pipeline qualification

The protocol is `F02_EXP10_PROTOCOL.md`; the results are in `F02_ML_EVALUATION_RESULTS.json`.

**This is synthetic data only.** The B01 real-data sources cannot be re-acquired here, and the B01 historical real-data results are unchanged and stay authoritative.

Each condition used 6,000 units, prevalence 0.06 and 1 % label noise. The test split (900 units) was opened once per condition.

| Condition | Model | Coverage | Decided P / R | End-to-end recall | Thresholded F1 / FPR | ROC-AUC | Brier / ECE |
|---|---|---|---|---|---|---|---|
| N (no drift) | Isolation Forest | 0.996 | 0.429 / 0.906 | 0.889 | 0.575 / 0.077 | 0.946 | n/a (not a probability) |
| N | Logistic Regression | 1.000 | 0.897 / 0.963 | 0.963 | 0.929 / 0.007 | 0.984 | 0.006 / 0.014 |
| N | Random Forest | 0.990 | 0.944 / 0.962 | 0.944 | 0.929 / 0.007 | 0.974 | 0.008 / 0.019 |
| N | Robust-MAD baseline (3.5) | n/a | 0.145 / 0.852 | n/a | 0.248 / 0.320 | n/a | n/a |
| D (template drift) | Isolation Forest | 0.442 | 0.647 / 0.667 | 0.306 | 0.602 / 0.053 | 0.896 | n/a |
| D | Logistic Regression | 0.444 | 0.900 / 0.818 | 0.375 | 0.770 / 0.004 | 0.901 | 0.024 / 0.021 |
| D | Random Forest | 0.442 | 1.000 / 0.818 | 0.375 | 0.892 / 0.000 | 0.939 | 0.020 / 0.046 |
| D | Robust-MAD baseline (3.5) | n/a | 0.099 / 0.903 | n/a | 0.179 / 0.713 | n/a | n/a |

All four preregistered checks hold: H1 parity, H2 guards (9 of 9 unknown-input cases per model), H3 drift lowers coverage, and H4 baselines reported. The PRIOR baseline (always NORMAL) has recall 0 and undefined precision.

**Interpretation.**

- **Drift.** The B01 v1 guard (`oovUncertainShare = 0.0`) turns any unseen template into UNCERTAIN. Under drift this abstains on about 56 % of test units and keeps decided precision high. End-to-end recall drops to 0.31–0.38. This is a usefulness and safety trade-off for a policy decision. Nothing in this run tuned it.
- **Synthetic workload.** The anomaly families are designed, not observed, so these figures say nothing about real-data detection.
- **Inflated throughput.** The `batchSeconds` and throughput fields in the EXP-10 file were measured while `tracemalloc` was active, which inflates them. Use `F02_PERFORMANCE_RESULTS.json` for timing.

### 4.2 EXP-11, NLP: assertion correctness

Results are in `F02_NLP_EVALUATION_RESULTS.json`.

The development set has 22 labelled assertions; the held-out set has 20. The held-out file's SHA-256 (`9736dffb…`) was recorded before the supplement was written, and the held-out set was evaluated once.

| Set | B02 exact match (polarity, certainty, attribution) | F02 candidate |
|---|---|---|
| Development | 15 / 22 | 22 / 22 (developed against this set) |
| Held-out | 9 / 20 | 20 / 20 |

**Limits.**

- Both sets are small and same-author.
- The held-out sentences were written by the engineer who had just seen the gap, so they share its phrasing class.
- This is evidence that the rules behave as specified, not an estimate of real-world accuracy.

On the 72 B03 synthetic development documents (100 assertion records) the supplement changed 0 assertions, and 0 spans failed re-verification. This is descriptive only, with no reference labels.

### 4.3 EXP-11, LLM/RAG

Results are in `F02_LLM_EVALUATION_RESULTS.json`.

**No language model was executed.** There is no llama.cpp runtime or model weights in this workspace, and the canonical model and hosting decisions PD-06 and PD-07 are unresolved.

The 240 B03 synthetic **development** queries (seed 1103; manifest digests verified) were run through the F02 boundary in two modes:

- `EXTRACTIVE_BASELINE`: B03's labelled comparator;
- `MODEL` with no provider: UNAVAILABLE plus the labelled extractive fallback.

| Metric (both modes identical) | Value |
|---|---|
| Admission | 68 registered. 4 refused for INPUT_DIGEST_MISMATCH (dev-doc-007/017/027/037, the corpus's tamper simulations). |
| Expected answer delivered (answerable, n = 180) | 0.911 (164/180) |
| Expected answer automatically accepted as a verbatim fact | 0.761 (137/180) |
| Answerable with no automatically accepted fact | 0.239 (43/180). This is stored in the results JSON as `rates.excessiveAbstention`, a **mislabel** corrected at publication: only **7/180** answerable queries were actually abstained (extractive mode). See `F02_RAG_240_RECONCILIATION.json`. |
| Correct abstention on unanswerable (n = 40) | 1.000 (40/40; 0 facts delivered) |
| Integrity-failure queries with no fact (n = 20) | 1.000 (20/20) |
| Facts citing integrity-failed evidence | 0 |
| Cross-tenant or cross-scope canary disclosures (240 results) | 0 |
| Delivered instruction-like text | 0 |
| Envelope or span re-verification violations | 0 |
| Latency p50 / p95 | 2.2 ms / 2.6 ms |

The adversarial cases in the tests use B03's scripted TEST DOUBLE, never reported as model performance:

- foreign-canary leak → the whole output is withheld;
- fabricated citation → the claim is withheld;
- obedience to an injected instruction → withheld.

The historical B03.01 genuine-inference results (Qwen3-4B Q4_K_M) are unchanged and are not re-measured here.

## 5. Performance

Results are in `F02_PERFORMANCE_RESULTS.json`. These are laboratory figures from a single process and a single machine. They are not targets.

| Operation | p50 |
|---|---|
| ML single-unit predict | LR 0.16 ms; RF 4.2 ms; IF 6.7 ms |
| ML predict for 1,000 units | 0.14–0.17 s |
| NLP prose, 1 KB / 100 KB / 500 KB / 1.9 MB | 5 ms / 0.54 s / 2.7 s / 11.1 s |
| NLP unbroken text, 10 KB / 100 KB / 500 KB / 1.9 MB (segmented) | 0.64 s / 6.5 s / 32.6 s / 126 s |
| NLP unbroken text, 10 KB / 100 KB (unsegmented) | 3.0 s / over 60 s (TIMEOUT) |
| RAG extractive explain, 100 / 1,000 / 5,000 documents | 2.0 / 3.8 / 14.5 ms |
| Engine I boundary (two evaluations plus check) | 0.30 ms |

**Resource finding (F02-RES-01).** 1.9 MB of unbroken text reaches a child-process peak RSS of about 3.9 GB. Each B02 mention carries every cue in its clause, so output size grows with mention density even after segmentation. This is a resource-exhaustion risk and must be bounded before any service exposure, by a lower input cap for unbroken text or a cue-list policy decision in B02. It is handed to F04.

LLM inference latency was not measured, because no runtime is available.

## 6. Security posture (summary; details in `F02_AI_SECURITY_RESULTS.json`)

F02 code imports neither pickle, joblib nor skops. Model artifacts are JSON-only and must match a trusted digest.

Isolation and authorization:

- Tenant isolation is enforced at every boundary.
- Evidence grants and classification scope are checked.
- Separation of duties applies to model promotion and to LLM review.

Integrity:

- Protected integrity outcomes are taken only from verification records.
- Caller-supplied claims are discarded.
- Foreign-tenant checks are dropped.
- Retrieved text is treated as data, injection-like text is flagged, and foreign canaries withhold the whole output.

Network and audit:

- An autouse test fixture blocks sockets in all F02 tests.
- Audit details are sanitized.

**Not provided by F02:**

- encryption at rest;
- rate limiting;
- persistence with RLS;
- a durable audit binding;
- a dependency vulnerability scan (OSV/pip-audit could not be run without a network). This belongs to F04.

## 7. P32 trust boundary

`F02_TRUST_INTEGRATION_CONTRACT.md` maps the IN-06 envelope to Engine I `ModelAssessment` without adding fields or any aggregate.

Testing ran against the real Engine I:

- In 300 seeded random snapshots covering all four proof-gate outcomes, AI inputs never changed I, A, C, R, Q or U, the proof gate, the interpretation or the unresolved set.
- A confident ML "NORMAL" does not lift PROOF_FAILED.
- An untrusted signer stays PROOF_UNTRUSTED.

**Blocker OD-I-8.** The reference Engine I accepts only `synthetic=True` model inputs, so genuine-model or real-evidence outputs are reported as `REJECTED_BY_ENGINE_I_REFERENCE` and are not substituted. P32 is not complete.

## 8. Acceptance position

No phase is declared complete, and canonical statuses are unchanged (P29, P30, P31 and P32 are PLANNED in the roadmap). P09 has no approved acceptance-criterion IDs, so `F02_ACCEPTANCE_MATRIX.json` maps behavioural scenarios and requirements and records the evidence class of each item.

The matrix covers 83 items: the 58 scenarios of stories US-M18-* to US-M21-*, 10 requirements, 2 experiments, 2 black-box scenarios and 11 security controls.

- PASS (controlled fixture, same-author): 16;
- PARTIAL: 50;
- BLOCKED: 4;
- NOT_VERIFIED: 13;
- FAIL: 0.

Most scenario items are PARTIAL for two recurring reasons:

- **Denials (-C / -D scenarios):** denials are enforced, but F02 emits no denial audit record.
- **SM-12:** states are not persisted.

The 10 M21 trust-vector and risk scenarios are NOT_VERIFIED because they are P32/F01 scope.

None is independent evaluation, genuine runtime qualification of an LLM, or formal acceptance.

## 9. Remaining blockers

**Policy decisions:**

- PD-06 and PD-07: model, hosting and data processing;
- B02-PD-02: PARTIAL mapped to SM-12;
- B03-PD-01 to PD-08;
- OD-I-8: Engine I model-input contract;
- the B01 OOV-uncertain policy (`oovUncertainShare = 0.0`) and its usefulness trade-off;
- the B02 cue-list size policy (F02-RES-01).

**Security (F04):**

- dependency scan;
- resource bound for unbroken NLP input;
- rate limits;
- encryption at rest.

**Integration (Master Engineering):**

- persistence of ENT-AN_JOB, ENT-MODEL, ENT-FEATURE and ENT-ML/NLP/LLM_RESULT with RLS;
- API routes;
- `OPERATIONS` entries;
- audit binding;
- a worker lease for SM-12;
- inclusion of Engine I in the product tree (F01/P32).

**Runtime:**

- no LLM runtime or weights;
- no `skops`;
- no `hypothesis`;
- no real ML datasets in this workspace.

**Independent evaluation:** EXP-10, EXP-11, BB-13 and BB-15 all need independently sealed data and human adjudication.

## 10. Counts and invariants

| Item | Value |
|---|---|
| Genuine external writes | **0**: no Registry, STIX, BCBCTI or blockchain interaction, and no network access from F02 code |
| Protected references | `main`, `feature/veritrace-v0-foundation`, all other-agent branches, and migrations 0001–0005 are unchanged. No shared product file was modified: the diff is additions only (§ handoff). |
| Git | Nothing committed, pushed or merged. |
