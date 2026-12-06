# CLAUDE.B02 — Engineering report: cybersecurity NLP research reference

| | |
|---|---|
| Package | CLAUDE.B02 (independent NLP research reference) |
| Date | 2026-12-06 |
| Baseline | `28968c9e35f5a7b7231825e94e3bf8bea0950558` (main, feature/veritrace-v0-foundation) |
| Working branch | `research/veritrace-nlp` (local only). The harness-designated branch `claude/sleepy-johnson-g1b5mg` also points at the baseline. Nothing was committed, pushed or merged |
| Write scope | `prototypes/artificial-intelligence/b02-nlp/`, `docs/cloud/package-b/b02/` |
| Evidence class | **Prototype research evidence.** This is not formal completion of P30, M19 or EXP-11, and not independent black-box validation (BB-09 / BB-13 / BB-15) |

Every result below is tagged as **DESIGN**, **IMPLEMENTED**, or **VERIFIED-RUNTIME**. VERIFIED-RUNTIME means the result was measured in this workspace.

## 1. Canonical mapping
| Canonical item | B02 artefact |
|---|---|
| P30 (PLANNED; depends on P27; no phase authorization to advance) | B02 is a research reference that feeds P30. P30 status is not changed |
| M19 CAP-19-01: typed indicators and named entities with byte and char spans | `indicators.py`, `entities.py`, `perceptron.py`, `document.py`, `pipeline.py` |
| M19 CAP-19-02: normalisation; attributable relations as proposed inferences | `pipeline._resolve`, `relations.py`, `stix_export.py`. Lifecycle is `PROPOSED_INFERENCE_UNADJUDICATED` |
| IF-25 / ENT-NLP_RESULT (byte+char offsets) | result schema `veritrace.b02.nlp_result.v1` (proposed mapping; see handoff §3) |
| SM-12 RESULT_READY / ABSTAINED / FAILED / UNAVAILABLE | RESULT_READY, ABSTAINED and FAILED are emitted. The library adds `PARTIAL` (open decision B02-PD-02). UNAVAILABLE belongs to the service layer |
| Requirements ARCH-02, ARCH-03, INN-02, INN-06 | Offline standalone component with versioned, digest-pinned resources. NLP output is advisory and evidence-attributed |
| Controls SC-03/04/06/09/10/11/15 | Input bounds and rejection reasons. Instruction-like text treated as data. No network. Digest-verified JSON-only model loading. No MD5/SHA-1 integrity use. Hashes found in text marked `CTI_OBSERVABLE_NOT_INTEGRITY_PROOF` |
| Stories US-M19-001 / US-M19-002; scenarios BS-M19-001-A/B/C/D/SM-12, BS-M19-002-A/E/C/D | Covered by tests in `tests/test_pipeline.py`, `test_indicators.py`, `test_relations.py` and `test_context.py`. Story acceptance status is **not changed** (DoR/DoD require phase authorization) |
| EXP-11 (NOT_EXECUTED; data "CEIB annotated reports"; baseline regex and lexical/extractive; **no numeric thresholds**) | Only the NLP half was exercised, on substitute real corpora. No threshold was invented. EXP-11 stays NOT_EXECUTED |
| DS06 ATT&CK STIX | Acquired and pinned (v20.1) |
| DS09 CEIB | PROPOSED and unavailable |

## 2. Implementation (IMPLEMENTED; VERIFIED-RUNTIME by tests)
The runtime uses only the Python standard library, so it has no third-party runtime dependencies. Stages:

1. **Document intake** (`document.py`).
   - Byte and str input up to 2 MiB.
   - Rejection reasons: INVALID_DOCUMENT_ID, INVALID_UTF8, BINARY_CONTENT, DOCUMENT_TOO_LARGE, UNSUPPORTED_INPUT_TYPE, INVALID_UNICODE.
   - Warnings: CONTROL, BIDI, ZERO_WIDTH, BOM, PRIVATE_USE, NOT_NFC.
   - The original text is never rewritten. Each span is checked so that its char offsets and its UTF-8 byte offsets decode to the same text.
   - Sentence segmentation protects abbreviations, indicators and log lines. Tokenisation keeps indicators atomic.
2. **Indicators** (`indicators.py`, RULESET 1.0.0).
   - Types: URL, email, IPv4/IPv6 (with address class), domain, MD5/SHA-1/SHA-256/SHA-512 observables, CVE, CWE, and ATT&CK technique/tactic IDs.
   - Defanged forms such as `hxxp`, `[.]`, `(dot)` and `[@]` are refanged; the original surface and the normalised value are both kept.
   - Domain validation covers the IDNA check, the PSL/ICANN TLD list (1,446 entries), mixed-script homoglyphs, filename/TLD collisions and reverse DNS.
   - Overlaps resolve to the longest span. Rejected candidates are kept with reason codes.
3. **NER**, with three separate methods.
   - **Dictionary**: ATT&CK 20.1 gazetteer (1,977 entries; lifecycle-aware; ambiguous aliases and multiple KB candidates are flagged).
   - **Heuristic rules**: R-MAL-HEAD, R-MAL-CALLED, R-ACT-HEAD, R-ACT-ID and R-CAMPAIGN.
   - **Trained**: averaged structured perceptron with BIO-constrained Viterbi and calibrated span confidence.
   - Precedence is validated indicator > dictionary > statistical > rule. Disagreements are kept as `alternatives` with `CONFLICTING_READING`.
   - `DOCUMENT_PROPAGATION` labels repeated mentions of names that rules or the model introduced.
4. **Context** (`context.py`). Each mention gets an assertion status: ASSERTED, NEGATED, HYPOTHETICAL, UNCERTAIN, HISTORICAL or REPORTED. It also gets polarity, certainty, temporality, attribution and disposition (MALICIOUS_CLAIMED, BENIGN_CLAIMED or UNKNOWN). Every assertion carries reason codes, cue spans and `factuality=TEXTUAL_ASSERTION_UNVERIFIED`. Instruction-like spans are detected and flagged but never followed.
5. **Relations** (`relations.py`). Only explicit predicates are extracted: uses, exploits, communicates-with, drops, variant-of, attributed-to, targets, plus association phrases (`related-to`, UNCERTAIN). Active, passive and "during campaign" frames are handled, coordinated objects are supported, and clause breaks block a match. Co-occurrence alone never creates a relation.
6. **Normalisation and CTI** (`pipeline.py`, `stix_export.py`). Entities resolve to KB identifiers or normalised values, with contradictions recorded. Prototype STIX 2.1 export follows B02-PD-05. SCO IDs are deterministic UUIDv5 values, checked against the independent `stix2` library.
7. **Standalone CLI.** `python -m veritrace_b02 extract|validate|demo` runs offline.

## 3. Data (VERIFIED-RUNTIME; see `B02_DATASET_QUALIFICATION.json`)
- **Candidates reviewed (11):** CyNER, ATT&CK DS06, PSL, APTNER, DNRTI, CASIE, Stucco, NVD, Hugging Face, DS09 CEIB and DS08.
- **Qualified (3):** CyNER and ATT&CK 20.1 for evaluation; PSL as a reference list.
- **Budget:** B02 downloaded 56,426,812 bytes. Aggregate use with B01 is 300,561,390 of 2,147,483,648 bytes (14.0%).
- **Network:** unchanged. NVD, Hugging Face and attack.mitre.org were refused by the policy and were not bypassed.
- **Source disagreements:**
  - SD-B02-01: CyNER text provenance versus the repository's MIT licence.
  - SD-B02-02: ATT&CK records affiliation phrases as `uses`.
- **Counts:**
  - CyNER sentences: train 2,811, valid 813, test 748. Token counts are 68,191, 19,530 and 19,270.
  - ATT&CK relation descriptions: DEV 104 (34 groups) and TEST 135 (36 groups).
  - Synthetic held-out set: 400 documents.
- **Leakage controls:**
  - CyNER has no document boundaries. 9 test sentences also appear in train, and a deduplicated 739-sentence test was also scored.
  - ATT&CK items are split by source group, with 0 overlap.
  - Both tests were sealed under a code digest and opened once as PRIMARY. A later REPRODUCTION opening is logged.
  - One freeze was regenerated before any opening (`runs/ledger/freeze_regeneration_01.json`).
  - Final synthetic figures use seed 917. Development used seed 20261206.

## 4. Results

### 4.1 CyNER sealed test: entity spans (REAL third-party corpus, not CEIB)
Exact matching requires the same start, end and type. Partial matching requires the same type and an overlapping span. 95% CIs come from a sentence-level percentile bootstrap (1,000 reps, seed 20261206).

| System | Exact P | Exact R | Exact micro-F1 [CI] | Exact macro-F1 | Partial micro-F1 [CI] |
|---|---|---|---|---|---|
| Statistical perceptron (trained) | 0.781 | 0.533 | **0.634** [0.596–0.668] | 0.470 | 0.688 [0.653–0.720] |
| Combined pipeline | 0.714 | 0.513 | 0.597 [0.554–0.636] | **0.570** | 0.679 [0.645–0.711] |
| Indicator rules (scored on Indicator + Vulnerability only) | 0.734 | 0.151 | 0.251 [0.171–0.334] | 0.450 | 0.331 |
| ATT&CK dictionary (scored on Malware only) | 0.714 | 0.062 | 0.114 [0.052–0.178] | 0.114 | 0.114 |
| Heuristic rules (scored on Malware only) | 0.353 | 0.050 | 0.087 [0.044–0.136] | 0.087 | 0.225 |

Per type, exact matching, statistical versus combined:

| Type | Gold | Statistical P / R / F1 [F1 CI] | Combined P / R / F1 [F1 CI] |
|---|---|---|---|
| Indicator | 301 | 0.868 / 0.831 / 0.849 [0.807–0.886] | 0.724 / 0.731 / 0.727 [0.638–0.804] |
| Malware | 242 | 0.674 / 0.393 / 0.496 [0.429–0.567] | 0.688 / 0.483 / 0.568 [0.505–0.630] |
| Organization | 134 | 0.720 / 0.134 / 0.226 [0.144–0.316] | 0.655 / 0.142 / 0.233 [0.142–0.327] |
| System | 249 | 0.742 / 0.542 / 0.626 [0.561–0.700] | 0.724 / 0.474 / 0.573 [0.507–0.647] |
| Vulnerability | 10 | 0.333 / 0.100 / 0.154 [0.0–1.0] | 1.000 / 0.600 / 0.750 [0.0–1.0] |

Interpretation:
- **Mixed result.** Combining the methods raises macro-F1 by improving Malware and Vulnerability. It lowers micro-F1: Indicator F1 falls from 0.849 to 0.727 and System F1 from 0.626 to 0.573. This is consistent with validated-indicator spans displacing CyNER's broader, differently bounded "Indicator" annotations under the fixed precedence. That cause is a hypothesis; no ablation was run on the sealed test.
- **Generalisation.** Recall is 0.828 on surfaces seen in training (n=319) and 0.381 on unseen surfaces (n=617).
- **Duplicates.** The deduplicated test gives micro-F1 0.635.
- **Calibration.** ECE is 0.019 over 639 predictions.
- **Unscored predictions.** Types outside the CyNER label set were predicted but not scored: 6 technique IDs and 46 dictionary hits.

### 4.2 ATT&CK sealed TEST: relations (REAL curated MITRE text, short sentences)
Scoring requires exact endpoint spans, the `uses` predicate and the correct direction. CIs use a cluster bootstrap by source entity.

| Setting | n | Recall [CI] | Strict precision, lower bound [CI] | Precision among gold-endpoint uses [CI] | Direction errors |
|---|---|---|---|---|---|
| KNOWN_ENTITY | 135 | 0.748 [0.636–0.837] | 0.727 [0.612–0.835] | 0.856 [0.733–0.964] | 0 |
| HELD_OUT_SOFTWARE (97 IDs removed) | 135 | 0.081 [0.040–0.139] | 0.393 [0.207–0.619] | 0.846 [0.688–1.0] | 0 |

- Endpoint NER recall in KNOWN_ENTITY: actors 1.0, software 0.993, campaigns 1.0. In HELD_OUT, software recall drops to 0.158.
- The relation stage depends on endpoint recognition. Unseen software names are the main failure.
- DEV recall improved from 0.60 to 0.779 during rule development. TEST was never used for development.
- Affiliation and linkage phrases are deliberately emitted as `related-to` (SD-B02-02), so they count as misses.

### 4.3 SYNTHETIC held-out (seed 917, 400 documents; functional evidence, **not** real-world accuracy)
- IP extraction: 400/400.
- Unfamiliar malware name recognised: 400/400.
- Malformed indicators rejected: 400/400.
- Relations: 350/350 found with correct status, 0 false affirmations from non-asserted text, and 0 spurious relations across 50 co-occurrence-only documents.
- Disposition accuracy: 1.0.
- Mention assertion accuracy: 0.875. All 50 errors are gold ASSERTED predicted as NEGATED. In "X does not communicate with 192.0.2.1" the generator labels the IP ASSERTED, while the pipeline scopes the negation over the object. This is a convention disagreement (B02-PD-04), and the template oracle was not changed to match the pipeline.

### 4.4 Unknown inputs and robustness (VERIFIED-RUNTIME)
| Input | Status | Reason or notes |
|---|---|---|
| Empty, whitespace | ABSTAINED | EMPTY_OR_WHITESPACE_DOCUMENT |
| Invalid UTF-8, binary with NUL | FAILED | INVALID_UTF8 |
| Oversize | FAILED | DOCUMENT_TOO_LARGE |
| JSON, CSV, mixed log, non-Latin | RESULT_READY | — |
| Instruction-like | RESULT_READY | flagged, not executed |
| JSON with embedded instruction | RESULT_READY | flagged, not executed |

Robustness evidence:
- Property tests (Hypothesis) cover byte/char mapping, sentence partitioning, exact indicator spans on arbitrary text, IPv4/IPv6 extraction against the `ipaddress` oracle, hash-length classification, and metric and BIO chunking against the independent conlleval oracle.
- The synthetic generator randomises defanging.
- The seen/unseen and held-out-software settings measure generalisation.

Not done: a perturbation study on real text (casing, OCR noise, typos). Robustness is therefore PARTIAL.

### 4.5 Performance (VERIFIED-RUNTIME; 4-vCPU Xeon 2.1 GHz, CPython 3.12.3, no GPU, 5 reps; `B02_BENCHMARK_RESULTS.json`)
**Batch throughput:**

| Workload | Configuration | Time | Throughput |
|---|---|---|---|
| CyNER test, 748 docs / 112,569 chars | Full pipeline | 1.643 s ± 0.070 | 455 docs/s |
| CyNER test, 748 docs / 112,569 chars | Deterministic only | 0.192 s | 3,887 docs/s |
| Synthetic, 200 docs | Full pipeline | 0.476 s | 420 docs/s |

**Single document (about 175 chars):** median 2.5 ms and p95 4.4 ms for the full pipeline; median 0.71 ms for deterministic only.

**Component timings:**
- Indicator extraction: 35k chars in 19 ms.
- Model load: 0.043 s. Gazetteer load: 0.011 s.
- Training: 25.2 s, peak RSS 136 MB.
- Model size: 1.41 MB.

**Scaling:** **superlinear (PERF-B02-01).**

| Input size | Time |
|---|---|
| 1k chars | 0.012 s |
| 10k | 0.113 s |
| 100k | 1.53 s |
| 500k | 22.9 s |
| 1M | 82.4 s |

Profiling shows mention-by-sentence linear scans (`pipeline.py:164`, `:292`, `:352`). These were not fixed because the code is frozen under the sealed-test digest.

**Memory:** tracemalloc peak is 37.8 MB on a 1M-character document; process peak RSS is 164.6 MB.

These figures are prototype measurements and must not be extrapolated to the integrated system.

## 5. Verification (VERIFIED-RUNTIME)

**Automated tests**
- 134 pytest tests pass on CPython 3.12.3 (fresh hash-locked install) and on 3.13.18.
- The suite includes property tests and a socket-blocking no-network fixture.

**Independent oracles.** None of the expected results are computed by the code under test:
- the stdlib `ipaddress` module for IP addresses;
- a separate conlleval-style BIO chunker for metrics;
- the `stix2` 3.0.2 library for SCO IDs;
- hand-computed expected spans and byte offsets;
- the synthetic template oracle, which comes from the generator rather than the pipeline.

**Mutation testing.** 22 targeted mutants were run; 21 were killed.
- M14 survived. A 30,000-layout probe found no behavioural difference, so it is equivalent.
- M02, M15 and M19 first survived. That exposed test gaps, which were closed.

**Coverage** (runtime modules; experiment, benchmark, acquisition and mutation drivers omitted):

| | Statements | Branches |
|---|---|---|
| Python 3.12 | 1527/1622 (94.14%) | 600/694 (86.46%) |
| Python 3.13 | 1527/1622 (94.14%) | 601/694 (86.60%) |

The lowest-covered module is `stix_export.py` at 82.6%.

**Dependencies**
- The runtime has none.
- 39 development packages are pinned with hashes.
- pip-audit (PyPI advisory source) reports 0 known vulnerabilities. OSV was not queried, so audit coverage is incomplete.
- Development licences were recorded (`runs/dev_dependency_licences.json`).

**Model security**
- Weights are JSON only.
- The SHA-256 digest is checked before parsing, and the schema, labels and weights are validated after.
- No pickle, torch or joblib formats are accepted.
- Mutant M20, which removes the digest check, is killed.

**Reproducibility** (`evidence/B02_REPRODUCIBILITY.json`)
- Fresh install: OK.
- The sealed CyNER and ATT&CK reproductions are identical to the primary openings.
- Retraining produced an identical model digest.
- The demo result digest `972724f1…` is identical on 3.12 and 3.13.
- Cross-host and independent-party reproduction: NOT_VERIFIED.

## 6. Security and restriction compliance
- Input documents are treated as data. Instruction-like text is flagged and never executed.
- No extracted indicator was resolved or visited. The tests block sockets.
- No private evidence was sent to an external service. Only pinned public artifacts were downloaded.
- MD5 and SHA-1 appear only as CTI observables extracted from text. Every integrity check uses SHA-256.
- Raw data, the derived gazetteer, model weights and run outputs are git-ignored.
- No FastAPI routes, databases or authentication contracts were added.
- Package C and B01 were not touched. Nothing from B03 (LLM/RAG) was started.

## 7. Limitations
1. CEIB, the EXP-11 data, is unavailable. The real-data results come from CyNER (narrow domain, undocumented annotation) and short ATT&CK sentences. They are not full-report CTI accuracy.
2. No pretrained transformer comparator was used, because Hugging Face is blocked. The trained model is a lightweight perceptron.
3. CyNER's document-level leakage cannot be verified.
4. Generalisation to unseen names is weak. CyNER unseen recall is 0.381, and ATT&CK held-out software relation recall is 0.081.
5. Context and negation were verified only on synthetic data and unit tests. No real annotated assertion corpus exists.
6. Full-pipeline runtime grows quadratically (PERF-B02-01).
7. CVE and CWE references are syntactic only. Existence checks against NVD are blocked.
8. The STIX export is a prototype and its policy is not canonical.

## 8. Open design decisions
| ID | Decision | Prototype choice |
|---|---|---|
| B02-PD-01 | Entity taxonomy and label maps (no canonical taxonomy exists) | MALWARE, TOOL, THREAT_ACTOR, CAMPAIGN, ATTACK_TECHNIQUE, ATTACK_TACTIC, SOFTWARE_SYSTEM, ORGANIZATION, VULNERABILITY_NAME, CVE, CWE, the indicator types, INDICATOR_UNTYPED (statistical CyNER `Indicator`), UNTYPED_NAMED_ENTITY. CyNER map in `pipeline.STAT_LABEL_MAP` |
| B02-PD-02 | SM-12 has no PARTIAL state | The library emits PARTIAL plus fallback reasons |
| B02-PD-03 | Confidence semantics | Calibrated span precision for the model; fixed priors for rules and dictionary; not cross-comparable |
| B02-PD-04 | Negation scope | Mention-level NegEx scope covers the negated predicate's object |
| B02-PD-05 | STIX export | SCOs with spec UUIDv5 IDs; no `indicator` SDOs; only ASSERTED/REPORTED explicit-predicate relations; caller-supplied `created` |
| B02-PD-06 | Affiliation/linkage text | `related-to` (UNCERTAIN), not `uses` |
| B02-PD-07 | Maximum plausible CVE year | 2027, configurable |
| B02-PD-08 | Bare `::` IPv6 | Excluded as an indicator |

## 9. Acceptance criteria
| ID | Result | Basis |
|---|---|---|
| B02-01 | PASS | HEAD = `28968c9…`. `research/veritrace-nlp` created from it (local) |
| B02-02 | PASS | §1 mapping to P30, M19, CAP-19-01/02, IF-25, SM-12, stories, EXP-11 and DS06/DS09 |
| B02-03 | PASS | 11 candidates assessed with licence and provenance evidence. SD-B02-01 remains open |
| B02-04 | PARTIAL | Real data was qualified and acquired (CyNER, ATT&CK 20.1). The EXP-11 dataset (CEIB) is unavailable, and CyNER's annotation methodology and text rights are undocumented |
| B02-05 | PASS | Intake, segmentation and tokenisation are implemented and tested |
| B02-06 | PASS | Char and byte spans are verified by tests (property and mutant M16) |
| B02-07 | PASS | Indicator types including defanged forms, tested |
| B02-08 | PASS | Validation tested against independent oracles. Mutants M01–M08 killed |
| B02-09 | PASS | Dictionary, heuristic and trained NER implemented and evaluated on real data |
| B02-10 | PASS | CVE and CWE extraction verified by tests and on CyNER (indicator rules: Vulnerability precision 1.0, 5 of 10 gold). Existence checks against NVD are BLOCKED; references are marked textual-only |
| B02-11 | PASS | Explicit-predicate relations; no co-occurrence relations |
| B02-12 | PASS | Refang, IDNA, KB resolution, value normalisation and prototype STIX |
| B02-13 | PARTIAL | Verified by unit tests and synthetic data. No real-data assertion evaluation. 50 negation-scope disagreements |
| B02-14 | PASS | Explicit states, reason codes, calibrated confidence (ECE 0.019), ambiguity and contradiction flags |
| B02-15 | PASS | All claims are `TEXTUAL_ASSERTION_UNVERIFIED` and relations are unadjudicated proposals. Synthetic: 0 false affirmations, 0 co-occurrence relations. The result notice and the handoff invariant state that NLP output carries no authority over cryptographic verification; the pipeline performs no verification decisions |
| B02-16 | PASS | Indicator, dictionary and heuristic baselines scored on the CyNER sealed test with CIs |
| B02-17 | PASS | Perceptron trained, selected on valid, scored once on the sealed test. Transformer comparators BLOCKED |
| B02-18 | PARTIAL | Seal/freeze discipline and a group-disjoint ATT&CK split. CyNER has no document boundaries (9 test sentences overlap train; deduplicated score reported) |
| B02-19 | PASS | Per-type P/R/F1 with CIs, exact and partial |
| B02-20 | PASS | ATT&CK sealed TEST with cluster CIs in two settings, plus synthetic. Full-report relation evaluation not available |
| B02-21 | PASS | 10 unknown-input classes with explicit statuses and reasons |
| B02-22 | PASS | Offline CLI and library. Demo deterministic across 3.12 and 3.13 |
| B02-23 | PASS | 134 tests pass on 3.12 (fresh) and 3.13 |
| B02-24 | PARTIAL | Independent oracles, property tests and mutation checks executed. Independent-evaluator black-box validation (BB-09/13/15) NOT_VERIFIED |
| B02-25 | PASS | Measured throughput, latency, scaling, memory, training time and model size |
| B02-26 | PARTIAL | Hash-locked dependencies; pip-audit clean (PyPI source only, OSV not queried); model integrity controls tested. Dataset redistribution rights unresolved |
| B02-27 | PASS | Fresh install; identical sealed reproductions, model digest and demo digest. Cross-host reproduction not done |
| B02-28 | PASS | `B02_INTEGRATION_HANDOFF.md` |
| B02-29 | PASS | Every changed or untracked path is within the two authorized directories. No commits since the baseline |
| B02-30 | PASS | No canonical document, Package C, B01 or protected branch modified. P30 and EXP-11 statuses unchanged. B03 not started |

## 10. Next required action
A developer should review this workspace and decide whether to authorize publication: a commit or push of the source, tests and docs only, keeping data, artifacts and runs untracked. They should also resolve SD-B02-01 (CyNER text rights) and decisions B02-PD-01..08.

P30 work depends on P27 and on explicit phase authorization. It also needs CEIB (DS09) annotation and independent evaluation for EXP-11.

Fixing PERF-B02-01 needs a new development cycle with a fresh freeze.
