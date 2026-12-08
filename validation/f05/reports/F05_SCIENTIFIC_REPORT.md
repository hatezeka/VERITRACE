# F05 scientific validation report (EXP-01 to EXP-12; P36 preparation, P38 inputs)

| | |
|---|---|
| Candidate | MEC05 qualified tree `8b6b5c1` (product tree `8e0b1d30…`). **Pre-freeze component candidate; not final.** |
| Run | `runs/A3-mec05-8b6b5c1` (final; fresh sealed holdout; seed commitment in `summary.json`) |
| Catalog | `docs/research/SCIENTIFIC_EXPERIMENT_CATALOG.json` and `SCIENTIFIC_EXPERIMENTS.md`, unchanged |
| Evaluator | Separate-session AI evaluator; **no human adjudicator participated** |

## Preserved protocol

The catalog's hypotheses, comparators, evidence requirements and denominators are kept as written:

- **No invented thresholds.** No effect size, sample size or latency budget is invented. Where the catalog
  requires a preregistered benefit and none exists, the comparative part is BLOCKED or NOT_VERIFIED, never
  PASS.
- **Evidence classes are kept apart:**
  - runtime observations of the product API, against the labelled TEST DOUBLE upstream;
  - runtime observations of the independent verifier CLI;
  - laboratory fixture comparisons. For these, the candidate's `veritrace_math` runs in a separate isolated
    interpreter and is compared with the D01 oracles and pinned third-party vectors.

  These classes are never pooled into one metric.

## Results

<!-- TABLE:exp -->
| ID | Experiment | Hypothesis (preserved) | Status | Cases by evidence class (PASS/FAIL/BLOCKED) |
|---|---|---|---|---|
| EXP-01 | Original Evidence Content Integrity | Verify original and altered bytes against oracle | **PASS** | RUNTIME_INDEPENDENT_VERIFIER_CLI: 20/0/0<br>RUNTIME_PRODUCT_API_WITH_LABELLED_TEST_DOUBLE_UPSTREAM: 4/0/0 |
| EXP-02 | Metadata Integrity | Compare reordered whitespace Unicode and invalid inputs | **PASS** | LAB_FIXTURE_LIBRARY_COMPARISON: 258/0/0 |
| EXP-03 | Digital Signature Verification | Check valid, wrong-domain, malformed, revoked and unknown cases | **PASS** | LAB_FIXTURE_LIBRARY_COMPARISON: 450/0/0 |
| EXP-04 | Merkle Proof Verification | Check empty, odd and single trees, wrong index/size and mutated sibling | **PASS** | LAB_FIXTURE_LIBRARY_COMPARISON: 471/0/0<br>RUNTIME_INDEPENDENT_VERIFIER_CLI: 5/0/0 |
| EXP-05 | Missing Evidence Detection | Replay resets, late arrivals and gaps; score transitions against sealed oracle | **BLOCKED** | - |
| EXP-06 | Registry Reliability | Exercise authorized P04 cases and inspect receipts and historical binding | **BLOCKED** | - |
| EXP-07 | Evidence Provenance and Chain of Custody | Test branching custody, authorized cycles and forbidden derivation cycles | **PARTIAL** | NO_EXECUTION: 0/0/2<br>RUNTIME_PRODUCT_API_LOCAL_ONLY: 10/0/0 |
| EXP-08 | SOC/SIEM Detection | Replay same event classes and adjudicate by incident | **BLOCKED** | - |
| EXP-09 | CTI Quality and Correlation | Test independent, syndicated, expired and contradictory assertions | **BLOCKED** | - |
| EXP-10 | Machine Learning Evaluation | Freeze candidate before sealed holdout; report model/cohort results | **BLOCKED** | - |
| EXP-11 | NLP and LLM Evaluation | Score NLP independently; test supported answers and benign untrusted instructions | **BLOCKED** | - |
| EXP-12 | Performance and Resource Efficiency | Replay paired traces, track saturation and recovery | **NOT_VERIFIED** | - |
<!-- /TABLE:exp -->

## Agreement by comparison

The acceptance criterion comes from the catalog: no invalid input is accepted, and every valid input is.
Exact-verdict agreement is recorded wherever the two implementations use different outcome vocabularies.

<!-- TABLE:exp-agreement -->
| Experiment | Comparison | n | Acceptance agreement | Exact-verdict agreement |
|---|---|---|---|---|
| EXP-01 | verifier (RUNTIME_INDEPENDENT_VERIFIER_CLI) | 20 | 20/20 | n/a (criterion is exact) |
| EXP-01 | intake-digest (RUNTIME_PRODUCT_API_WITH_LABELLED_TEST_DOUBLE_UPSTREAM) | 4 | 4/4 | n/a (criterion is exact) |
| EXP-02 | generated (LAB_FIXTURE_LIBRARY_COMPARISON) | 240 | 240/240 | n/a (criterion is exact) |
| EXP-02 | invalid (LAB_FIXTURE_LIBRARY_COMPARISON) | 12 | 12/12 | n/a (criterion is exact) |
| EXP-02 | rfc-vector (LAB_FIXTURE_LIBRARY_COMPARISON) | 6 | 6/6 | n/a (criterion is exact) |
| EXP-03 | lib (LAB_FIXTURE_LIBRARY_COMPARISON) | 240 | 240/240 | 200/240 |
| EXP-03 | wycheproof (LAB_FIXTURE_LIBRARY_COMPARISON) | 210 | 210/210 | 169/181 (+29 Wycheproof 'acceptable' vectors, no definite verdict) |
| EXP-04 | consistency (LAB_FIXTURE_LIBRARY_COMPARISON) | 24 | 24/24 | n/a (criterion is exact) |
| EXP-04 | inclusion (LAB_FIXTURE_LIBRARY_COMPARISON) | 241 | 241/241 | n/a (criterion is exact) |
| EXP-04 | root (LAB_FIXTURE_LIBRARY_COMPARISON) | 10 | 10/10 | n/a (criterion is exact) |
| EXP-04 | transparency-dev (LAB_FIXTURE_LIBRARY_COMPARISON) | 196 | 196/196 | n/a (criterion is exact) |
| EXP-04 | runtime (RUNTIME_INDEPENDENT_VERIFIER_CLI) | 5 | 5/5 | n/a (criterion is exact) |
<!-- /TABLE:exp-agreement -->

## Per experiment

- **EXP-01 (content integrity): PASS.** Intake receipt digests equal the oracle digest for four payload sizes up to
  2.8 MB. Every mutation was rejected by the independent verifier, and every original accepted:
  - bit flip;
  - last-byte flip;
  - truncation by one byte;
  - append of one byte.

  The sample is tiny, as the catalog itself warns. Throughput timings are in `summary.json` under
  `experiments.EXP-01.extra`.
- **EXP-02 (metadata, RFC 8785): PASS.** The candidate's JCS serializer matched the D01 oracle on these inputs:
  - the six cyberphone RFC vectors;
  - 240 generated values, rendered as indented, ASCII-escaped, re-spaced or reordered JSON, with edge numbers
    such as 5e-324, 1e21, -0.0 and 2^53;
  - 12 invalid inputs (duplicate member, NaN, Infinity, 1e400, lone surrogate, BOM, trailing data, invalid
    UTF-8, unterminated, single quotes, leading zero, control character), none of which was accepted.

  The catalog's validity note ("Registry may differ") stays open. The Registry's RFC 8785 conflict is outside
  this candidate.
- **EXP-03 (Ed25519): PASS on the acceptance criterion; exact verdicts differ.** No invalid, wrong-domain,
  wrong-key or high-S signature was accepted. All the Wycheproof valid and invalid vectors agreed on
  acceptance.

  Signatures of the wrong length are reported INDETERMINATE by the candidate and INVALID by the oracle. This is
  DEF-F05-05, which is advisory.

  The trust states (unknown, out of scope, wrong purpose, revoked) were exercised at runtime in BB-04. They
  were never accepted, and UNTRUSTED was distinguished from INVALID. The exception is malformed hex encodings,
  which give exit 3 (DEF-F05-04). Revocation policy time (PD-04) stays open.
- **EXP-04 (RFC 9162 Merkle): PASS.** All of these agreed with the oracle:
  - the transparency-dev inclusion and consistency vectors, under the D01 strict-width posture;
  - roots of generated trees of 1 to 300 leaves, plus the empty tree;
  - valid proofs, and proofs with a wrong index, wrong size, mutated sibling, truncation or extension;
  - consistency proofs, including a wrong first root and a dropped node.

  Mutating `merkle/inclusion.json` inside genuine packages was rejected at runtime.
- **EXP-05: BLOCKED.** No published candidate implements the observable gap model, so neither the comparator
  (fixed grace) nor the sealed stream oracle can run.
- **EXP-06: BLOCKED.** It needs genuine P04 fixtures, and the TAR allowances are exhausted. The TEST DOUBLE
  observations are supporting evidence only and do not qualify: they showed no blind replay and preserved
  uncertainty (BB-10, BB-11).
- **EXP-07 (provenance and custody): PARTIAL.** The typed-graph invariants hold through the API:
  - authorized `correlates_with` and `reports` cycles are accepted;
  - `derived_from` from an EVIDENCE source is refused, and so is a self-loop;
  - unknown edge types and dangling targets are refused;
  - a path is recovered;
  - the consistency report is served.

  The comparative benefit over a flat ledger is BLOCKED, because no preregistered comparator or effect size
  exists. Cycles between DERIVED revisions were not exercised through the forensic derivation workflow.
- **EXP-08: BLOCKED.** No SOC/SIEM module exists, SOC-CTI.01 is unpublished, and there is no LANL/CIC intake.
- **EXP-09: BLOCKED.** There is no CTI interface. No BCBCTI or STIX submission is authorized. The required
  human relevance adjudication is absent.
- **EXP-10: BLOCKED.** There is no gated Loghub/LANL/CEIB intake. F02 ML is service-level only and qualified
  on synthetic data, and it has no preregistered effect or resource bounds.
- **EXP-11: BLOCKED.** The experiment needs CEIB annotated reports with human labels. D01's independent
  evaluator guide (§4.1) requires **two independent human adjudicators**, who must not see the system output or
  each other's labels, with disagreements resolved and both original labels kept. Where the canonical procedure
  calls for a third adjudicator to resolve disagreements, that requirement stands. No human adjudicator took
  part, there is no approved genuine LLM (PD-06/PD-07), and F02 is not integrated.

  **AI evaluation does not replace these humans**, and this report produces no adjudication.
- **EXP-12 (performance and batching): NOT_VERIFIED.** The measurements are in the performance report. The
  catalog's comparator, fixed-size and fixed-time batching, cannot be configured in the candidate, and no
  deadline or benefit was preregistered. So the hypothesis "fewer anchors without violating deadlines" is not
  tested.

## Threats to validity

| Threat | Effect | Mitigation or residual |
|---|---|---|
| Correlated builders | The candidate's `veritrace_math` and D01's oracles were written by AI sessions from the same research notes. | Pinned third-party vectors (cyberphone, transparency-dev, Wycheproof) anchor both sides. Residual. |
| Laboratory fixtures, not runtime | EXP-02, EXP-03 and EXP-04 library comparisons do not prove that the API path uses the same code. | Runtime cases through the verifier CLI cover the same checks for EXP-01, EXP-03 (BB-04) and EXP-04. |
| Synthetic data | No data is representative. Metrics validate integrity invariants, not the quality of real-world detection or ML. | Stated per experiment. |
| TEST DOUBLE upstream | Anchoring and reconciliation behaviour comes from the candidate's own double. | The genuine parts are BLOCKED, not inferred. |
| Single host and session | No independent-machine reproduction. | `SHA256SUMS`, the pinned frameworks and the freeze manifest allow a rerun elsewhere with a new seed. |
| Evaluator independence | A separate AI session, not a human or an organization. | Recorded in every result. P38 human evaluation is still required. |
| Dry-run oracle alignment | Three expectations were changed to the catalog wording before the official runs. | Listed in the black-box report. Exact-verdict disagreements are preserved. |
