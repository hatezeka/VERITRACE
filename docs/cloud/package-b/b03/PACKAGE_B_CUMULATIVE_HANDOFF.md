# Package B cumulative handoff (B01 ML, B02 NLP, B03 LLM/RAG)

Package B consists of three research reference prototypes. None is an integrated VERITRACE component, and none completes a canonical phase, experiment, black-box scenario or release gate. PD-06 and PD-07 remain **UNRESOLVED** across all three. Per-package documents are authoritative; this file only summarises them.

## 1. Packages and the ML / NLP / LLM-RAG distinction

The three packages are kept separate on purpose. They differ in technique, evidence class and authority, and one package's results must not be cited as another's.

| | B01: machine learning | B02: NLP | B03: LLM / RAG |
|---|---|---|---|
| Branch / commit | `research/veritrace-ml` @ `800250…` | `research/veritrace-nlp` @ `0326e45` | `research/veritrace-llm`, local and **uncommitted**, from `28968c9` |
| Path | per B01 report | per B02 report | `prototypes/artificial-intelligence/b03-llm-rag/` |
| Technique | Classical anomaly and classification models on structured log features : Isolation Forest, Logistic Regression and Random Forest on each of HDFS_v1 and BGL (6 models) | Gazetteer and averaged-perceptron extraction of CTI entities and relations; ATT&CK 20.1 | BM25 retrieval, grounded context, structured output verification, extractive comparator. **No genuine LLM executed.** |
| Result schema | `veritrace.b01.result.v1` | `veritrace.b02.nlp_result.v1` | `veritrace.b03.intelligence_result.v1` |
| Authority | `ADVISORY_ONLY`, `integrity_override: false` | `TEXTUAL_ASSERTION_UNVERIFIED`, `PROPOSED_INFERENCE_UNADJUDICATED` | `modelCanOverride=false`, `aiExplanationIsProof=false`, separate human review |
| Tests | 112 (3.12 and 3.13) | 412 (134 original + 278 correction) | 199 (3.12 and 3.13) |
| Acceptance | 28 PASS / 2 PARTIAL | 25 PASS / 5 PARTIAL | 22 PASS / 5 PARTIAL / 3 BLOCKED |
| Sealed evaluation | Test splits opened once; validation correction did not reopen them | CyNER and ATT&CK test sets frozen and opened once | Synthetic holdout frozen and opened once (ledger `cb2d3827…`) |
| Main open item | B01-16, B01-26 PARTIAL | B02-04/13/18/24/26 PARTIAL; runtime statements disagree (see §3) | Genuine LLM, RAG and semantic retrieval BLOCKED (B03-07/13/14) |

## 2. How the pieces would compose (designed, not integrated)

1. **Package C** has 11 engines and 1,193 tests. Its deterministic checks are protected inputs, and its outcome vocabulary is used unchanged by B03's `ProtectedCheck`. The integrity outcomes of C, together with B01 states and B02 assertions, flow into B03 as **data**.
2. **B02** relations and entities, with spans, map to B03 `assertions[]` for deterministic conflict detection (B03-PD-06). The B02 factuality and lifecycle labels must be carried through.
3. **B01** results map to a future structured evidence block. UNCERTAIN and UNSUPPORTED must stay visible, and no ML score becomes an LLM confidence.
4. **B03** never lets a model alter an integrity outcome. Any claim citing integrity-failed evidence is withheld, and every consequential use needs a different human reviewer.

No adapter code exists. No package imports another.

## 3. Shared open items

- **PD-06 / PD-07:** model selection, hosting and data-processing permission. These block B03 genuine inference and any production model in B01 or B02.
- **Independent sealing and human adjudication:** required for EXP-11 and BB-15. Every package's held-out data was sealed by the same engineer who built it.
- **Platform services:** M03 authorization, RLS persistence, encryption at rest, rate limits and audit. None is implemented in Package B.
- **Dataset rights:** CyNER text reuse is unresolved, so B03 does not use it. ATT&CK reuse as RAG evidence needs a separate decision.
- **SD-B03-01:** The B02 performance correction (`0326e45`) made ordinary dense-document workloads near-linear in the tested cases (1M/100k-char time ratio 9.6–11.5). It did **not** fix the output-sensitive quadratic behaviour on documents without sentence breaks, where each mention's assertion lists every cue in the clause; B02 records that as an unresolved policy question. B02's handoff text ("superlinear runtime") predates the correction and is incomplete in the other direction. Bound B02 input and re-measure before sizing an adapter.
- **Data budget:** 300,561,390 of 2,147,483,648 bytes used. B01 used 244,134,578 and B02 56,426,812. B03 used 0.

## 4. Publication state

B01 and B02 are published on their research branches. B03 is local and uncommitted, pending separate publication authorization. Protected branches are unchanged.

## 5. Status update: B03.01 published; B03.01.C correction published after engineering review

This section was added after the B03.01 publication. It does not change the historical rows in §1, which describe B03 as first handed off. Where it states otherwise, this section supersedes the B03 column for the current state.

**B03.01 (published).** `research/veritrace-llm` @ `caf6a234d919c4e4903a6d996808624818ddcba4`, parent `be676d6`, pushed without force and verified on the remote.
- **What was executed:** genuine local inference on CPU through llama-cpp-python 0.3.38, loopback only:
  - Qwen3-4B Q4_K_M, SHA-256 `7485fe6f…`, Apache-2.0;
  - nomic-embed-text-v1.5 F16, SHA-256 `f7af6f66…`, Apache-2.0.
- **Acceptance:** 23 PASS / 7 PARTIAL. The historical B03 totals remain 22 PASS / 5 PARTIAL / 3 BLOCKED. B03-07 PASS; B03-13 and B03-14 PARTIAL because production PD-06 and PD-07 remain unresolved.
- **Tests:** 276 on Python 3.12 and 3.13.
- **Evidence and errata:** see `B03_01_PUBLICATION_RECORD.md` and `B03_01_RESULTS.json`. Every B03-EVAL-2 result, positive and negative, is preserved, including:
  - 9 false answers on unanswerable holdout questions, all with entity mismatch;
  - 5 invalid structured outputs;
  - 1 of 6 extractive injection presentations.

**SD-B03-01 (corrected wording).** This is a B02 extraction-runtime issue, not B03 chunking. The text in §3 above stands as written; the B03.01 publication record gives the corrected attribution.

**B03.01.C (published after engineering review).** The correction is in the single commit `fix(research): enforce evidence-grounded entity and context validation for B03` on `research/veritrace-llm`, child of `caf6a23`. See `B03_01_CORRECTION_REPORT.md`, `B03_01_CORRECTION_RESULTS.json` and `B03_01_CORRECTION_PUBLICATION_RECORD.md`. The publication record holds the review changes: gate-2 unresolved-subject rule, schema/gate coupling guard, and evaluator-held holdout seed.
- **Correction:** a deterministic evidence-grounding gate checks entity, attribute, time and incident, and adds a directive-shape boundary. It also adds optional schema-constrained decoding.
- **Profiles:** the historical profile (`grounding_gate=False`) reproduces the published digests.
- **Development results on e2dev, paired replays of genuine outputs:** false answers fell from 4/12 to 0/12 in prompt mode and from 3/12 to 0/12 in schema mode, with correct answers unchanged.
- **Not done:** no independent evaluation. B03-EVAL-3 is prepared and not opened; no holdout seed exists; no human adjudication has taken place.
- **Decisions:** OD-B0301C-01 to 06 are accepted for prototype evaluation only and remain provisional production design decisions; none is a canonical API extension.

**Implications for Package B integration:**
- **B02 → B03.** Typed B02 entities with spans are the intended replacement for the gate's heuristic question frame (OD-B0301C-03).
- **Gate output.** The gate never upgrades support and never overrides integrity outcomes (R10 unchanged).
- **Data budget.** B03.01 used no additional download beyond the two approved model files, and those are not committed.
