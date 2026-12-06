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
