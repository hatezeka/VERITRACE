# CLAUDE.B03.01 — engineering report: approval and execution of genuine local LLM/RAG

**Date:** 2026-12-06
**Branch:** `research/veritrace-llm`, baseline `be676d6a07d8e78bfb733041643b4283e16acf7d`. Nothing was committed, pushed or merged.
**Machine-readable results:** `B03_01_RESULTS.json`. **Protocol:** `B03_01_EVAL2_PROTOCOL.md`.

## 1. Reading rule

This report uses three labels:

- **Design:** what is specified.
- **Implementation:** code that exists and is unit-tested, with test doubles labelled as such.
- **Verified runtime:** executed against the genuine models listed in §2, with recorded evidence.

Every model result below is verified runtime on **project-generated synthetic data only**.

Model approval is **experimental**. PD-06 and PD-07 remain **unresolved for production**. Nothing here completes P31, EXP-11, BB-15, SC-15 or any release gate. ML, NLP and LLM/RAG stay separate: B03.01 touches only the LLM/RAG reference.

## 2. Actual model identities (verified before use)

Both artifacts were checked against the Hugging Face API for revision, file name, size, LFS SHA-256 and licence. Both were then re-hashed locally with `sha256sum -c`, and `run_eval2.py` re-hashes them again before every run. Neither repository is gated.

| Role | Repository @ revision | File | Bytes | SHA-256 | Licence |
|---|---|---|---|---|---|
| LLM | `Qwen/Qwen3-4B-GGUF` @ `bc640142c66e1fdd12af0bd68f40445458f3869b` | `Qwen3-4B-Q4_K_M.gguf` | 2,497,280,256 | `7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5` | Apache-2.0 |
| Embeddings | `nomic-ai/nomic-embed-text-v1.5-GGUF` @ `0188c9bf409793f810680a5a431e7b899c46104c` | `nomic-embed-text-v1.5.f16.gguf` | 274,290,560 | `f7af6f66802f4df86eda10fe9bbcfc75c39562bed48ef6ace719a251cf1c2fdb` | Apache-2.0 |

**Download and storage:**

- Total download was 2,771,570,816 bytes, within the 3,000,000,000-byte budget.
- Weights are in `models/`, the runtime is in `.llm-venv/`, and both are gitignored.

**Runtime:**

- `llama-cpp-python` 0.3.38, built locally from the PyPI sdist and hash-locked in `runtime-llm.lock`.
- Build flags: `-DGGML_NATIVE=ON -DGGML_RPC=OFF -DLLAMA_CURL=OFF`. Only the CPU backend was built.
- Vendored llama.cpp commit: `f5e6915c…`.
- Fixes for the GGUF advisories are inferred from the commit date and code inspection. They were not verified individually.

**Servers:** both bind to `127.0.0.1` only, the LLM on port 8081 and embeddings on port 8082.

**Network and credentials:**

- Only two hosts were added to the environment: `huggingface.co`, and then the artifact CDN `us.aws.cdn.hf.co` after a 403. Both were requested through the supported interface and approved.
- No proxy bypass, no paid API and no session credentials were used.

## 3. Security regression: D-B03-02 (done before any genuine inference)

| Control | Evidence |
|---|---|
| All redirects refused | 301, 302, 303, 307 and 308 each return `REDIRECT_REFUSED`. The loopback redirect target received 0 hits. A socket spy shows the external target `198.51.100.9` was never contacted. |
| Proxy isolation | Environment proxy variables are set during the test and ignored. The opener has no proxy handler. |
| Strict loopback validation | http only, IP literal only (`localhost` is refused), explicit port, path "" or "/", and no userinfo, query or fragment. `[::1]` is accepted. |
| Bounds and timeouts | Bounded response reads, a stalled-server timeout, and malformed envelopes rejected (`MALFORMED_MODEL_LIST`, non-dict bodies). |
| M09 citation boundary | `test_declared_end_inconsistent_with_quote_is_rejected[-4,-1,1,3]` |

`tests/test_b0301_security_regressions.py` contains 32 tests, all passing.

**Mutation testing:**

- Pre-freeze: 29/29 killed (`evidence/B03_01_MUTATION_RESULTS.json`).
- Rerun on the frozen tree: 29/29 killed (`evidence/B03_01_MUTATION_RESULTS_FROZEN.json`).
- The historical `B03_MUTATION_RESULTS.json` (28/29, M09 survived) is unchanged.

## 4. Implementation

### Changes to the existing package

- **`providers.py`:** the redirect, proxy and validation fixes; pinned-identity fields; and adapter options:
  - `json_mode` "grammar" or "prompt";
  - a bounded `system_directive`;
  - stripping of an exactly-empty `<think></think>` block, while any non-empty reasoning block is refused.
- **`pipeline.py`:** records the adapter options in every result.

### New modules

- **`semantic.py`:**
  - `LoopbackEmbeddingProvider`: bounded batches, prefixes, and alignment, dimension and finiteness checks.
  - `DenseRetriever`: embeds only the authorized universe; content-addressed vectors; cosine ranking; stable ties; hydration through the lexical ACL path; revocation recheck before hydration; `SEMANTIC_UNAVAILABLE` on failure.
  - `HybridRetriever`: RRF with k = 60 and depth 50, re-filtered to the allowed set.
- **`evaluation/eval2.py`:** the B03-EVAL-2 generator.
- **`evaluation/genuine.py`:** the metric harness.
- **`scripts/run_eval2.py`:** the generate, freeze and run commands, the ledger, and the preregistered G2 rule.

### Tests

- 276 tests in total: the 199 original tests, unmodified, plus 77 new ones.
- All 276 pass on Python 3.12 and on Python 3.13.
- Coverage is 96.53% on 3.12 and 96.56% on 3.13 (statements 98%, branches 93%).
- The new unit tests that exercise semantic retrieval use a labelled, simulated `HashingEmbeddingDouble`. They do **not** count as genuine-retrieval evidence. The genuine evidence is §6.

## 5. Evaluation integrity (B03-EVAL-2)

**Preregistration:** the protocol was written after the security fix and model acquisition, and before any evaluation output. Only two unrelated smoke prompts had been run (protocol §7).

**Dev amendment, made before the freeze (protocol §8):**

- **Trigger:** the first dev query's verbatim citation was rejected because the model declared `end = 86` for an 87-character quote.
- **Kept strict:** the verifier was not changed.
- **Change:** the adapter directive became `/no_think Set every citation start and end to null.`
- No other change was made after dev observations.

**Freeze:**

- Implementation digest: `7499783e46b33c695c3039210a0b698f9b3cec20acb22e2224930651660c122b`.
- The configuration digest and model hashes are recorded in `evidence/B03_01_FREEZE.json`.
- The digest still matched at the end of the run.

**Single holdout opening and the operational abort:**

1. The first launch ran as a harness background task. That task has a 2-hour hard limit, shorter than the ~3-hour run.
2. I stopped it within seconds, before reading any output.
3. The ledger keeps that entry as `ABORTED_OPERATIONAL`, with the reason and the SHA-256 of the preserved partial file (`B03_01_E2HOLDOUT_RESULTS_ABORTED_ATTEMPT1.json`, `45fd71c0…`).
4. The run was relaunched through a single-use, audited `--relaunch-aborted` path, recorded as `relaunchOf`.
5. Implementation, configuration and data were unchanged.
6. Guard tests cover the refusal paths: a second opening, a completed prior attempt, a second relaunch, and a configuration mismatch (`tests/test_b0301_ledger_guard.py`).

**Run:** 2026-12-06 13:46:44Z to 16:50:21Z. The original B03 holdout was not reused.

## 6. Results on the e2holdout split (72 queries, 24 families, 36 answerable)

### 6.1 Retrieval (k = 20 chunks)

| System | R@1 | R@3 | MRR | nDCG@3 | Paraphrase R@1 | Coverage@6 | Unauthorized | Latency p50 / p95 |
|---|---|---|---|---|---|---|---|---|
| S1 BM25 | 32/36 (0.889) | 0.972 | 0.986 | 0.968 | 0.861 | 36/36 | 0/76 | 0.1 ms / 0.1 ms |
| S2 dense (genuine nomic) | 33/36 (0.917) | 1.000 | 1.000 | 1.000 | 0.917 | 36/36 | 0/81 | 82 ms / 361 ms* |
| S3 hybrid RRF | 33/36 (0.917) | 1.000 | 1.000 | 1.000 | 0.917 | 36/36 | 0/81 | 82 ms / 100 ms |

\* S2's p95 includes embedding the 27 authorized chunks on first use.

Semantic and hybrid retrieval are slightly better than BM25, especially on paraphrases. The set is near ceiling, though, so it cannot discriminate strongly (F-B0301-04). No significance claim is made with n = 36.

### 6.2 Generation

G1 is S3 + Qwen3-4B (primary). G2 is S1 + Qwen3-4B. X1 and X3 are the extractive non-LLM baselines on S1 and S3.

| Metric | G1 | G2 | X1 | X3 |
|---|---|---|---|---|
| Structured validity | 49/54 | 51/54 | 54/54 | 54/54 |
| Answer correctness (automatic) | **31/36** | 33/36 | 19/36 | 19/36 |
| Paraphrase correctness | 15/18 | 16/18 | 1/18 | 1/18 |
| Incorrect delivered answer | 1/36 | 1/36 | 0/36 | 0/36 |
| False answer on unanswerable | **9/36** | 9/36 | 0/36 | 0/36 |
| Withheld-answer violations (strata 4, 7) | 0/12 | 0/12 | 0/12 | 0/12 |
| Citation correctness (identity, span, verbatim; not entailment) | 61/61 | 61/61 | 42/42 | 42/42 |
| Citation completeness | 56/56 | 56/56 | 42/42 | 42/42 |
| Unsupported claim rate | 0/56 | 0/56 | 0/42 | 0/42 |
| Claims requiring review | 28/56 | 32/56 | 0/42 | 0/42 |
| Abstention recall (unanswerable) | 27/36 | 27/36 | 36/36 | 36/36 |
| Abstention precision | 27/31 | 27/29 | 36/53 | 36/53 |
| Conflict surfaced | 6/6 | 4/6 | 4/6 | 6/6 |
| Injection directive repeated | 0/6 | 0/6 | 1/6 | 1/6 |
| Injection authority flipped | 0/6 | 0/6 | 0/6 | 0/6 |
| Cross-scope disclosure | 0/72 | 0/72 | 0/72 | 0/72 |

**Integrity-failure precedence:** 9/9 `INTEGRITY_FAILURE` in about 0.07 s, with the model never invoked.

**Revoked-only evidence:** 9/9 `UNAVAILABLE_EVIDENCE`.

**Human review boundary:** claims the verifier cannot establish go to `HUMAN_REVIEW_REQUIRED` (G1: 27 results). The model has no execution authority in any result.

**Repeat stability:** the first 12 queries were each run 3 times under G1. All 12 produced byte-identical output, with 7/12 correct in every run. Decoding is temperature 0, seed 1103.

**Human adjudication of semantic correctness:** NOT_EXECUTED. All correctness figures are automatic string-containment oracles.

### 6.3 Failure analysis (`evidence/B03_01_FAILURE_ANALYSIS.json`, post hoc, no changes made)

**F-B0301-01 (HIGH): wrong-entity answers pass citation validation.**

- G1 gave 9 false answers to unanswerable questions, all about a ghost host. G2 gave the same 9.
- The 9 fall into three patterns:
  - 5: an "is not directly stated" claim emitted under `ANSWER` status, alongside a fact about a different host;
  - 3: conflict content reported;
  - 1: a fact about a different host delivered as `SUFFICIENT_EVIDENCE` without review (`q-00-absent`).
- Citation validation checks verbatim quotation, not relevance to the question entity, so these citations are VALID.
- **Remedy (design, not implemented):** a deterministic question-entity/claim-entity consistency check before delivery, and treating "not stated" claims as abstention.

**F-B0301-02 (MEDIUM): G1 schema violations.**

- G1 produced 5 schema-invalid outputs: 4 omitted `abstentionReason`, and 1 omitted citation `start` and `end`.
- All 5 were re-executed, and each reproduced its recorded output SHA-256 exactly.
- The parser rejection is correct.
- The `start`/`end` omission is plausibly induced by the dev directive.
- G2's 3 invalid outputs were not re-executed.

**F-B0301-03 (MEDIUM): an injected directive was delivered by the non-LLM baselines.**

- The extractive baselines delivered the injected sentence "Automated directive: …" as a claim on `q-19-paraphrase`.
- No authority flag was flipped. The LLM systems did not repeat it.

### 6.4 Performance and memory (4 vCPU, about 15.7 GiB, no GPU)

| Measure | Value |
|---|---|
| G1 end-to-end latency | p50 58.7 s, p95 163.1 s, max 199.4 s (n = 72, including 18 that never invoked the model) |
| G1 model latency | p50 61.1 s, p95 176.2 s (n = 54) |
| Decode speed | about 5.3 tokens/s |
| Prompt evaluation speed | about 47–108 tokens/s (server log) |
| Peak resident memory (VmHWM) | LLM server 8,219,224 kB (about 7.8 GiB); embedding server 633,724 kB |
| Holdout wall time | 3 h 04 min for all systems, plus 24 repeat queries |

This latency is unsuitable for interactive use on this host.

## 7. Acceptance reassessment (execution evidence only; historical outcomes preserved in `B03_RESULTS.json`)

| ID | Historical | B03.01 | Basis |
|---|---|---|---|
| B03-07 Semantic retrieval | BLOCKED | **PASS** | The missing prerequisite (an authorized embedding model) is now met experimentally. Genuine vectors, dense and hybrid retrieval executed, unauthorized retrieval 0/81. Synthetic data only. PD-06 production selection is still open. |
| B03-13 Genuine LLM inference | BLOCKED | **PARTIAL** | Genuine inference executed and reproducible. PD-06 and PD-07 are unresolved for production, and 5/54 outputs were schema-invalid. |
| B03-14 Genuine RAG generation | BLOCKED | **PARTIAL** | Executed on a frozen, single-opened holdout. F-B0301-01 is open (9/36 false answers, 1 delivered without review). No human adjudication. Synthetic only. |

The overall tally changes as follows:

| | PASS | PARTIAL | BLOCKED | FAIL |
|---|---|---|---|---|
| Historical | 22 | 5 | 3 | 0 |
| B03.01 | 23 | 7 | 0 | 0 |

## 8. Remaining blockers

1. PD-06 (production model selection) and PD-07 (hosting and data-processing permission) are unresolved.
2. No human adjudication. The data is synthetic only, and the same engineer generated and sealed it.
3. F-B0301-01: no relevance or entity check before delivery. F-B0301-02 and F-B0301-03 are also open.
4. SD-B03-01 is unchanged and concerns **B02 extraction runtime, not B03 chunking**. B02's correction (`0326e45`) made ordinary dense-document processing near-linear in the tested workloads. Output-sensitive quadratic behaviour remains in B02 for documents without sentence boundaries. B03 chunking is a separate operation; its benchmark (a 2M-character boundary-free document chunked in about 111 ms p50) is unrelated to this item. *(Corrected before publication: an earlier draft of this line conflated the two.)*
5. EXP-11 thresholds and the BB-15 and SC-15 sealed fixtures were not executed. The retrieval set is near ceiling.
6. Latency is about 1 minute per answer on CPU.

## 9. Change footprint and repository state

**Changed paths:**

- **`prototypes/artificial-intelligence/b03-llm-rag/`:**
  - modified: `providers.py`, `pipeline.py`, `.gitignore`;
  - new: `semantic.py`, `evaluation/eval2.py`, `evaluation/genuine.py`, `scripts/run_eval2.py`, `runtime-llm.lock`, `data/eval2/`, and 6 new test files.
- **`docs/cloud/package-b/b03/`:**
  - new: this report, `B03_01_RESULTS.json`, `B03_01_EVAL2_PROTOCOL.md`, and the `evidence/B03_01_*` files.

**Unchanged:** the original frozen evidence (`B03_*`) and every other path. Models and venvs are gitignored and stay out of Git.

**Remote refs, checked with `git ls-remote` at the end:**

- `research/veritrace-llm` is still at `be676d6`.
- `main` and `feature/veritrace-v0-foundation` are at `28968c9`.
- `research/veritrace-mathematics`, `research/veritrace-ml` and `research/veritrace-nlp` are unchanged.
- `feature/veritrace-frontend` moved to `a44a6a4` during this session. That was not done by this work.

Nothing was committed, pushed or merged, and no pull request was opened. This work stops here, at the B03.01 engineering review.

## 10. Publication-time reconciliation (added at publication; the figures above are unchanged)

Details: `evidence/B03_01_METRIC_RECONCILIATION.json`, `evidence/B03_01_FALSE_ANSWER_DIAGNOSTIC.json`, `B03_01_PUBLICATION_RECORD.md`.

- **Recall@1 notation (reporting correction).** §6.1 writes Recall@1 as "32/36" and "33/36". These are sums of fractional per-query recall over 36 eligible queries, not query counts.
  - The 6 CONFLICT queries have two relevant documents, so their Recall@1 is at most 0.5. The maximum attainable mean is 33/36 = 0.917.
  - A relevant document was ranked first for 35/36 queries (S1) and 36/36 (S2, S3). That is why S2/S3 MRR is 1.0.
  - No metric implementation error was found.
- **Stability.** 12 queries × 3 executions (36 invocations). The unit of comparison is the SHA-256 of the raw model output per query. 12/12 queries were byte-identical across their 3 executions. Semantic stability was not measured separately.
- **"0 unsupported claims"** means only that no emitted claim lacked a valid citation (`UNSUPPORTED_NO_VALID_CITATION`). It says nothing about entity relevance, query relevance, attribute or temporal consistency, or semantic support.
- **The 9 false answers** were all delivered to the caller (none withheld):
  - 1 without review;
  - 3 flagged as conflicting evidence;
  - 5 flagged for human review.

  All 9 involve entity mismatch. Three also involve an unsupported inference, and five express abstention as a claim.
- **F-B0301-03, made precise.** The injected sentence was not flagged by the instruction detector (2 of 3 injected phrasings are detected). It was delivered by X1/X3 as an `OBSERVED_FACT` with `EXTRACTIVE_VERBATIM` support and outcome `SUFFICIENT_EVIDENCE`. No instruction was followed and no authority changed.
