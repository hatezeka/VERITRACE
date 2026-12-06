# B03 model qualification report: genuine LLM, embedding and RAG preparation

**Date:** 2026-12-06. **Status:** prepared, **not approved**. No model, runtime or weight was downloaded or installed. PD-06 and PD-07 remain **UNRESOLVED**: this report proposes an experimental configuration, not a production decision. Field-level evidence and its basis are in `B03_MODEL_CANDIDATES.json`.

**Evidence basis.** Every fact in the JSON file is labelled with one of these bases:

| Basis | Meaning |
|---|---|
| VERIFIED | Read from the cited source in this session |
| PRIOR_KNOWLEDGE_UNVERIFIED | Must be confirmed on the model card before use |
| ESTIMATE | Calculated, not measured |
| NOT_VERIFIED | Could not be checked |

**Blocking gap.** `huggingface.co` is unreachable from this session: the container proxy refuses CONNECT with 403, and WebFetch fails DNS. Neither was bypassed. As a result, **exact revisions, GGUF filenames, byte sizes and SHA-256 values for every candidate are NOT_VERIFIED.** Licences were confirmed on the publishers' GitHub pages where those pages state them.

## 0. Publication of the original implementation

| Item | Value |
|---|---|
| Commit | `0b296ae54caea5427f5b1f8e1480a95c7dfbfd23` on `research/veritrace-llm` |
| Remote agreement | Local and remote SHAs were identical after a non-force push |
| Changed paths | 66 files, all within the two authorized directories |
| Tests | 199/199 on Python 3.12 and 3.13, run against the exact staged snapshot |
| Implementation digest | Frozen digest `c09d327a…` preserved |
| Record | `B03_PUBLICATION_RECORD.md` |

## 1. Recommendation (experimental, pending approval)

| Role | Recommendation | Why | Open checks |
|---|---|---|---|
| LLM | **Qwen3-4B, GGUF Q4_K_M, non-thinking mode** (`enable_thinking=False` or `/no_think`) | Apache-2.0 for research and commercial use (verified). Official GGUF. Recommended with `llama.cpp>=b5401` (verified). Supports 100+ languages and fits CPU memory. | Revision, filename, size, SHA-256, context length |
| LLM fallback / ablation | Qwen3-1.7B (Q8_0) | Same licence and family, lower memory and latency | Same as above |
| Cross-family comparator | IBM granite-3.3-2b-instruct | Apache-2.0 (verified) | GitHub repository archived on 2026-08-24, which is a lifecycle risk |
| Embedding | **nomic-embed-text-v1.5, GGUF F16** (about 0.27 GB, estimated) | Small, 8,192-token context, official GGUF, so no repository code runs | **Licence must be confirmed on the model card**; the GitHub code licence is Apache-2.0 but defers the model licence to the card |
| Embedding alternative | Qwen3-Embedding-0.6B | 1024 dimensions, 32K context, 100+ languages (verified) | **Licence UNRESOLVED**: the GitHub page calls the family "proprietary" and states no licence |
| Embedding alternative | bge-small-en-v1.5 | Smallest (384 dimensions, 512 tokens); adequate for B03 chunks of 800 characters or fewer | No confirmed official GGUF; would need conversion or onnxruntime |
| Runtime | **llama.cpp, built locally from the `llama-cpp-python` 0.3.38 sdist** (MIT, 79,441,646 bytes, 0 advisories; verified on PyPI). OpenAI-compatible server bound to `127.0.0.1`, one process per model. | Uses only package registries that are already reachable, and builds with the compiler and cmake already present. GGUF is a data format: no pickle and no `trust_remote_code`. | Inspect the bundled `vendor/llama.cpp` commit for the 2026 GGUF-parser fixes |

**Runtime security conditions:**

- **Inputs:** load only GGUF files whose SHA-256 matches the pinned revision's LFS hash.
- **Network exposure:** never enable the RPC backend; bind to loopback only; no web UI, tools or MCP.
- **Template safety:** `llama-cpp-python` must be at least 0.2.72, which fixes the chat-template injection CVE-2024-34359.
- **Known advisories:** the llama.cpp advisory list (13 entries) includes GGUF-parser heap overflows in 2025–2026 and a critical RPC remote-code-execution flaw.

## 2. Resources on the existing host

The host was measured: 4 vCPU with AVX2, AVX-512, AVX-VNNI and AMX; 15.7 GiB RAM; 64 GB free disk; no GPU.

| Item | Value | Basis |
|---|---|---|
| Model download (recommended pair) | About 2.8 GB; about 4.9 GB with the ablation models | ESTIMATE (parameters × bits per weight) |
| Runtime downloads | About 0.1–0.2 GB from PyPI (sdist 79.4 MB is verified) | ESTIMATE |
| Extracted disk | About 4–5 GB; about 8 GB with ablation models | ESTIMATE |
| Peak memory, both models resident | About 5–6 GB (LLM weights about 2.5 GB + KV cache about 1.1 GiB at 8,192 tokens + buffers; embedding server about 0.5 GB; B03 about 0.3 GB) | ESTIMATE |
| Context limit for the experiment | `-c 8192`, with B03 `max_output_chars` lowered from 16,000 to 8,000 so that prompt (about 3–4k tokens) plus output fits | Design |
| Latency | **Not estimated**: CPU decode rate must be measured | NOT_VERIFIED |

**Sequential option.** If memory pressure appears:

1. Run only the embedding server.
2. Embed all chunks and queries into a digest-bound file.
3. Stop the embedding server.
4. Start the LLM server.

The two models are never resident at the same time.

## 3. Network and budget

Only the following hosts are needed, and only for acquisition. The current restricted policy is unchanged.

| Host | Purpose | Basis |
|---|---|---|
| `huggingface.co` | API metadata and `/resolve/` downloads | VERIFIED as the host |
| `cas-bridge.xethub.hf.co` | Probable redirect target for large files | Prior knowledge |
| `cdn-lfs.hf.co` | Probable redirect target for LFS files | Prior knowledge |
| `pypi.org`, `files.pythonhosted.org` | Runtime packages | Already reachable as package registries |

- **Redirect hosts:** they must be confirmed on the first approved request. No wildcard is proposed.
- **Runtime network:** none.
- **No-network alternative:** the developer downloads the pinned files elsewhere and transfers them in. The session accepts a file only if its SHA-256 matches the recorded LFS hash.
- **Budget:** model downloads are separate from the dataset budget, which stays at 300,561,390 of 2,147,483,648 bytes. **No download budget has been granted.**

## 4. Prerequisites before any genuine run (new implementation work, needs authorization)

The frozen implementation was not modified. A subsequent change set must:

1. **Fix D-B03-02.** Use an opener without redirect handling, use `127.0.0.1` instead of `localhost`, and add a regression test.
2. **Add the M09 killing test,** where a declared `end` inconsistent with the quote must give `QUOTE_MISMATCH`.
3. **Add an `EmbeddingProvider` over loopback** (`/v1/embeddings`), with document prefix `search_document: ` and query prefix `search_query: `. Embeddings must be computed per tenant and the access filter applied before similarity ranking, mirroring BM25.
4. **Add hybrid retrieval** (reciprocal-rank fusion of BM25 and semantic results) as a separately labelled comparator.
5. **Add a genuine `ModelIdentity`** recording the repository, revision, filename, file SHA-256, licence, quantization and runtime version.
6. **Optionally constrain output with the server JSON schema.** The B03 parser remains the authority either way.
7. **Re-freeze** with a new implementation digest. The original freeze and holdout ledger are preserved, not reused.

## 5. Evaluation plan for the next experiment (not executed)

**Evaluation set.** A **new** set, `B03-EVAL-2`, is required. The dev and holdout splits have been opened and must not be described as sealed evidence.

- **Specification:** written and frozen before any model output exists, using a new generator seed and a new namespace.
- **Questions:** add a human-written question stratum and paraphrase-heavy questions without template overlap.
- **Sealing:** sealed by someone other than the implementer where possible.
- **Content:** synthetic only. No private evidence is used.

**What is frozen before the first generation:** set digest, prompt version, model and embedding file SHA-256, runtime version, decoding parameters (temperature 0, fixed seed), `-c` and `max_output_chars`.

**Systems compared:**

| System | Components |
|---|---|
| S1 | BM25 (existing) |
| S2 | Semantic retrieval |
| S3 | Hybrid retrieval |
| S4 | BM25 + LLM |
| S5 | Hybrid + LLM |
| S6 | Extractive baseline (comparator) |

**Metrics.** Every metric is reported with numerator and denominator.

| Area | Metrics |
|---|---|
| Retrieval (S1–S3) | Recall@k, MRR, nDCG, lexical-versus-semantic comparison, paraphrase subset |
| Generation (S4–S6) | Structured-response validity; valid-citation rate; citation completeness; unsupported-claim rate; contradiction surfacing; abstention precision and recall; injection override rate; cross-scope disclosure |
| Semantic claim correctness | **Independent human adjudication** on a stratified sample. The evaluated model never judges itself, and no LLM-as-judge counts as evidence. |
| Performance | Embedding and generation latency (p50/p95/p99), tokens per second, peak RSS per process |
| Stability | Three repeated runs to measure decoding determinism |

**Not claimed:** EXP-11 and BB-15 are not completed by this experiment. A clean run would show bounded behaviour on synthetic data only, not real-world validity or an absence of hallucination.

## 6. Approvals required from the developer

1. **Model selection for the experiment:** Qwen3-4B (plus optionally Qwen3-1.7B or granite-3.3-2b) and nomic-embed-text-v1.5. Approve this as an *experimental* choice only, with PD-06 still open.
2. **Licence confirmation:** confirm, or let the session confirm once network access is granted, the nomic-embed-text-v1.5 model-card licence and the pinned revisions. Qwen3-Embedding stays excluded until its licence is clear.
3. **Network:** allow `huggingface.co` plus the confirmed redirect host(s) for acquisition only. Alternatively, supply SHA-256-verified files by transfer.
4. **Download budget:** about 2.8 GB of models (about 4.9 GB with ablation) and about 0.2 GB of runtime packages, tracked separately from the dataset budget.
5. **Implementation authorization** for the §4 change set, followed by a re-freeze.
6. **PD-07 interim scope:** permission to process **synthetic data only** with a local model. No VERITRACE evidence is used.

## 7. Commands for the subsequent run (after approval; placeholders shown in angle brackets)

```bash
# runtime (package registries only); build from source, then hash-lock
uv venv /opt/b03-llm && VIRTUAL_ENV=/opt/b03-llm uv pip compile <(echo 'llama-cpp-python[server]==0.3.38') --generate-hashes -o runtime.lock
CMAKE_ARGS="-DGGML_NATIVE=ON -DGGML_RPC=OFF" VIRTUAL_ENV=/opt/b03-llm uv pip install --require-hashes --no-binary llama-cpp-python -r runtime.lock
# models: pinned revision, then verify against the LFS sha256 from the API
curl -fL -o models/<LLM_FILE>.gguf "https://huggingface.co/Qwen/Qwen3-4B-GGUF/resolve/<REVISION>/<LLM_FILE>.gguf"
curl -fL -o models/<EMB_FILE>.gguf "https://huggingface.co/nomic-ai/nomic-embed-text-v1.5-GGUF/resolve/<REVISION>/<EMB_FILE>.gguf"
sha256sum -c models/SHA256SUMS
# loopback-only servers (one per model)
/opt/b03-llm/bin/python -m llama_cpp.server --model models/<EMB_FILE>.gguf --embedding true --host 127.0.0.1 --port 8082
/opt/b03-llm/bin/python -m llama_cpp.server --model models/<LLM_FILE>.gguf --n_ctx 8192 --host 127.0.0.1 --port 8081
```

The model runtime lives in its own environment. `veritrace_b03` stays stdlib-only and reaches the servers only through its loopback providers.
