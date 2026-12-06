# VERITRACE B03 — evidence-grounded LLM/RAG reference pipeline

Standalone research reference for **M20 (LLM and RAG)**, **IN-06** and the LLM/RAG part of **EXP-11**, prepared ahead of **P31**. It is not a phase completion, not a production component and not evidence of genuine LLM performance.

The runtime package `veritrace_b03` uses only the Python standard library (Python ≥ 3.12; 3.12 and 3.13 were verified). Development tools are hash-pinned in `requirements-dev.lock`.

## Implemented components

| Area | Module | Notes |
|---|---|---|
| Evidence document model and store | `documents.py` | Strict validation and SHA-256 content digest. Declared-digest integrity (VALID/INVALID/MISSING). Tenant-partitioned, versioned in-memory store with conflict preservation. An unauthorized lookup returns the same result as a missing one. |
| Source-preserving chunking | `chunking.py` | Sentence-aware, bounded and linear-time. Exact char and UTF-8 byte offsets, stable chunk IDs and optional sentence overlap. Partial processing is reported. |
| Lexical retrieval | `retrieval.py` | Okapi BM25 (k1 = 1.2, b = 0.75). Separate per-tenant indexes. ACL is applied **before** ranking and checked again at hydration. Statistics are scope-local, the cache is scope-partitioned, results are deduplicated, and metadata, version and time filters are supported. |
| Semantic retrieval | `retrieval.py` | Interface only. `SEMANTIC_UNAVAILABLE`: no authorized embedding model exists, and no results are simulated. |
| Context construction | `context.py` | Fixed versioned instructions. Evidence is passed as a JSON data channel with `E<n>` labels. Budgets apply to whole chunks, and truncation and exclusions are reported. Conflicts and instruction-like text are flagged. Integrity eligibility is enforced. |
| Model providers | `providers.py` | `UnavailableProvider` (the default), `ScriptedTestProvider` (**TEST DOUBLE**, `simulated=True`) and `LoopbackHTTPProvider` (OpenAI-compatible, loopback-only, no credentials). Calls are bounded by a timeout. |
| Structured output parser | `output_schema.py` | Strict schema `veritrace.b03.model_output.v1`. Rejects duplicate keys, unknown fields and action/tool fields. |
| Citation and claim verification | `verification.py` | Checks identity, authorization recheck, version, span, verbatim quote, availability and integrity. Only verbatim extraction is accepted automatically; every other claim is `UNVERIFIED_REQUIRES_REVIEW`. |
| Security controls | `security.py` | Instruction-like text detector, action classifier, canary and configuration leak scan, and handling of integrity statements. |
| Pipeline and outcomes | `pipeline.py` | SM-12 states, the prototype outcome vocabulary and its precedence, structured intelligence output and explanation. |
| Human review | `review.py` | A separate action that denies self-approval, binds the result digest and rechecks citations. |
| Extractive baseline | `extractive.py` | The EXP-11 lexical/extractive comparator and the labelled model-unavailable fallback. **Not an LLM.** |
| Synthetic corpus | `corpus.py`, `data/synthetic/` | Deterministic and labelled SYNTHETIC, with dev and holdout splits. |
| Evaluation | `evaluation/` | Retrieval metrics, extractive-baseline metrics and the simulated adversarial suite. |

## Reproduce

```bash
cd prototypes/artificial-intelligence/b03-llm-rag
python3.12 -m venv .venv && . .venv/bin/activate
pip install --require-hashes -r requirements-dev.lock
export PYTHONPATH=src
python -m veritrace_b03 generate          # rewrites data/synthetic/{dev,holdout} (byte-identical)
python -m pytest tests -q                 # full suite, network and process spawning blocked
python -m veritrace_b03 demo              # offline demonstration
python -m veritrace_b03 evaluate --split dev
python -m veritrace_b03 freeze --out FREEZE.json            # before opening holdout
python -m veritrace_b03 evaluate --split holdout --freeze FREEZE.json
python scripts/mutation.py --out mutation.json
python scripts/benchmark.py --out bench.json
```

`evaluate --split holdout` refuses to run in three situations: without a freeze record, when the implementation digest differs from the one in the freeze record, and when the holdout has already been evaluated for that freeze unless `--rerun` is given (a rerun is labelled `untouched: false`).

## What is simulated, and what is genuine

- **Genuine:** document processing, chunking, BM25 retrieval, authorization filtering, context construction, parsing, citation verification, the extractive baseline, all metrics and all timings.
- **Simulated (test doubles only):** every `ScriptedTestProvider` output, the adversarial "compromised model" responses and the local HTTP server in `test_providers.py`. These test the pipeline's controls. They say nothing about any model.
- **Not executed:** genuine LLM inference, genuine RAG generation and semantic retrieval. No authorized model or embedding model was available (PD-06 and PD-07 are unresolved).

## Limits

The synthetic corpus is template-generated. Its queries share vocabulary with the evidence, so its retrieval and extractive scores are optimistic and do not transfer to real reports.

Instruction detection relies on a finite pattern list. A finite test corpus cannot establish resistance to prompt injection.

The authorization context is a trusted input. Production authentication, RBAC and RLS are not implemented.

Thread-based timeouts abandon a provider call but cannot forcibly stop it.

See `docs/cloud/package-b/b03/` for the engineering report, results, protocol and handoff.
