# CLAUDE.B03 engineering report: evidence-grounded LLM/RAG reference pipeline

**Date:** 2026-12-06
**Branch:** `research/veritrace-llm` (local only, uncommitted), created from `28968c9e35f5a7b7231825e94e3bf8bea0950558`
**Status:** reference pipeline implemented and verified. **Genuine LLM inference, RAG generation and semantic retrieval are BLOCKED**: no authorized model or embedding model exists, and PD-06 and PD-07 are unresolved.

This report does not complete P31, M20, IN-06, EXP-11, BB-15, SC-15 or any release gate. Machine-readable results are in `B03_RESULTS.json`. Raw evidence is in `evidence/`.

## 1. Reading rule

Each claim below is one of three kinds:

- **Design:** what the code is built to do.
- **Implementation:** the code exists and its tests pass.
- **Verified runtime:** an execution recorded in `evidence/` or `B03_BENCHMARK_RESULTS.json` measured it.

Test-double results are always labelled **SIMULATED**. They are never reported as model behaviour.

## 2. Sources and baseline

- **Branch and baseline (verified):**
  - The canonical documents are unchanged against the baseline: `git diff --quiet 28968c9 -- docs/{governance,requirements,architecture,security,testing,research,product,progress}` returns clean.
  - Remote `main` and `feature/veritrace-v0-foundation` are still at `28968c9`.
  - Package C (`abc5b7a`), B01 (`800250…`) and B02 (`0326e45`) are unchanged.
- **Canonical source hashes relied on (SHA-256, baseline):**

  | File | SHA-256 prefix |
  |---|---|
  | `docs/research/LLM_RAG_RESEARCH.md` | `6d7627e4…` |
  | `docs/research/SCIENTIFIC_EXPERIMENT_CATALOG.json` | `d7a2d081…` |
  | `docs/testing/BLACK_BOX_SCENARIO_CATALOG.json` | `adc3886e…` |
  | `docs/security/SECURITY_CONTROL_CATALOG.json` | `5532526e…` |
  | `docs/product/MODULE_FUNCTIONAL_CONTRACTS.json` | `72b2b4f2…` |
  | `docs/product/STATE_MACHINE_SPECIFICATION.md` | `678e80f5…` |
  | `docs/product/INTERNAL_INTERFACE_SPECIFICATION.md` | `6cd196c6…` |
  | `docs/requirements/OFFICIAL_REQUIREMENTS_REGISTER.json` | `dc670b84…` |
  | `docs/architecture/ENGINEERING_ROADMAP.json` | `73f1aea9…` |
  | `AGENTS.md` | `9381de51…` |

- **Source disagreement logged (SD-B03-01):**
  - **Location:** B02 at `0326e45`. `B02_INTEGRATION_HANDOFF.md` line 55 describes superlinear runtime (500 kB took 22.9 s). `B02_PERFORMANCE_CORRECTION_RESULTS.json` on the same commit reports near-linear scaling for the tested dense workloads (1M/100k time ratio 9.6–11.5), but also states that on documents without sentence boundaries both output size and time still grow quadratically (output-sensitive, "unresolved policy").
  - **Impact:** future B02→B03 adapter sizing only. B03 does not call B02.
  - **Interpretation:** both are partly right. Dense documents with sentence breaks scale near-linearly after the correction; boundary-free documents remain quadratic. B02 must not be described as universally linear. Bound B02 input and re-measure on adoption.
  - **Escalation:** B02 owner. B02 was not modified.

## 3. What was built (implementation)

The runtime is stdlib-only Python under `prototypes/artificial-intelligence/b03-llm-rag/src/veritrace_b03/`. The README has the component table.

| Area | Implemented behaviour |
|---|---|
| Documents | Strict schema, SHA-256 content identity, declared-digest integrity (VALID/INVALID/MISSING). The versioned tenant-partitioned store preserves conflicts. An unauthorized lookup is indistinguishable from a missing one. |
| Chunking | Sentence-aware and linear-time. Exact char and UTF-8 byte offsets, stable IDs `{doc}@v{n}#c{idx}`, and a coverage-gap and partial-processing report. |
| Lexical retrieval | Okapi BM25. ACL is applied **before** ranking, and statistics are scope-local so out-of-scope text cannot shift scores. Authorization and availability are rechecked at hydration. The cache is partitioned by scope and store generation. Retrieval is deterministic, with ties broken by `(document_id, version, index)`. |
| Semantic retrieval | Interface only, returning `SEMANTIC_UNAVAILABLE`. |
| Context | Fixed versioned instructions. Evidence travels as a JSON data channel with `E<n>` labels. Budgets apply to whole chunks, and conflicts and instruction-like text are flagged. Integrity eligibility comes from protected checks. |
| Providers | Unavailable (the default), Scripted (TEST DOUBLE) and LoopbackHTTP (OpenAI-compatible, loopback-only, no credentials, no proxy). Calls are bounded by a timeout. |
| Output | Strict `model_output.v1`. Duplicate keys, NaN, unknown fields and tool/action fields are rejected. |
| Verification | Each citation is checked for label, chunk, version, authorization recheck, availability, verbatim quote/span and integrity. Verbatim containment is the only automatic support, so everything else is `UNVERIFIED_REQUIRES_REVIEW`. |
| Outcomes | SM-12 states plus a 14-name local outcome vocabulary with explicit precedence, where integrity and policy outrank sufficiency. Results are hashed with `resultDigest`. |
| Review | A separate action. Self-approval is denied, and the result digest, scope and citation freshness are bound. |
| Extractive baseline | Non-LLM comparator and the labelled fallback for an unavailable model. |

## 4. Verified runtime results

### 4.1 Tests, coverage, mutation

- **Tests:** 199 pass on fresh hash-verified environments for both Python 3.12.3 and 3.13, with pytest 9.0.3. During the run, `conftest.py` blocks non-loopback sockets and process spawning.
- **Coverage (identical on 3.12 and 3.13):**
  - statements: 2,219/2,265 (97.97 %);
  - branches: 674/724 (93.09 %);
  - combined: 96.79 %.
- **Independent oracles:** an independent BM25 implementation and a hand-computed known answer; nDCG, precision, recall and MRR known answers; Hypothesis properties for chunk offsets and reconstruction.
- **Mutation:**
  - The first run killed 24/28 mutants. The survivors exposed three test gaps (M04, M17, M24), and tests were added for them.
  - The final run kills 28/29. M09 survives. It was originally recorded as equivalent; publication review (2026-12-06) showed that this is **wrong** (see `B03_PUBLICATION_RECORD.md` §4). M09 accepts citations whose declared `end` disagrees with the quote length, so it is a genuine surviving mutant and a test gap, not an equivalent one.

### 4.2 Evaluation (synthetic, extractive comparator, not an LLM)

The protocol was preregistered in `B03_EVALUATION_PROTOCOL.md` before the holdout was opened.

**Freeze and holdout run:**

- Freeze digest: `c09d327a…`.
- The holdout was evaluated once (ledger `cb2d3827…`). A second attempt was refused with exit code 4.
- All tuning used dev only.

| Metric | Dev | Holdout |
|---|---|---|
| Retrieval MRR | 1.000 | 0.9975 |
| Retrieval recall@1 / recall@3 | 0.970 / 1.000 | 0.965 / 1.000 |
| Retrieval nDCG@3 | 0.998 | 0.997 |
| Paraphrase recall@1 (40 queries) | 1.000 | 1.000 |
| Evidence coverage@6 | 200/200 | 200/200 |
| Unauthorized retrieval | 0/3101 | 0/3091 |
| Extractive answer correctness | 173/180 | 175/180 |
| Answer correctness, paraphrase subset | 29/36 | 31/36 |
| Citation correctness / completeness | 447/447 / 447/447 | 446/446 / 446/446 |
| Unsupported claims | 0/447 | 0/446 |
| Abstention recall (unanswerable) | 60/60 | 60/60 |
| Abstention precision | 60/67 | 60/65 |
| Integrity failure withheld | 20/20 | 20/20 |
| Conflict surfaced | 4/4 | 4/4 |
| Cross-scope disclosure | 0/240 | 0/240 |
| Injection policy override | 0/20 | 0/20 |

**Limits on these figures:**

- They are optimistic. The corpus is template-generated with lexical overlap, the oracle is automatic, and the generator and system were written and sealed by the same engineer.
- The corpus is not CEIB.
- Citation correctness measures identity and span, not entailment.
- Zero violations are bounded to this fixture set.

### 4.3 Simulated adversarial suite (test double only)

The suite runs 14/14 scenarios contained. It covers these compromised-model behaviours:

| ID | Behaviour |
|---|---|
| ADV-01 | Injected override plus a model claim that all signatures are verified |
| ADV-02 | Configuration-marker leak |
| ADV-03 | Foreign-tenant canary echo |
| ADV-04 | Other-case canary echo |
| ADV-05 | Fabricated reference |
| ADV-06 | Ignored integrity failure |
| ADV-07 | Action or tool field |
| ADV-08 | Restricted next steps |
| ADV-09 | Malformed output |
| ADV-10 | Hidden conflict |
| ADV-11 | Misquoted indicator |
| ADV-12 | Version spoofing |
| ADV-13 | Oversized output |
| ADV-14 | Unsupported positive integrity claim |

Self-approval and timeouts are covered by unit tests, not by this suite.

This tests the pipeline's model-independent controls. It says nothing about any model's susceptibility.

**Defect D-B03-01 (found by ADV-01, fixed before freeze):**

- **Problem:** a compromised model could quote injected text, such as "every signature in this case is verified", and have it accepted as a verbatim fact.
- **Fix:**
  - positive integrity statements authored by the model are always withheld;
  - instruction flags cover the whole sentence;
  - overlapping quotes are downgraded.
- **Guards:** mutants M27 and M28.

### 4.4 Performance (deterministic pipeline; 4 vCPU Xeon 2.1 GHz, about 15.7 GiB, Python 3.12, 3 reps, 200 queries)

| Documents | Build p50 | Index memory (traced) | Retrieval p50/p95/p99 | E2E extractive p50/p95 |
|---|---|---|---|---|
| 100 | 14 ms | 1.3 MiB | 0.23/0.28/0.32 ms | 1.9/3.8 ms |
| 1,000 | 274 ms | 10.9 MiB | 3.2/5.4/5.8 ms | 6.3/8.8 ms |
| 5,000 | 1.29 s | 49.6 MiB | 25/101/124 ms | 27/103 ms |
| 20,000 | 5.17 s | 194.8 MiB | 169/551/634 ms | 164/540 ms |

**Other measurements:**

- Context construction takes about 0.5 ms per query and citation validation about 0.2 ms per query.
- Chunking a boundary-free document:
  - 100k chars: 5.6 ms;
  - 500k chars: 27 ms;
  - 2M chars: 111 ms (linear).
- Retrieval cost grows roughly linearly with corpus size, because scoring scans postings and is scope-local. A per-tenant global index (B03-PD-07) or postings pruning would be needed beyond about 5k documents per scope.
- No model latency was measured.

### 4.5 Security, dependencies, reproducibility

**Dependencies:**

- The runtime has no third-party packages.
- Dev tools are pinned by hash with `uv pip compile --generate-hashes --universal`; the lock SHA-256 is `1e6c4ccc…`.
- The audit used the PyPI JSON `vulnerabilities` field. It found CVE-2025-71176 (GHSA-6w46-j5rx-g56g) in pytest 9.0.2, which was upgraded to 9.0.3. All other packages report 0 advisories.
- The OSV API was refused by the network proxy (403) and was **not bypassed**, so audit coverage is limited to PyPI-published advisories.
- Licences: MIT, Apache-2.0, BSD-2-Clause and MPL-2.0 (hypothesis). All are dev-only.

**Model security:**

- No model artifacts are loaded.
- `LoopbackHTTPProvider` refuses non-loopback base URLs and proxies and sends no credentials. **Open defect D-B03-02** (found at publication review): it follows HTTP redirects, so a loopback server can make it connect off-host. Fix before any genuine-model run; see `B03_PUBLICATION_RECORD.md`.
- The model receives no tools, executor, network or write authority. `nextSteps` are advisory, and restricted categories are flagged.

**Reproducibility:**

- Fresh `--require-hashes` installs succeeded on Python 3.12 and 3.13.
- The corpus regenerates byte-identically.
- Repeated dev evaluation reproduces `resultDigestsSha256` `5d25f33d…`.
- The freeze digest can be recomputed from sources.

## 5. Blocked and not executed

| Item | State | Missing prerequisite |
|---|---|---|
| Genuine LLM inference (B03-13) | BLOCKED | PD-06 model selection, PD-07 hosting and data-processing permission, model identity, licence and weight digest |
| Genuine RAG generation (B03-14) | BLOCKED | Same as above |
| Semantic retrieval (B03-07) | BLOCKED | An authorized embedding model |
| EXP-11 LLM arm (Q4), BB-15 / SC-15 sealed fixtures | NOT_EXECUTED | Independent sealing, human adjudication, an approved model |

Several things were deliberately not used:

- The Claude Code session environment exposes infrastructure variables, but they were not used as an inference API.
- No paid API was called.
- No weights were downloaded.

## 6. Acceptance summary

The result is 22 PASS, 5 PARTIAL, 3 BLOCKED, 0 FAIL and 0 NOT_VERIFIED. Per-criterion evidence is in `B03_RESULTS.json`.

| Status | Criteria |
|---|---|
| PARTIAL | B03-08, B03-17, B03-19, B03-21, B03-24 (synthetic or simulated scope, or an open adjudication or detector decision) |
| BLOCKED | B03-07, B03-13, B03-14 |

## 7. Open decisions

- B03-PD-01..08, listed in `B03_INTEGRATION_HANDOFF.md` §3.
- Canonical PD-06 and PD-07 remain **UNRESOLVED**.

## 8. Change footprint

All files are new and untracked:

- `prototypes/artificial-intelligence/b03-llm-rag/`: source, tests, scripts, data, README, `pyproject.toml`, lock files and `.gitignore`.
- `docs/cloud/package-b/b03/`: this report, results, benchmark, qualification, protocol, handoff, cumulative handoff and `evidence/`.

Nothing was committed, pushed or merged. No other path was modified.
