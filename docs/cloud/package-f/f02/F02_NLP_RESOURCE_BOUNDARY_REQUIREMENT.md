# F02 NLP resource boundary: deployment-blocking implementation requirement

**Classification:** deployment-blocking. The NLP worker (`veritrace_ai.nlp.service.NLPService` over B02) **must not be exposed through any product API route, worker queue or UI action until requirements R1–R9 are implemented and the regression set in §4 passes.**

**Owners:**
- Implementation in the shared worker and API: Master Engineering.
- Thresholds approval and limiter design: F04.
- Service-side hooks: F02.

**No threshold in this document is approved.** Every numeric value below is a *measured laboratory observation* or a *placeholder awaiting approval*, labelled as such.

## 1. Finding (F02-RES-01)

The measurements below come from `F02_PERFORMANCE_RESULTS.json`. Each case ran in a fresh child process; memory is the child's peak RSS.

| Input | Segmented p50 | Child peak RSS | Unsegmented |
|---|---|---|---|
| Prose, 100 KB | 0.55 s | 173 MB | 0.54 s |
| Prose, 500 KB | 2.7 s | 296 MB | 2.8 s |
| Prose, 1.9 MB | 11.1 s | 843 MB | not run |
| Unbroken text, 10 KB | 0.64 s | 152 MB | 3.0 s |
| Unbroken text, 100 KB | 6.5 s | 400 MB | timeout (> 60 s) |
| Unbroken text, 500 KB | 32.6 s | 1.16 GB | timeout (> 60 s) |
| Unbroken text, 1.9 MB | 126 s | **3.86 GB** | not run |

**Cause.** B02 attaches every cue in a clause to every mention in that clause. Output size therefore grows with mention density, even after F02 segments unbroken runs into pieces of at most 2,000 characters.

**Existing bounds that are not sufficient on their own:**
- B02 `max_document_bytes` = 2 MiB.
- F02 `MAX_DOCUMENT_BYTES` = 2 MiB.
- F02 chunking: 100,000-character threshold, 50,000-character chunks, 2,000-character unbroken segments.

**Reference bounds in F04 `ai_guard` 1.0.0:** 32,000 input characters, 64,000 characters per retrieved document, 20 documents. These are LLM-prompt bounds, not NLP extraction bounds.

## 2. Requirements

| ID | Requirement | Behaviour when exceeded (explicit refusal) | Value status |
|---|---|---|---|
| R1 | **Maximum input size per extraction job**: a configurable `nlp.max_input_bytes`, checked on the vault object size *before* any byte is decoded. | Job FAILED, reason `NLP_INPUT_TOO_LARGE`; no partial result. | Placeholder. The measured data suggest the order of 256 KiB keeps the worst case (unbroken text) below about 20 s and 1 GB. **Approval required.** |
| R2 | **Maximum unbroken run**: a configurable `nlp.max_unbroken_run_chars` pre-check, using `veritrace_ai.nlp.service.longest_unbroken_run`. | Either segment (current F02 behaviour, recorded with reason code `LONG_UNBROKEN_TEXT_SEGMENTED`) or refuse with `NLP_UNBROKEN_TEXT_LIMIT`. Which of the two is a policy choice. | Current value 2,000 is an F02 laboratory setting, not approved. |
| R3 | **Maximum processing time**: wall-clock `nlp.max_job_seconds`, enforced **outside** the extraction process (worker subprocess with a hard kill, as `scripts/f02_perf.py::nlp_limited` does). | Job FAILED, reason `NLP_PROCESSING_TIME_LIMIT`; process terminated; no partial result is persisted. | Placeholder; approval required. |
| R4 | **Bounded memory**: a per-worker hard limit (cgroup `memory.max` or `RLIMIT_AS`) set to `nlp.max_worker_bytes`. | The worker is killed or raises `MemoryError`. The job becomes FAILED with `NLP_MEMORY_LIMIT`, and the worker is replaced. | Placeholder; approval required. |
| R5 | **Bounded extracted entity count**: `nlp.max_mentions`, `nlp.max_relations` and `nlp.max_cues_per_assertion`, checked while results are assembled. | Default is to refuse with `NLP_ENTITY_LIMIT` (job FAILED). Silent truncation is forbidden. Truncation flagged `TRUNCATED_ENTITY_LIMIT`, with counts, is acceptable only if approved. | Placeholder. The cue-list cap is a B02 policy decision. |
| R6 | **Process isolation**: NLP never runs inside the API process. A dedicated worker pool has `nlp.max_concurrent_workers` per host. | Excess jobs stay QUEUED (SM-12) and are never run in-process. | Placeholder. |
| R7 | **Tenant-level limits**: a per-tenant concurrent-job quota, a per-tenant queue depth and a per-tenant byte budget per time window, enforced by a **shared** limiter. F04 records that per-process throttles give no distributed guarantee. | Request refused with HTTP 429, reason `NLP_TENANT_QUOTA`; the denial is audited. | Placeholder; F04 limiter design. |
| R8 | **Observability**: each refusal emits a sanitized audit event (reason code, sizes and the job ID; no text) and a metric. | n/a | n/a |
| R9 | **No bypass**: the same limits apply to NLP calls made inside RAG corpus admission and to every future caller. | Same reason codes. | n/a |

## 3. Interface changes requested of F02

These are not implemented in this candidate. F02 will implement them once thresholds are approved and the shared worker contract exists.

- `NLPService(..., limits: NLPLimits)`, where `NLPLimits` is a frozen dataclass with the values above.
- R1 and R2 are checked in `extract()` before decoding.
- R5 is checked in `_findings()`.
- The new reason codes are added to the SM-12 FAILED reasons and to the frontend banner set.

## 4. Mandatory regression tests (resource-limit qualification)

| Test | Assertion |
|---|---|
| RL-01 | Input at R1 + 1 byte → FAILED `NLP_INPUT_TOO_LARGE`, with no decode or B02 call (spy). |
| RL-02 | Input exactly at R1 → processed. |
| RL-03 | 1.9 MB unbroken text → refused or segmented according to the approved R2 policy, within R3, never above R4. |
| RL-04 | A worker exceeding R3 is killed. Job FAILED, no partial findings persisted, and the worker pool recovers. |
| RL-05 | A worker exceeding R4 → FAILED `NLP_MEMORY_LIMIT`, and the next job succeeds. |
| RL-06 | A document producing more than `max_mentions` → `NLP_ENTITY_LIMIT` (or the approved flagged truncation); never a silent drop. |
| RL-07 | Tenant A at quota → 429 for A, while tenant B is still served. |
| RL-08 | N parallel API processes share the R7 limiter, with no over-admission. |
| RL-09 | Each refusal produces exactly one sanitized audit event with no document text. |
| RL-10 | The existing F02 tests still pass, including `test_long_unbroken_text_is_segmented_and_bounded` and `test_segmentation_preserves_mention_spans_on_unbroken_text`. |

## 5. Current state

- R1: partial (2 MiB).
- R2: implemented as segmentation.
- R3–R9: **not implemented**.
- The NLP worker is **not exposed** by any product route; F02 added none.
