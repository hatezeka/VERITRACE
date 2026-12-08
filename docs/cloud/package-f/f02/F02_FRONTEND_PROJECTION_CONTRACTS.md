# F02 frontend projection contracts (for the published F03 console)

- **F03 reference:** `feature/veritrace-f03-product-frontend@69f62c7fa71ce70e319ec369689d50b9683e9a1c`; requirement **BR-F03-08** (DASH-08).
- **F02 contract:** `veritrace.f02.ai_projection.v1`, from `veritrace_ai/projection.py`. It is tested, and is a superset of the field list in `F02_FRONTEND_HANDOFF.md`.
- The F03 branch was not modified.

## 1. Runtime classes (must stay visually distinct)

| Envelope `model.runtime` | Projection `runtimeLabel` | Meaning | Required banner |
|---|---|---|---|
| `GENUINE_MODEL` | `LIVE_MODEL` | A trained or pretrained model actually executed. In F02 this is ML only, trained on SYNTHETIC data. | If `trainingData = SYNTHETIC`: "Model trained on synthetic data - laboratory qualification only." |
| `DETERMINISTIC_RULES` | `RULE_BASED` | B02 rules; no learned model. | none |
| `EXTRACTIVE_FALLBACK_NOT_LLM` | `EXTRACTIVE_FALLBACK_NOT_LLM` | Verbatim sentences selected lexically. **Not LLM output.** | "Extractive fallback: verbatim sentences, not AI-generated text." |
| `TEST_FIXTURE` | `TEST_FIXTURE_NOT_LIVE` | Scripted or simulated provider. | "Test fixture output - not live intelligence." |
| `UNAVAILABLE` | `NO_MODEL_EXECUTED` | No model ran. This is the state of every LLM result today (PD-06/PD-07). | "No AI model ran for this result." |

A provisional result is one whose `humanReview.required` is true and that has not been reviewed (`jobState != REVIEWED`). The UI shows it as provisional.

## 2. Per-discipline views (all derived from `veritrace.f02.ai_projection.v1`)

| View | Fields |
|---|---|
| ML result | `model{id,version}`, `runtimeLabel`, `banners`, `confidence{value,semantics,calibrated}`, the single `findings[]` entry (`class = MODEL_INTERPRETATION`, `text = "ML_STATE:<NORMAL/ANOMALOUS/UNCERTAIN>"`, `features[]`), `evidenceState`, `humanReview`, `protectedIntegrity[]`. Abstention appears as `jobState = ABSTAINED` (UNSUPPORTED input) and FAILED (INVALID input). |
| NLP entities | `findings[]` with `entityType`, `text` (surface), `assertion{status,polarity,certainty,attribution}`, `citations[]` (char offsets), `class = TEXTUAL_ASSERTION`. Relations have `predicate` and `class = MODEL_INTERPRETATION`. |
| Evidence spans | `citations[]` = `{evidenceId, evidenceVersion, start, end, verified}`. The text is fetched through the evidence API under the reader's own grant. |
| Extractive response | `runtimeLabel = EXTRACTIVE_FALLBACK_NOT_LLM`; findings classed `EVIDENCE_SUPPORTED_FACT`, `TEXTUAL_ASSERTION` or `WITHHELD`. |
| LLM availability | `runtimeLabel`: `NO_MODEL_EXECUTED` means the runtime is unavailable. Per BR-F03-08 this is an explicit status, never an empty success: `jobState = UNAVAILABLE`, `evidenceState = UNAVAILABLE`. |
| Confidence | `null` for LLM and NLP (always). For ML it is a value with semantics: `CALIBRATED_PROBABILITY` or `ANOMALY_SCORE_NOT_PROBABILITY`. |
| Abstention | `jobState = ABSTAINED`, plus `evidenceState` (`INSUFFICIENT`, `INTEGRITY_FAILED` or `CONTRADICTORY`), plus `reasonCodes` from the envelope. |
| Model versions | `model.id`, `model.version`. |
| Review requirement | `humanReview{required, reasons, priority, consequential}`. The review action is offered only to a principal other than the requester who holds CAP-20-02 `review`/`approve`. |
| Trust observations | **None from F02.** Trust dimensions come only from M21/Engine I (BR-F03-05). AI fields must never be turned into trust or risk scores. |

## 3. BR-F03-08 field mapping and gaps

| BR-F03-08 item | Projection field | Status |
|---|---|---|
| Model ID and version | `model.id`, `model.version` | Provided |
| Runtime availability | `runtimeLabel`, `jobState` | Provided |
| Citations (evidence IDs and spans) | `findings[].citations[]` | Provided |
| Confidence | `confidence` | Provided |
| Abstention | `jobState`, `evidenceState` | Provided |
| Human-review flag | `humanReview.required` | Provided |
| **Input digest** | not in the projection | **GAP (GAP-F02-BR08-01)** |

**GAP-F02-BR08-01: exact patch for the next F02 iteration (not applied here, because the accepted candidate must not be regenerated).**

- `projection.to_frontend` adds `"inputDigest"`:
  - **NLP:** the `inputRefs[0].sha256` of the evidence.
  - **LLM:** `native.result.queryDigest`, plus a sorted list of `inputRefs[].sha256`.
  - **ML:** a new envelope field `inputDigest` set from `AnalysisJob.input_digest`. This needs `MLService._envelope` to pass `job.input_digest` into `build_result(..., native=...)` as `native.inputDigest`, because the current ML envelope does not carry the unit digest.
- New test: each discipline's projection has a 64-hex `inputDigest` (or `NON_CANONICAL_INPUT:<hex>`), and it is part of the digest-covered envelope.

## 4. Rendering rules (consistent with the F03 handoff)

- All AI text is untrusted data, rendered as text and never as HTML.
- WITHHELD findings show only a count and a reason.
- Banners cannot be dismissed.
