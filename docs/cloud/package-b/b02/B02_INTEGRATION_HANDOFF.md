# B02 → Codex integration handoff (NLP / M19 prototype)

**Status:** this is a prototype handoff only. None of the following have been formally completed: P30 implementation, M19, EXP-11, or independent black-box validation (BB-09 / BB-13 / BB-15). Nothing here is wired into the platform, and B02 adds no FastAPI route, database or authentication contract.

## 1. What is handed over
| Item | Location | Tracked? |
|---|---|---|
| Stdlib-only Python package `veritrace_b02` | `prototypes/artificial-intelligence/b02-nlp/src/veritrace_b02/` | candidate for tracking (untracked in workspace) |
| Tests (134), independent oracles, property tests, mutation runner | `prototypes/artificial-intelligence/b02-nlp/tests/`, `src/veritrace_b02/mutation.py` | candidate |
| Hash-locked dev dependencies | `requirements-dev.in`, `requirements-dev.lock` | candidate |
| Statistical NER weights (JSON) | `artifacts/perceptron_ner.json` | **No** — rights unverified (SD-B02-01) |
| ATT&CK gazetteer | `data/derived/attack_gazetteer.json` | **No** — rebuild from the pinned ATT&CK 20.1 bundle |
| Raw datasets | `data/raw/**` | **No** |
| Evidence and docs | `docs/cloud/package-b/b02/` | candidate |

## 2. Entry points
### Python
```python
from veritrace_b02.pipeline import NLPPipeline, PipelineConfig
p = NLPPipeline.from_paths(gazetteer_path, model_path, model_sha256, config=PipelineConfig())
# A missing/None gazetteer or model yields deterministic fallback with an explicit status reason.
result = p.process(content_bytes_or_str, doc_id="doc-001", source_ref="evidence:...")
```
`process` never raises on document content. Invalid input becomes `status=FAILED` with a reason code. Two things do raise: an invalid configuration, and a digest mismatch at model load, which is the `from_paths` integrity check.

### CLI
`python -m veritrace_b02 {extract|validate|demo}`. Options: `--gazetteer`, `--model`, `--model-sha256` (or a `<model>.sha256` file), and `--stix-created <RFC3339>` for prototype STIX export. Exit codes: 0 RESULT_READY, 3 PARTIAL, 4 ABSTAINED, 2 FAILED.

## 3. Output contract (`veritrace.b02.nlp_result.v1`)
These fields map to IF-25 / ENT-NLP_RESULT, but the **mapping is proposed, not canonical**:
- `status` ∈ RESULT_READY | PARTIAL | ABSTAINED | FAILED, together with `statusReasons`.
  - SM-12 has no `PARTIAL` state. Codex must decide whether PARTIAL (a component fell back deterministically) maps to RESULT_READY plus a degradation reason. This is open decision **B02-PD-02**.
  - SM-12 `UNAVAILABLE` is not emitted by the library. It belongs to the hosting service.
- `job.components[]` records name, version and SHA-256 for the ruleset, gazetteer, model and context/relation rules. `job.recipeDigest` is also provided.
- `mentions[]` carry `start`/`end` (chars) and `byteStart`/`byteEnd` (UTF-8), `text`, `type`, `method`, `confidence` and `alternatives`. They also carry `assertion` (status, polarity, certainty, temporality, attribution, disposition, reason codes, cue spans) and `factuality=TEXTUAL_ASSERTION_UNVERIFIED`.
- `entities[]` give the normalised value or KB identifier, the resolution state, contradictions and the assertion summary.
- `relations[]` are explicit-predicate only. Each has a type, source/target mention IDs, an evidence span, a rule ID and `lifecycle=PROPOSED_INFERENCE_UNADJUDICATED`.
- `documentReferences[]` hold CVE/CWE/ATT&CK identifiers marked `TEXTUAL_REFERENCE_ONLY`.
- `rejectedCandidates[]` record each rejected indicator candidate with its reason code.
- `result_digest(result)` is a SHA-256 over canonical JSON that excludes `elapsedSeconds`.

## 4. Invariants Codex must preserve
1. The NLP output is **advisory**. No NLP status, confidence or assertion may override or soften a deterministic cryptographic verification failure. Hashes in text carry `CTI_OBSERVABLE_NOT_INTEGRITY_PROOF`. The pipeline never computes MD5 or SHA-1 for integrity; textual MD5/SHA-1 values are observables only.
2. Instruction-like text in input documents is detected and flagged (`document.instructionLikeText`, mention flag `IN_SENTENCE_WITH_INSTRUCTION_LIKE_TEXT`) and is **never executed**. The source text is never modified (`originalModified=false`).
3. The library performs no network access: indicators are never resolved or visited. The tests enforce this with a socket-blocking fixture.
4. Model weights are loaded only after SHA-256 verification, and only from JSON. No pickle or other executable format is accepted.
5. Offsets are verified: `Document.verify_span` checks that each char span and byte span decode to the same text.
6. Relations and attribution stay `PROPOSED_INFERENCE_UNADJUDICATED` until a human or an evaluator adjudicates them.
7. Each document is processed independently. There is no cross-tenant state, and the pipeline object is stateless across `process` calls apart from the read-only resources.

## 5. Open decisions Codex must take (see engineering report §8)
B02-PD-01 taxonomy, B02-PD-02 PARTIAL vs SM-12, B02-PD-03 confidence semantics, B02-PD-04 negation-scope convention, B02-PD-05 STIX export policy, B02-PD-06 association vs `uses`, B02-PD-07 max CVE year, B02-PD-08 bare `::`.

## 6. Known limitations relevant to integration
- **Superlinear runtime on very large documents.** Measured on the full pipeline: 1 kB took 0.012 s, 100 kB 1.53 s and 500 kB 22.9 s (see `B02_BENCHMARK_RESULTS.json`). The 2 MiB input cap bounds the worst case, but a service should cap at about 100 kB or chunk by paragraph until this is fixed.
- The combined pipeline scored lower than the statistical model alone on CyNER, which points to label-mapping and precedence issues.
- The model is weak on unseen names: CyNER unseen-surface recall was 0.381, and ATT&CK held-out software relation recall was 0.081.
- There is no CEIB data, so EXP-11 has not been executed.

## 7. Reproduce
See `prototypes/artificial-intelligence/b02-nlp/README.md`. In outline: create a venv from `requirements-dev.lock` with `--require-hashes`, then run `python -m veritrace_b02.acquire` (budget-enforced and digest-verified), `build_resources`, `experiment_cyner develop`, and finally the sealed `test` with `--reproduction`.
