# F02 database and API requirements (handed to Master Engineering)

**Proposed, not implemented.** F02 created **no migration**. Migrations 0001–0005 are untouched, and Master Engineering owns migration numbering and schema approval.

**Publication addendum (2026-12-08):** MEC05 has published `0006_forensics_provenance_custody.sql` (`ce489385`). The F02 tables belong in a future approved migration, numbered by Master Engineering **after the last integrated migration** (0007 or later). F02 reserves no number. See §6 for execution records, spans, outbox, audit, rate limits and resource limits.

The canonical identifiers come from `DOMAIN_ENTITY_CATALOG.json` (ENT-*), `INTERNAL_INTERFACE_SPECIFICATION.md` (IF-24 to IF-27), `STATE_MACHINE_SPECIFICATION.md` (SM-12) and `ROLE_CAPABILITY_MATRIX.csv`. None of the entities below is in the product's current 19/52 inventory.

## 1. Entities and proposed tables

All tables live in schema `vt`. Each carries `tenant_id uuid NOT NULL REFERENCES vt.tenant`, and gets ENABLE and FORCE ROW LEVEL SECURITY with policy `tenant_isolation USING (tenant_id = vt.current_tenant())`, following the 0001 pattern.

| Canonical entity | Proposed table | Key columns | Immutability |
|---|---|---|---|
| ENT-MODEL | `vt.ai_model` | `model_id`, `version`, `kind` (ML/NLP/LLM), `algorithm`, `manifest_sha256`, `artifact_sha256`, `policy_sha256`, `training_data_class`, `state` (CANDIDATE/VALIDATED/APPROVED/RETIRED/DISABLED), `submitted_by`, `created_at` | `(tenant_id, model_id, version)` is unique; artifacts are immutable; state changes are append-only in `vt.ai_model_event` |
| ENT-FEATURE | `vt.ai_feature_recipe` | `recipe_id`, `version`, `pipeline_sha256`, `vocabulary_size`, `split_record jsonb` | Immutable per version |
| ENT-AN_JOB | `vt.analysis_job` | `job_id`, `discipline`, `operation`, `capability`, `requested_by`, `input_digest`, `policy_version`, `model_id`, `model_version`, `state`, `grant_version`, `created_at` | State transitions only per SM-12, via `vt.analysis_job_event` (append-only) |
| ENT-ML_RESULT | `vt.ml_result` | `job_id`, `result_version`, `result_digest`, `state` (NORMAL…MODEL_UNAVAILABLE), `score_semantics`, `raw_score`, `calibrated_probability`, `envelope jsonb`, `native_digest` | Insert-only; reviews are appended |
| ENT-NLP_RESULT | `vt.nlp_result` | `job_id`, `result_version`, `result_digest`, `evidence_id`, `evidence_version`, `recipe_digest`, `envelope jsonb` | Insert-only; adjudications go to `vt.nlp_adjudication` |
| ENT-LLM_RESULT | `vt.llm_result` | `job_id`, `result_version`, `result_digest`, `query_digest`, `runtime`, `outcome`, `evidence_state`, `envelope jsonb` | Insert-only; review goes to `vt.ai_review` |
| (review) | `vt.ai_review` | `job_id`, `result_digest`, `reviewer`, `decision`, `review_digest`, `rationale_code` | CHECK `reviewer <> requested_by` (enforced in a SECURITY DEFINER function, as with package approval) |
| (corpus) | `vt.rag_corpus_member` | `evidence_id`, `evidence_version`, `case_ids text[]`, `classification`, `availability`, `admitted_sha256` | Admission requires `admitted_sha256 = vt.evidence.sha256` |

**Indexes:**

- `(tenant_id, job_id)` on every result table;
- `(tenant_id, state, created_at)` on `analysis_job`;
- `(tenant_id, evidence_id, evidence_version)` on `nlp_result` and `rag_corpus_member`;
- `(tenant_id, model_id, version)` on `ai_model`.

**Retention:** follow ENT-* retention notes. Model linkage is kept even when raw features expire.

**Classification:** every row is RESTRICTED.

## 2. Authorization: proposed `veritrace.permissions.OPERATIONS` additions

These map exactly the verbs in `veritrace_ai/authz.py`, and are derived from the canonical matrix.

```python
"ai.ml.candidate.train": ("CAP-18-01", {"prepare", "execute"}),
"ai.ml.candidate.read":  ("CAP-18-01", {"prepare", "execute", "read", "approve"}),
"ai.ml.infer":           ("CAP-18-02", {"request", "execute"}),
"ai.ml.result.read":     ("CAP-18-02", {"request", "observe", "read", "execute"}),
"ai.ml.drift.observe":   ("CAP-18-03", {"observe", "read", "execute"}),
"ai.ml.promote":         ("CAP-18-03", {"approve"}),
"ai.nlp.extract":        ("CAP-19-01", {"request", "execute"}),
"ai.nlp.result.read":    ("CAP-19-01", {"request", "read", "execute"}),
"ai.nlp.adjudicate":     ("CAP-19-02", {"adjudicate"}),
"ai.llm.retrieve":       ("CAP-20-01", {"request", "execute"}),
"ai.llm.explain":        ("CAP-20-02", {"request", "execute"}),
"ai.llm.review":         ("CAP-20-02", {"review", "approve"}),
"ai.llm.result.read":    ("CAP-20-02", {"request", "review", "approve", "read", "execute"}),
"ai.trust.model_inputs.read": ("CAP-21-01", {"read", "execute"}),
```

Resource-scoped denials return 404, and collection denials return 403. Denials must be audited by the API layer; F02 does not emit denial records.

## 3. API (proposed extensions, not existing contracts)

| Method and path | Operation | Request | Response |
|---|---|---|---|
| `POST /api/v1/ai/ml/models/{id}/{ver}/infer` | `ai.ml.infer` | `{unit: veritrace.b01.unit.v1, inputRefs: [{evidenceId, evidenceVersion}]}` (tenant from session) | `veritrace.f02.ai_result.v1` |
| `POST /api/v1/ai/ml/models` | `ai.ml.candidate.train` | bundle reference and trusted digests | registry record |
| `POST /api/v1/ai/ml/models/{id}/{ver}/transition` | `ai.ml.promote` / `train` | `{state, evidenceRef}` | registry record |
| `POST /api/v1/ai/nlp/extract` | `ai.nlp.extract` | `{evidenceId, evidenceVersion}`; the server reads the bytes from the vault, never from the client | `veritrace.f02.ai_result.v1` |
| `POST /api/v1/ai/nlp/results/{job}/adjudications` | `ai.nlp.adjudicate` | `{findingId, decision, noteCode}` | `veritrace.f02.nlp_adjudication.v1` |
| `POST /api/v1/ai/rag/corpus` | `ai.llm.retrieve` | `{evidenceId, evidenceVersion, caseIds}`; bytes and digest come from the vault | `{status}` |
| `POST /api/v1/ai/rag/explain` | `ai.llm.explain` | `{queryId, query, consequential, k?}` | `veritrace.f02.ai_result.v1` |
| `POST /api/v1/ai/results/{job}/review` | `ai.llm.review` | `{decision: APPROVE or WITHHOLD, rationale}` | reviewed envelope |
| `GET /api/v1/ai/results/{job}` | `ai.*.result.read` | n/a | envelope, or `veritrace.f02.ai_projection.v1` for the UI |

**Errors:** reuse `veritrace.errors`:

- BadRequest for malformed input;
- NotVisible for foreign or ungranted references;
- Forbidden for missing grants or self-approval;
- StateNotReady for lifecycle errors;
- DependencyUnavailable for a missing Engine I or model runtime;
- Conflict for an immutable version.

**Protected integrity input.** The server must assemble `protected_checks` from `vt.verify_run` and the Engine K outcomes for the referenced evidence. It must never accept them from the client.

## 4. Outbox and jobs

- Long-running operations (training, large NLP documents, generation) run as SM-12 jobs via `vt.work` leases (SM-14).
- Results are written in the same transaction as the job state and the audit record, with `ProductAuditSink`.
- Retry is allowed only for immutable input under the same model and policy versions; any change creates a new job version.

## 5. Model lifecycle

- APPROVED is set only by a principal holding CAP-18-03 `approve` who is not the submitter.
- Drift observation never changes state.
- Bundle files are stored content-addressed in the vault. The trusted manifest digest is kept in `vt.ai_model`.
- Loading a bundle whose digest mismatches yields MODEL_UNAVAILABLE.

## 6. Publication addendum: remaining integration requirements

| Area | Requirement |
|---|---|
| AI execution records | Each run creates one `vt.analysis_job` row and appends `vt.analysis_job_event` rows mirroring `stateHistory`. The result row stores the full IN-06 envelope, its `resultDigest`, `native.digest` and the job's `input_digest`. `validate_result` must pass **before** insert, and the insert is refused otherwise. |
| Evidence spans | Spans live in the envelope (`findings[].supports[]`, with `evidenceId`, `evidenceVersion`, `start`, `end`, `byteStart`, `byteEnd`, `quoteSha256`, `verified`). For span queries, `vt.ai_result_span(tenant_id, job_id, finding_id, evidence_id, evidence_version, start, end, quote_sha256)` is proposed, under RLS. Spans must refer to an evidence version visible in the same tenant (FK to `vt.evidence`). |
| Model versions and promotion | `vt.ai_model` plus `vt.ai_model_event`. Promotion uses a SECURITY DEFINER function that enforces CAP-18-03 `approve` and approver ≠ submitter (SC-19), following the package-approval pattern. |
| Human review | `vt.ai_review`, append-only; reviewer ≠ requester; stores the reviewed `resultDigest`. Approval fails if any cited evidence is no longer available (B03 stale-citation rule). |
| Authorization mappings | §2 `OPERATIONS` entries. Denials are audited by the API layer. |
| API routes | §3. Every route is tenant-scoped from the session, and evidence bytes and digests come from the vault. **The NLP route stays disabled until `F02_NLP_RESOURCE_BOUNDARY_REQUIREMENT.md` R1–R9 are met.** The RAG routes apply the F04 adapter steps (`F02_F04_AI_GUARD_COMPATIBILITY.md` §2). |
| Outbox events | Proposed event types: `ai.job.state_changed` (jobId, state, reasonCodes), `ai.result.published` (jobId, resultDigest, discipline), `ai.result.reviewed` (jobId, decision, reviewDigest) and `ai.model.state_changed` (modelId, version, state). Payloads carry identifiers and digests only, never text. They are written in the same transaction as the state change. |
| Audit records | `ProductAuditSink` (`veritrace.audit.append`, resource_type `analysis_job`) for every state change, review, promotion and denial. Detail keys are allow-listed (`audit.py`). |
| Rate limiting | Per tenant and per principal, for `ai.*.infer`, `ai.nlp.extract` and `ai.llm.explain`, using a **shared** limiter. F04 records that per-process throttles give no distributed guarantee. Thresholds are not approved. Over-limit requests get 429 and an audit record. |
| Resource limits | NLP: R1–R9 in the resource requirement. ML: the unit already has `MAX_EVENTS` = 100,000 and `MAX_MESSAGE_CHARS`; a per-request unit-count cap is a placeholder needing approval. RAG: F04 bounds (32,000 input characters, at most 20 retrieved chunks of at most 64,000 characters each). |
| Input digest | Include `inputDigest` in results and projections (GAP-F02-BR08-01, `F02_FRONTEND_PROJECTION_CONTRACTS.md` §3). |
