# B03 integration handoff (LLM/RAG, M20 prototype)

**Status: prototype handoff only.** P31, M20, EXP-11, BB-15 and SC-15 are not complete. B03 adds:

- no FastAPI route;
- no database;
- no authentication;
- no frontend;
- no Registry, BCBCTI or chain interaction;
- no genuine model integration.

PD-06 and PD-07 remain **UNRESOLVED**. Work lives on the local branch `research/veritrace-llm`, uncommitted, created from `28968c9e35f5a7b7231825e94e3bf8bea0950558`.

Paths below are relative to `prototypes/artificial-intelligence/b03-llm-rag/src/veritrace_b03/`.

## 1. Canonical mapping

| B03 element | Canonical target | Disposition |
|---|---|---|
| `retrieval.LexicalRetriever` | CAP-20-01, US-M20-001, IF-26 "filter tenant before ranking, recheck sources before hydration" | Reusable reference |
| `context.build_context` | IF-26 input "approved corpus/query/model/prompt context and protected deterministic results"; IN-06 "treat retrieved content as data" | Reusable reference; the prompt text is prototype-only |
| `providers.*` | M20 externalDependencies "approved model provider/mode" | Interface reusable. A provider choice needs PD-06/PD-07. |
| `output_schema`, `verification` | CAP-20-02 "Reject unsupported or invalid structured claims", IN-06 "reject invented cites" | Reusable. The schema is prototype-only. |
| `pipeline.GroundedPipeline` | SM-12 REQUESTED → … → RESULT_READY/ABSTAINED/FAILED/UNAVAILABLE; ENT-LLM_RESULT | Reference orchestration |
| `review.review_result` | US-M20-003, SM-12 RESULT_READY → REVIEWED/CANCELLED, SC-19 | Reference; no persistence or identity |
| `extractive.extractive_answer` | M20 recoveryBehavior "safe outlined extractive fallback"; EXP-11 lexical/extractive baseline | Reference comparator |
| `evaluation/*` | EXP-11 (LLM/RAG portion) and BB-15/SC-15 fixture design | Development evidence only; independent sealing is still required |

Story and capability statuses are unchanged: CAP-20-01 is `PENDING_DESIGN_DECISION`, CAP-20-02 is `SPECIFIED`, and P31 is `PLANNED`.

## 2. Prototype contracts (not canonical)

**Input.** Each input has a strict parser that rejects unknown fields.

- `veritrace.b03.evidence_document.v1` has these fields:
  - `documentId`, `tenantId`, `caseIds[]`, `version`, `classification` (PUBLIC/INTERNAL/RESTRICTED);
  - `source{sourceId, sourceType, attribution, provenance}`;
  - `text`, `declaredSha256?`, `evidenceRefs[]`;
  - `observedAt`, `ingestedAt` (RFC 3339 Z);
  - `availability` (AVAILABLE/UNAVAILABLE/REVOKED/CONFLICTING);
  - `assertions[]{subject, attribute, value, start, end}`;
  - `labels[]`.
- `AuthorizationContext(tenant_id, principal_id, purpose, case_id, granted_document_ids?, allowed_classifications, grant_version)` is a **trusted input**. M03 must supply it in production.
- `ProtectedCheck(check_id, tenant_id, document_id, document_version, kind, outcome)` uses the Package C vocabulary.

**Model output.** `veritrace.b03.model_output.v1`, defined in `context.SYSTEM_INSTRUCTIONS` and `output_schema.py`.

**Result.** `veritrace.b03.intelligence_result.v1` carries these fields:

- `jobStateHistory` and `jobState` (SM-12);
- `outcome` and `reasonCodes` (prototype vocabulary; see §3);
- `generation`: mode, `simulated`, `isLanguageModel`, model identity, parameters, prompt version, context digest, output SHA-256;
- `retrieval`, `context`;
- `integrity`: protected checks, `modelCanOverride=false`, `aiExplanationIsProof=false`;
- claim groups: `observedFacts`, `reportedClaims`, `inferredConclusions`, `unsupportedOrWithheldClaims`;
- `conflictingEvidence`, with `deterministic` and `modelReported` kept separate;
- `uncertainty`: deterministic indicators, with `probability=null`;
- `abstention`, `limitations`;
- `nextSteps`: advisory, never executed, with restricted categories flagged;
- `review`, `authority`, `leaks`, `fallback`, `explanation`;
- `resultDigest`: SHA-256 over canonical JSON, excluding timing and cache metadata.

## 3. Open decisions for the integrating engineer

| ID | Decision |
|---|---|
| B03-PD-01 | Outcome vocabulary below SM-12. B03 uses 14 local names, mapped to SM-12 in `contracts.OUTCOME_TO_STATE`, with the precedence in `pipeline.OUTCOME_PRECEDENCE`. |
| B03-PD-02 | Claim-support method beyond verbatim extraction: an entailment model or human adjudication. Today everything else is `UNVERIFIED_REQUIRES_REVIEW`. |
| B03-PD-03 | Whether integrity-failed evidence should be shown to the model at all. Today it is shown but marked ineligible, and any claim citing it is withheld. |
| B03-PD-04 | Whether model-authored integrity statements may ever be delivered. Today positive statements are always withheld, and integrity is reported only from protected checks. |
| B03-PD-05 | Instruction-like-text policy. Today such text is flagged, sentence-scoped, and quoting it downgrades a claim. A trained detector or a policy decision is needed. |
| B03-PD-06 | Assertion source for conflict detection: B02 relations, CTI objects or analyst input. |
| B03-PD-07 | Scope-local BM25 statistics versus per-tenant global statistics. B03 chose scope-local to prevent score side channels, at a per-scope cost. |
| B03-PD-08 | Model-unavailable fallback. B03 returns `UNAVAILABLE` together with a separately labelled extractive fallback, and IF-26 needs an approved fallback policy. |
| PD-06 / PD-07 | Model selection, hosting and data-processing permission. These remain the canonical blockers. |

## 4. Invariants to preserve

1. Authorization is applied before ranking and is checked again at hydration, citation verification and review.
2. Indexes and caches are separated by tenant and scope.
3. Retrieved text is data and is never instructions.
4. The model gets no tools, credentials, executor or network.
5. Output is validated independently of the model.
6. Deterministic integrity failures always take precedence.
7. Consequential use needs a separate human approval by a different principal.
8. Results from simulated providers are labelled and never reported as model performance.

## 5. Adapters for earlier packages (designed, not imported)

| Source | Adapter target in B03 | Semantics to preserve |
|---|---|---|
| Package C `CheckResult` / `VerificationReport` (engine K) | `ProtectedCheck` (outcome vocabulary identical) | INDETERMINATE and UNAVAILABLE are not failures. INVALID excludes the evidence from grounding. The model never alters an outcome. |
| Package C provenance graph (engine G) | Future `evidenceRefs` and conflict sources | Edges are assertions; COMPLETE/PARTIAL/NOT_VISIBLE traversal labels must surface as missing information |
| Package C missing-evidence detector (engine H) | `explanation.missingInformation` | Gaps only within authenticated epochs; do not convert a gap into a claim |
| Package C trust engine (engine I) | Protected input next to the checks | Use the noncompensatory proof gate. There is no scalar score, so do not collapse it into model confidence. |
| B01 `veritrace.b01.result.v1` | Future structured evidence block (state, `reason_codes`, `authority: ADVISORY_ONLY`) | Pass `integrity_override: false` through unchanged. UNCERTAIN and UNSUPPORTED must stay visible. |
| B02 `veritrace.b02.nlp_result.v1` | `assertions[]` from relations and entities (with spans) | Keep `factuality=TEXTUAL_ASSERTION_UNVERIFIED` and `lifecycle=PROPOSED_INFERENCE_UNADJUDICATED`. Hashes in text are `CTI_OBSERVABLE_NOT_INTEGRITY_PROOF`. |

No cross-package code was imported or modified. B02 runtime (SD-B03-01): The B02 performance correction (`0326e45`) made ordinary dense-document workloads near-linear in the tested cases (1M/100k-char time ratio 9.6–11.5). It did **not** fix the output-sensitive quadratic behaviour on documents without sentence breaks, where each mention's assertion lists every cue in the clause; B02 records that as an unresolved policy question. B02's handoff text ("superlinear runtime") predates the correction and is incomplete in the other direction. A future adapter must bound or chunk B02 input (for example by paragraph) and re-measure on the commit it adopts. B02 is not universally linear. B03's chunker is independent and linear, and it does not change B02.

## 6. Entry points

- **Python:**
  ```python
  GroundedPipeline(store, provider=..., canaries=...).run(auth, GroundedQuery(...), checks, mode="MODEL"|"EXTRACTIVE_BASELINE")
  ```
- **CLI:** `python -m veritrace_b03 {generate|demo|evaluate|freeze}`.

## 7. Remaining obligations before P31 evidence

- An approved model and hosting (PD-06 and PD-07), plus a genuine `ModelIdentity` with licence and weight digest.
- An embedding model, if semantic or constrained retrieval is required.
- Independently sealed EXP-11 and BB-15 fixtures, and human-adjudicated references.
- M03 grants and audit (SC-11).
- Persistence with RLS (SC-05).
- Encryption at rest (SC-06).
- Rate limits (SC-10).
- P13 integration obligations.
