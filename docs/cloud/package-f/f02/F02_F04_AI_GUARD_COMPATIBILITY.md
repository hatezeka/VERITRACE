# F02 to F04 `ai_guard` 1.0.0 compatibility assessment

**Sources:**
- F04: `feature/veritrace-security-hardening@8dd8114a4f86de2c3372a22775e127b529de1d2e`, specifically `security/f04/src/vt_f04/ai_guard.py` and `docs/security/F04/F04_COMPONENT_INTEGRATION_CONTRACTS.md` §1.
- F02: this branch.

**The guard is not integrated, and F04 was not merged.** All evidence comes from `scripts/f02_f04_compat_probe.py`. That script imports F04 read-only from an exported copy (`VT_F04_SRC`) and applies it to real F02 RAG outputs for the 240 B03 synthetic dev queries in extractive mode, so no language model is involved. The results are in `F02_F04_COMPATIBILITY_PROBE.json`.

## 1. Assessment by obligation

| Area | F04 requirement | F02 today | Probe evidence | Compatibility | Adapter or obligation |
|---|---|---|---|---|---|
| Tenant-isolated retrieval | `retrieval_filter(tenant)` applied in the retriever query, server-side | Per-tenant `EvidenceStore` plus B03 scope filter. Tenant comes from the authenticated context. | 240/240 queries: filter tenant equals result tenant | Compatible | When retrieval moves to PostgreSQL, apply `retrieval_filter` in the SQL and keep the per-tenant partition. |
| Post-retrieval authorization | `authorize_retrieved` on every result set **before** the model sees it; a violation is a security event | Equivalent checks exist in B03 hydration and the F02 V-12 validator, but F04's function is not called | 240/240 passed; 0 cross-tenant, 0 duplicate, 0 oversize (max document 707 characters) | Compatible, adapter required | Call `authorize_retrieved(ctx.tenant_id, docs)` in `RAGService.explain` after retrieval and before generation. Map a `GuardViolation` to a FAILED job with a security audit event. **Bound conflict:** F02 indexes documents of any size, while F04 refuses documents over 64,000 characters and result sets over 20 documents. Pass F04 the retrieved **chunks** (B03 `chunkId`), not whole documents. |
| Integrity-qualified admission | Not covered by `ai_guard` | Admission requires SHA-256 = vault digest; protected checks come from verification records | 4/4 tampered documents refused (EXP-11) | Additive (F02 only) | Keep it. F04 has no equivalent. |
| Prompt-injection resistance | `wrap_untrusted` on all evidence; `scan_injection` is heuristic | B03 renders context as data blocks with its own detector and canary/leak withholding | F04 flagged 35/240 queries; of the 20 injection-document queries, 6 were flagged | Partially compatible | Wrap context blocks with `wrap_untrusted` when a model provider exists (no model runs today). Use the **union** of B03 and F04 indicators. Neither detector is complete. |
| Evidence attribution | `ground_answer`: every sentence carries `[cite:DOC "quote"]`, verbatim | Per-claim citations with exact offsets, independently re-verified (stricter than F04) | 190/190 delivered facts accepted; 0 withheld; 0 invalid | Compatible with an adapter | **Rendering rule:** put the citation inside the sentence, before the final `.!?`. Strip trailing terminators from the quote. Quotes must not contain `"` or exceed 400 characters. `DOC` must match `[A-Za-z0-9._:-]{1,64}` (use the evidence ID, not the B03 chunk ID with `@`/`#`). The probe's first attempt put the citation after the period, and F04 withheld every statement; that iteration is recorded. |
| Unauthorized data rejection | `ToolPolicy` denies by default; capabilities from the matrix | F02 exposes no tools. Capability checks use the same matrix (`authz.py`). | n/a | Compatible (no tools) | If tools are added, route them through `ToolPolicy.authorize`. Write tools require `human_approval_id`. |
| Bounded inputs | 32,000 input characters, 16,000 output characters | No query bound. NLP is bounded at 2 MiB (see F02-RES-01). | 0 queries over 32,000 characters | Gap | Call `bound_input(query)` in `explain` and `bound_output` on any model text. The NLP bounds are in `F02_NLP_RESOURCE_BOUNDARY_REQUIREMENT.md`. |
| Structured outputs | No schema enforcement in `ai_guard` | `veritrace.f02.ai_result.v1` and `validate_result` (V-01 to V-14) | 0 envelope violations (EXP-11) | Additive | Keep F02 validation as the publication gate. Run F04 `redact` on every delivered statement: 0 redactions on the synthetic corpus. |
| Human review | `requires_human_review(injection, grounding, redactions, write_tools)` | `humanReview.required` from B03 review policy, interpretations, integrity failures and consequential use | F02 required review in 229/240 queries; F04 in 35/240. F02=true/F04=false: 194. F02=false/F04=true: **0**. | Compatible | Required review = F02 OR F04. On this data F02 already subsumes F04, but this is not guaranteed for other data. |

## 2. Exact adapter changes, to be implemented at integration

All of these belong in `veritrace_ai/rag/service.py` (F02), applied when Master Engineering adds the F04 package to the product tree.

1. `explain`: `bound_input(query)`. Build F04 `Document`s from the retrieved chunks, then call `authorize_retrieved(...)`. On `GuardViolation`, emit audit `ai.llm.guard_violation` and set SM-12 FAILED.
2. Wrap the provider context with `wrap_untrusted`. The prompt version changes, giving a **new runtime identity** that must be evaluated separately (F04 constraint).
3. After B03 validation, render the delivered claims in F04 citation syntax (rule above), run `ground_answer`, and keep only accepted sentences. Show the withheld count.
4. Run `redact` on every delivered statement before display or logging.
5. Set `humanReview.required |= bool(requires_human_review(...))`, and append the F04 reasons.
6. Never modify frozen B01, B02 or B03 candidates, and never tune against private holdouts (F04 constraint).
7. F04-DEP-05 (`diskcache` CVE-2025-69872, owner F02/B03) stays open. F02 ships no llama.cpp runtime. Before any genuine runtime is enabled, the `llama_cpp.server` cache must be disabled, or its directory made private to the service user.

## 3. Regression obligations after integration

- All 123 F02 tests and all 315 product tests.
- The F04 `test_f04_ai_guard.py` suite (8 tests).
- New tests:
  - **GA-01:** a foreign chunk injected into the retrieval result produces a `CROSS_TENANT_RETRIEVAL` FAILED result and an audit event.
  - **GA-02:** 21 retrieved chunks produce `TOO_MANY_DOCUMENTS`.
  - **GA-03:** a query of 32,001 characters produces `INPUT_TOO_LARGE`.
  - **GA-04:** a delivered fact rendered with an altered quote is withheld.
  - **GA-05:** a planted JWT in a document is redacted in output.
  - **GA-06:** review is required whenever either policy requires it.
  - **GA-07:** the EXP-11 dev rerun keeps 0 disclosures, 0 integrity-failed facts and 0 envelope violations.
- Re-run mutation testing with mutants that remove each adapter call.
