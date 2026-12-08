# OD-I-8 decision request: Engine I input contract for genuine AI observations

- **Status:** OPEN. This document prepares the decision; it does not take it. P32 is **not** approved here.
- **Decision owners:** the developer (project owner), F01 (Engine I) and P32.
- **Inputs:**
  - Engine I reference `research/veritrace-mathematics@abc5b7a4b4e5594502e04742524b4d075ae79ffb`;
  - `trust.py::evaluate_trust`;
  - F02 boundary `veritrace_ai/trust_boundary.py`.

## 1. Current approved behaviour (unchanged)

The reference `evaluate_trust` raises a `ValidationError` for any `ModelAssessment` with `synthetic=False`: "this prototype accepts only clearly identified synthetic model outputs".

F02 keeps this restriction:
- genuine-model and real-evidence outputs are reported as `REJECTED_BY_ENGINE_I_REFERENCE (OD-I-8)`;
- they are never relabelled as synthetic;
- no substitute engine is used.

The 300-case noncompensation property test (`test_property_ai_inputs_never_change_protected_trust_output`) and the other 8 boundary tests are preserved.

## 2. The decision required

Choose **one** contract for recording genuine (non-synthetic) AI observations in a trust snapshot.

| Option | Description | Consequence |
|---|---|---|
| A. Keep the refusal | Genuine AI results never enter ENT-TRUST. They are shown only next to the trust vector, in M20/M23 views. | Simplest and safest. IN-01 then has no AI context inside the snapshot. |
| B. Recorded observation input (recommended for consideration) | Engine I accepts `synthetic=False` inputs with the mandatory fields in §3. They stay `authority: none` and are excluded from I, A, C, R, Q and U state computation, exactly as synthetic inputs are today. | AI context becomes reproducible inside ENT-TRUST without any compensation. It needs an F01 code change and a new Engine I version. |
| C. Separate observation channel | A new ENT-TRUST field, outside `models`, listing digests of AI results only. | No Engine I semantics change. It needs a schema change (Master Engineering). |

## 3. Mandatory fields if B or C is chosen

- `resultDigest`: the IN-06 `resultDigest`, binding to the exact persisted ENT-ML/NLP/LLM_RESULT.
- `discipline`.
- `modelId` and `version`.
- `runtime`: one of GENUINE_MODEL, DETERMINISTIC_RULES, EXTRACTIVE_FALLBACK_NOT_LLM or TEST_FIXTURE.
- `trainingDataClass`.
- `evidenceState`.
- `humanReview.required`, and the review decision if present.
- `tenantId`, which must equal the snapshot tenant.
- `provenanceClass`: GENUINE_OBSERVATION, SYNTHETIC_FIXTURE or TEST_FIXTURE.
- `calibrationRef`, for a calibrated ML probability only.
- `value` is forbidden for LLM.

## 4. Invariants any option must keep (testable)

1. **Unchanged trust output.** I, A, C, R, Q and U states and their rules, the proof gate, the interpretation and the unresolved set are identical with and without AI inputs. F02 already checks this on every call and raises `NoncompensationViolation`.
2. **AI never lifts a failed proof.** No AI confidence lifts PROOF_FAILED, PROOF_UNTRUSTED or PROOF_UNRESOLVED.
3. **No aggregate.** There is no aggregate trust score and no weighting.
4. **Separate tenants.** A foreign-tenant result is rejected.
5. **No relabelling.** A genuine observation is never labelled synthetic, and vice versa.

## 5. Tests required with the decision

- The existing 9 F02 boundary tests, with the expected status of genuine inputs changed **only** as the decision states.
- The property test extended to `provenanceClass = GENUINE_OBSERVATION`.
- A replay test: the same snapshot plus the same AI result digests produce the same `input_digest`.
- A test showing that an AI result whose `resultDigest` is not found in persistence is refused.
