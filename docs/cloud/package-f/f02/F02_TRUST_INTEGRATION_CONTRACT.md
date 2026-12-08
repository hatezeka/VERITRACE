# F02 trust integration contract: AI results to Engine I (P32 preparation)

- **Status:** a proposed integration boundary. It is implemented and tested against the unmodified Engine I reference. It is **not** an approved canonical contract (OD-I-8 is open).
- **Code:** `product/src/veritrace_ai/trust_boundary.py`, version `f02-trust-boundary/0.1.0`.
- **Engine I source:** `research/veritrace-mathematics@abc5b7a`, `prototypes/mathematical-engines/c03/src/veritrace_c03/trust.py`, owned by F01/P32 and unchanged.

## 1. Principles carried over from Engine I and the canonical specifications

1. **Noncompensation.** No ML, NLP or LLM output can change any of the following:
   - the dimensions integrity (I), authenticity (A), completeness (C), reliability (R), quality (Q) and uncertainty (U), including their rules;
   - the proof gate (`PROOF_*`);
   - the interpretation;
   - the set of unresolved required dimensions.
2. **No aggregate.** The boundary adds no score, weight or ranking. AI outputs are recorded `model_inputs` with `authority: none`.
3. **Risk is separate from trust.** Nothing in this boundary writes to `risk.assess_risk`.
4. **AI is not proof.** A finding of class `EVIDENCE_SUPPORTED_FACT` means "verbatim in an approved source span". It is not cryptographic proof, and it never feeds I or A.

## 2. Mapping (IN-06 envelope to `veritrace_c03.trust.ModelAssessment`)

| Engine I field | ML (`discipline = ML`) | NLP | LLM |
|---|---|---|---|
| `kind` | `ModelKind.ML` | `ModelKind.NLP` | `ModelKind.LLM` |
| `model_ref` | `"{modelId}@{version}"` | same | same |
| `output_kind` | `calibrated_probability` if `confidence.semantics == CALIBRATED_PROBABILITY`, else `anomaly_score` | `textual_extraction` | `grounded_explanation` |
| `value` | `confidence.value` (a probability is range-checked by Engine I) | `None` | **must** be `None`; a numeric value is refused by the boundary (`REFUSED_BY_BOUNDARY`) |
| `calibrated` | true only for `CALIBRATED_PROBABILITY` | false | false |
| `synthetic` | `trainingData == SYNTHETIC` or `runtime == TEST_FIXTURE` | same | same |
| `asserted_claims` | `ML_STATE:<state>` | `<type or predicate>:<assertion status>`, at most 64 | IDs of findings that were not withheld, at most 64 |
| `text` | `None` | `None` | `outcome=…;evidenceState=…` (no model prose) |

If the envelope's `evidenceState == INTEGRITY_FAILED`, the claim `EVIDENCE_INTEGRITY_FAILED_INPUT` is appended.

## 3. Evaluation procedure

`evaluate_with_models(engine, trust_input, policy, results)` runs these steps:

1. Reject any result whose tenant differs from `trust_input.tenant`, with `NoncompensationViolation`.
2. Map each result. Results the boundary refuses, or Engine I rejects, are listed in `rejected` with the reason.
3. Inputs that are not synthetic are listed as `REJECTED_BY_ENGINE_I_REFERENCE (OD-I-8)`. The reference engine accepts synthetic inputs only.
4. Evaluate `T(e,p)` without models, then with the accepted models.
5. Compare the projections listed in §1.1. Any difference raises `NoncompensationViolation`, and the result is not returned.

The function returns `assessment`, `baselineDigest`, `recordedModelInputs`, `rejected`, `projection` and `noncompensationVerified = true`.

## 4. Evidence

Results are in `product/tests/f02/test_f02_trust_boundary.py`: 9 tests, all passing against the real Engine I.

- **Random snapshots.** 300 seeded random snapshots (VALID-biased outcomes) cover all four proof gates. AI inputs never changed the protected projection.
- **Failed proof.** INVALID `raw_sha256` with an ML calibrated 0.999 "NORMAL" plus an LLM input stays `PROOF_FAILED` / `BLOCKED_BY_DETERMINISTIC_FAILURE`.
- **Untrusted signer.** An UNTRUSTED signer stays `PROOF_UNTRUSTED`.
- **Compensating engine.** A deliberately compensating engine double is detected (`NoncompensationViolation`); this test is mutation M24.
- **Refusals.** LLM numeric confidence is refused, a probability outside [0, 1] is rejected by Engine I, and genuine outputs are reported as blocked.
- **Latency.** p50 is 0.30 ms for two evaluations plus the comparison (`F02_PERFORMANCE_RESULTS.json`).

## 5. Open items for P32 (F01) and Master Engineering

| ID | Item |
|---|---|
| OD-I-8 | Approve a model-input contract for genuine (non-synthetic) AI outputs. Until then, real-evidence AI results cannot be recorded by the reference engine. |
| P32-INT-1 | Bring Engine I into the product tree, or package it, with its C01 dependency resolved. Today it is loaded through `VERITRACE_ENGINE_I_SRC` on top of the product `veritrace_math` (the DEV-MEC03 JCS substitute). |
| P32-INT-2 | Persist ENT-TRUST snapshots, with `model_inputs` and boundary `rejected` entries, under RLS. |
| P32-INT-3 | Build `TrustInput` from product verification records (P24, Engine K) and completeness (P26, Engine H). Inputs from P26 and P28 are not yet qualified. |
| P32-INT-4 | Decide whether ENT-ML/NLP/LLM_RESULT digests are referenced from ENT-TRUST, or embedded. |
