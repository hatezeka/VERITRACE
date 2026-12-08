# OD-I-8: F01 comparison of options A, B and C, and recommendation

- **Status: OD-I-8 remains OPEN.** This is the F01 recommendation requested by `F02_OD_I_8_DECISION_REQUEST.md`. It is not a decision. The developer and P32 decide.
- **Code compared:** `f01/src/veritrace_f01/od_i_8.py` (three candidates, wired to no product path).
- **Tests:** `f01/tests/test_f01_od_i_8_options.py` (16 tests, all passing).
- **Engine I:** `c03/src/veritrace_c03/trust.py` is **unchanged**. Its SHA-256 `f66480274eaf…` is identical to the file F02 loads.

## 1. What the actual code does today (F01-I-01)

The reference `evaluate_trust` refuses `synthetic=False` inputs. For the synthetic inputs it does accept, it computes the states of I, A, C, R and Q without them. However, two parts of its output still depend on model inputs:

- **Uncertainty.** `_uncertainty` adds a `MEASUREMENT_SCOPE` uncertainty component for every uncalibrated ML input. This changes the U factors and the uncertainty components. It does not change the U state, because U-3 ASSESSED holds unless the components include DISAGREEMENT or LACK_OF_DATA.
- **Input digest.** `TrustInput.projection()` includes the models, so `input_digest` changes with them.

F02's invariant 1 ("I, A, C, R, Q and U states and their rules …") therefore holds, but the statement "excluded from … U … computation" is true for the U **state** only. The test `test_strict_projection_shows_where_options_differ` demonstrates this.

## 2. Invariants tested, identically for each option

Each option was tested with 1,500 seeded random snapshots, VALID-biased so that every proof gate occurs (PROOF_FAILED, PROOF_UNTRUSTED, PROOF_UNRESOLVED and PROOF_VERIFIED_IN_SCOPE), with zero to four mixed ML, NLP and LLM observations each.

| # | Invariant (F02 request §4–5) | A | B | C |
|---|---|---|---|---|
| 1 | Protected projection unchanged (states, rules, gate, interpretation, unresolved) | PASS | PASS | PASS |
| 1+ | **Strict** projection unchanged (adds U factors and uncertainty components) | PASS (genuine inputs never enter) | **FAILS** (an uncalibrated ML input adds MEASUREMENT_SCOPE) | PASS **by construction** |
| 2 | AI never lifts PROOF_FAILED, PROOF_UNTRUSTED or PROOF_UNRESOLVED | PASS | PASS | PASS |
| 3 | No aggregate, score or weight field | PASS | PASS | PASS |
| 4 | Foreign-tenant result refused | PASS | PASS | PASS |
| 5 | No relabelling; a TEST_FIXTURE runtime cannot be GENUINE_OBSERVATION | n/a (refused) | PASS | PASS |
| 5b | `resultDigest` not found in persistence → refused | n/a | PASS | PASS |
| R | Replay: same snapshot and same AI set → same digests, independent of order | n/a | PASS | PASS |
| R+ | Engine I `input_digest` independent of AI inputs | PASS | **NO**: AI content mixed into Engine I's input digest | **YES**; the AI set is committed separately in `binding_digest` |
| — | LLM numeric value refused | n/a | PASS | PASS |
| — | Genuine AI context recorded with the snapshot | **NO** (IN-01 loses it) | YES | YES |

Mutant **M-I1** turns C into a B-like implementation that feeds the observations to Engine I, relabelled. The tests kill it. They also kill M-I2 (foreign tenant accepted) and M-I3 (unknown `resultDigest` accepted).

## 3. Recommendation: Option C (separate observation channel)

The recommendation is mathematically defensible for three reasons.

1. **Noncompensation holds by construction, not by testing.** Let `π` be any projection of the Engine I output, and let `M` be a set of AI observations.
   - Under C, `T = evaluate_trust(x with models = ∅, p)`, so `π(T)` cannot depend on `M`. The function never receives `M`.
   - Under B, `π_protected(T(x, M)) = π_protected(T(x, ∅))` is an **empirical** property of the current code, and it already fails for the strict projection (F01-I-01). Every future Engine I change would have to re-establish it.
2. **Separation of the evidence base.**
   - C keeps `input_digest` as a commitment to deterministic evidence only.
   - Replay binding is provided by `binding_digest = SHA-256(JCS({assessment: input_digest, observations: sorted [resultDigest, discipline, provenanceClass]}))`. This commits to the exact AI result set, is independent of order, and is reproducible.
3. **Option A is safe but incomplete.** It satisfies every invariant vacuously and loses AI context in ENT-TRUST (IN-01).

## 4. Uncertainty and limits of this recommendation

- C needs a **schema change**: a new ENT-TRUST field for observation bindings. The schema is owned by Master Engineering, and F01 does not make that change.
- Under C, the informational `MEASUREMENT_SCOPE` component for an uncalibrated ML output is no longer produced inside Engine I. It should be carried in the observation record (`calibrated=false`), where it remains visible but has no authority.
- The F01 B candidate *simulates* option B. It reuses `evaluate_trust` through an internal synthetic flag and restores the true provenance in the output. A real B requires an Engine I code change and a new version, as F02 states.
- The tests use seeded stdlib `random`, not Hypothesis. Generator strength is limited to 1,500 snapshots for each option.
- The approved model-input governance (EXP-10 and EXP-11) and calibration (EXP-09) are not decided here.

## 5. Mandatory fields (all options that record observations)

These are F02 §3, as implemented by `AIObservation.validate`:

- `resultDigest` (64 lower-case hex characters, which must resolve in persistence);
- `discipline` (ML, NLP or LLM);
- `modelId` and `version`;
- `runtime` (GENUINE_MODEL, DETERMINISTIC_RULES, EXTRACTIVE_FALLBACK_NOT_LLM or TEST_FIXTURE);
- `trainingDataClass` and `evidenceState`;
- `humanReview.required`, plus the review decision if present;
- `tenantId`, which must equal the snapshot tenant;
- `provenanceClass`;
- `calibrationRef`, required for a calibrated ML probability;
- `value`, which is forbidden for LLM.

Every recorded observation carries `authority: none`.
