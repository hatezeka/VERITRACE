# EXP-05 sensitivity analysis (descriptive, not acceptance evidence)

## What was run

The analysis follows `SENSITIVITY_PREREGISTRATION.json` (SHA-256 `61fcb0f3…`), which was committed in `3f0c169`
before any scored run. The script is `product/scripts/exp05_sensitivity.py`.

- The engine boundary, delay generator and paired seeds 2001–2030 are the same as in the synthetic pilot.
- **Environments:** drop probability {1, 2, 5 %} × heavy-tail share {2, 5, 10 %}.
- **Policies:** fixed windows of 5, 10, 20 and 40 s, and adaptive windows with q ∈ {0.90, 0.95, 0.97, 0.98}
  (W ∈ [1, 60] s, +0.5 s margin).
- **Size:** 2,160 runs in 365 s.
- **Outputs:** `SENSITIVITY_RESULTS.json` holds the cells, the reference-vs-fixed comparisons and the dominance
  check. `SENSITIVITY_TRACES.jsonl` holds the per-run measures.

## Findings

1. **The pilot's PASS depends on its choice of comparator.** In the pilot environment (2 % drops, 5 % tail),
   adaptive q = 0.97 reduces false confirmations against fixed windows of 5, 10 and 20 s. The paired intervals all
   exclude 0, for example 0.385 [0.310, 0.459] against 10 s.

   A fixed 40 s window has a false-confirmation rate of **0.000**, against **0.286** for the adaptive window, at
   almost the same latency (p95 42.5 s against 41.5 s). The adaptive policy is "not dominated" there only because
   its p95 is 1 s lower.
2. **A fixed 40 s window has zero false confirmations in all nine environments.** This is a property of the
   synthetic data, not of the policy: the heavy-tail delays are uniform on [5, 40] s, so no late item can outlast
   a window of 40 s or more. A bounded delay model therefore cannot show an advantage for adaptivity over a long
   fixed window.
3. **Adaptive q = 0.97 is dominated in 5 of 9 environments**:
   - at 1 % drops with a 2 % tail, by the 10 s window;
   - at 2 % drops with a 2 % tail, by the 40 s window;
   - at 5 % drops with every tail share, by the 40 s window.
4. **The censoring degeneracy is confirmed.** When the censored share of the validation history reaches 1 − q,
   the quantile lands on a censored sample and W = W_max = 60 s:
   - at 5 % drops, q = 0.97 hits W_max in 97–100 % of seeds;
   - its latency p95 (62.5 s) then exceeds the pilot's 60 s budget.

   q = 0.95 is already partly degenerate at 5 % drops (40–53 % of seeds).
5. **The effect of q depends strongly on the environment.** The mean false-confirmation rate of q = 0.97 ranges
   from 0.000 to 0.627 across the grid. No single q value behaves consistently.
6. **Recall is 1.00 for every policy in every cell.** The drops are never missed. The design discriminates only
   on false confirmations and latency.

## What this changes

- The pilot's PASS stays recorded unchanged as the outcome of its own preregistered rule. It should not be cited
  as evidence that adaptive grace beats fixed grace in general: under this data model, a longer fixed window does
  as well or better.
- **No grace parameter is selected from this analysis.** PD-08 stays open. The requirements this places on the
  independent evaluation (P36/P38) are in `../EXP05_INDEPENDENT_EVALUATION_REQUIREMENTS.md`.

## Limits

- The data are synthetic and the grid was chosen by the same AI session that wrote the harness.
- The analysis is descriptive. It has no verdict and no multiplicity correction; the intervals are per
  comparison.
- It is neither P36 validation nor P38 independent evaluation.
