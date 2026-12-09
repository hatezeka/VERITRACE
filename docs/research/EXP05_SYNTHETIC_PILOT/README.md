# EXP-05 missing-evidence detection — synthetic pilot (not acceptance evidence)

**What was run.** The preregistered protocol in `PREREGISTRATION.json` (SHA-256 in `PREREGISTRATION.sha256`,
committed in `9a2e2ee` before any scored run) through `product/scripts/exp05_missing_evidence.py`. Every stream
goes through the product's Engine H boundary (`veritrace_soc.missing` → `veritrace_c02.gaps`) with authenticated
epochs, authenticated heartbeats and a qualified clock. The two arms differ only in the grace policy: fixed
10 s (comparator) and the canonical adaptive window (q = 0.97 of a censored validation history, W ∈ [1 s, 60 s],
+0.5 s margin). 30 paired seeds × 2,000 items, 2 % drops, 5 % heavy-tail delays.

**Result (`RESULTS.json`, per-run traces in `TRACES.jsonl`): PASS under the preregistered rule.**

| Measure | Fixed 10 s | Adaptive |
|---|---|---|
| False-confirmation rate (mean over seeds) | 0.671 | 0.286 |
| Paired reduction (95 % bootstrap CI) | — | 0.385 (0.313 – 0.459) |
| Recall of dropped items | 1.00 | 1.00 |
| Confirmation latency median / p95 | 11.5 s / 12.5 s | 33.5 s / 41.5 s (budget 60 s) |

The adaptive window trades latency for fewer premature confirmations: confirmations of items that were only
late fall by more than half, every dropped item is still confirmed, and the latency stays inside the budget.

**Limits.** The data are synthetic and the delay model, the comparator window and the budget were chosen by us
(the CEIB corpus named by the protocol is not available here). The effect size follows from that model and says
nothing about real collectors. The run was executed by an AI session that also wrote the harness: it is not
P36 validation and not P38 independent evaluation. F05 still needs a sealed CEIB oracle for EXP-05.

**Disclosures.**
1. Design: one unscored smoke run (seed 1001) showed q = 0.99 is degenerate with 2 % censored drops (always
   W_max). q = 0.97 and seeds 2001–2030 were fixed before preregistration.
2. Run 1 (`RUN1_INVALID_*`) is invalid: the harness subtracted relative emission times from epoch confirmation
   times (latencies ≈ 1.8 × 10¹² ms), which failed the latency criterion (PRB-CL-15). The unit was corrected and
   the run repeated with the unchanged preregistration; false-confirmation and recall figures are identical in
   both runs because the defect affected only latency. `tests/test_exp05_harness.py` guards the unit.

**Later analysis (sensitivity, `../EXP05_SENSITIVITY`).** The PASS above is the outcome of this preregistered
rule and is kept unchanged. A preregistered sensitivity analysis on the same harness found that the result
depends on the 10 s comparator. A fixed 40 s window gives 0 false confirmations (against 0.286 for the adaptive
window) at almost the same latency p95 (42.5 s against 41.5 s), because the synthetic tail is bounded at 40 s.
Do not cite this pilot as evidence that adaptive grace is better in general. The requirements for the
independent evaluation are in `../EXP05_INDEPENDENT_EVALUATION_REQUIREMENTS.md`.
