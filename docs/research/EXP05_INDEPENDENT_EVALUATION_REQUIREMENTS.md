# EXP-05: requirements for the independent evaluation (P36 / P38)

Status: requirements derived from the synthetic pilot and its sensitivity analysis. Both are
`docs/research/EXP05_SYNTHETIC_PILOT` and `docs/research/EXP05_SENSITIVITY`. Neither is acceptance evidence.
PD-08 (production grace parameters) remains **open**.

The independent evaluator should preregister each item below before scoring. Each one answers a specific
weakness found in the AI-run studies.

| # | Requirement | Weakness it answers |
|---|---|---|
| R1 | Use observed delay data (the CEIB corpus named by the protocol, or another sealed corpus of real collector delays), including the empirical upper tail. Do not use a bounded synthetic tail. | A fixed 40 s window is perfect by construction when synthetic delays stop at 40 s (sensitivity finding 2). |
| R2 | Compare the adaptive policy with a **latency-matched** fixed window: the fixed window whose latency p95 equals the adaptive policy's on the validation split. Also report at least one longer fixed window. | The pilot's 10 s comparator made the adaptive policy look better than a fixed policy of the same latency (finding 1). |
| R3 | Report the trade-off frontier (false-confirmation rate against latency p95) for both families instead of one point per family, and state dominance explicitly. | Adaptive q = 0.97 is dominated in 5 of 9 synthetic environments (finding 3). |
| R4 | Choose q and the clock margin on a separate calibration split. Report the censored share of the calibration history, and exclude or flag every q with q ≥ 1 − censored share, because these are degenerate (W = W_max). | Degeneracy at 5 % drops: latency p95 of 62.5 s exceeded the 60 s budget (finding 4). |
| R5 | Stratify the results by drop rate and tail share (or by real collector class), and prespecify how the strata are combined. | The rate for one q ranges from 0.000 to 0.627 across environments (finding 5). |
| R6 | Include loss scenarios where recall can fail: bursts, epoch changes, unauthenticated heartbeats and clock-quality loss. | Recall is 1.00 everywhere in the synthetic design, so the design cannot discriminate on recall (finding 6). |
| R7 | Have someone who did not write the harness or the product run the evaluation, against a sealed oracle (F05 EXP-05 oracle). Freeze the product commit and the harness commit by hash. | The pilot and the sensitivity analysis were run by the same AI session that wrote the harness. |
| R8 | Keep the decision rule, non-inferiority margin, latency budget and multiplicity handling in the preregistration. The outcome must not change any of them. | Matches the pilot discipline (preregistration committed before scoring). |

## Decision boundary

- An adaptive policy is recommended for production only if, on the real data, it is **not dominated** by the
  latency-matched fixed window. That holds when its false-confirmation rate is lower with a paired interval that
  excludes 0, or its latency is lower at no worse false confirmation, in the prespecified strata.
- If it is dominated, the fixed comparator is the default, and the adaptive policy stays a research option.
- Either way, the PD-08 decision is recorded by the owner. It is never derived automatically from these files.
