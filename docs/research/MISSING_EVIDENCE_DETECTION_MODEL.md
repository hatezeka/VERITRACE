# Observable missing evidence

Maintain (tenant, source, stream, epoch) identity, an authenticated contiguous high-water mark, and a sparse set of received sequence IDs above it. With authenticated epoch and monotonic contiguous semantics, receiving j proves only that unobserved indices below j are expected under that protocol. Record t_seen for each hole, state pending, then delayed-resolved if a matching record arrives, or confirmed observable gap after grace only if protocol and health evidence still support the expectation. Same key/digest is a duplicate, same key with a different digest is a conflict. A new epoch requires authenticated restart evidence. With unknown epoch or degraded telemetry, label unknown availability. Events an uninstrumented source never generated cannot be counted.

| Mechanism | Model and boundary |
|---|---|
| A Sequence | Missing intervals from sparse scoreboard. Cap pending memory and accumulate intervals, not individual IDs at scale. |
| B Temporal | Compare event and receipt interval envelopes. Judge unusual timing using source-specific distributions and clock uncertainty [O05]. |
| C Volume | Compare counts by source/season to median plus MAD or a count model. Zero baseline/low counts use exact counts and unknown-state guard. |
| D Cross-source | Compare predeclared join expectations and admissible tolerance intervals. A mismatch is a corroboration signal. |
| E Heartbeat | Expect next authenticated heartbeat receipt deadline from configuration plus bounded slack and clock uncertainty. Missing status signals telemetry health. |

Choose grace W=min(W_max,max(W_min,Q_q(delay)+clock_margin)), estimated only from historical validation by cohort with censoring recorded. Values and quantile are preregistered. A confirmed observable gap reopened by an eventual arrival is logged and counted as premature confirmation. Evaluate against injected deletions, delays, duplicates, resets and outages with paired trace seeds and independent holdout streams. Measure precision/recall at event and interval level, false-confirmation rate, undetected gaps, and time to confirmation. Include a fixed window comparator. Distinguish sequence completeness from temporal or statistical suspicion.