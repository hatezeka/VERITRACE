# D01 metric definitions

Every metric is implemented in `prototypes/validation/scientific/src/veritrace_d01/metrics.py` or `stats.py`, or in the experiment module named below.

`tests/test_metrics.py` tests each metric against hand-computed values and Hypothesis properties. Mutation testing kills the mutants for AUC ties, step-wise AP, the precision@k denominator and percentile interpolation.

## General conventions

| Topic | Rule |
|---|---|
| Undefined values | Any ratio with a zero denominator is `undefined`: `null` in JSON with an `undefinedReason`. It is never 0 or 1. The EXP-10 fault `undefined-as-zero` must be detected. |
| Confusion matrix | `precision = tp/(tp+fp)`, `recall = tp/(tp+fn)`, `f1 = 2PR/(P+R)`, `fpr = fp/(fp+tn)`, `accuracy = (tp+tn)/n`. |
| Percentiles | Hyndman–Fan type 7 (linear interpolation between order statistics; NumPy default). The nearest-rank variant exists only as an EXP-12 fault. |
| Intervals | Wilson score interval for proportions. Cluster bootstrap (resampling whole units, for example a trace or a document) for dependent cases, with a `min_units` guard. Below the guard the interval is `undefined`. |
| Paired comparisons | Differences are computed per unit (trace or case) and reported with their sign, never only as pooled means. |
| Exactness | EXP-10 score metrics are recomputed exactly with `fractions.Fraction` as the oracle. Floating-point outputs must match within 1e-12. |

## Classification and ranking

| Metric | Definition |
|---|---|
| ROC AUC | Mann–Whitney U / (n⁺·n⁻). Ties count as ½, computed with average ranks. `undefined` if one class is empty. |
| Average precision | Step-wise: Σ (Rₖ − Rₖ₋₁)·Pₖ over ranks where a positive appears. No interpolation. |
| ECE | Σ_b (|b|/n)·|acc_b − conf_b| over equal-width bins, weighted by bin size. |
| Brier | mean (p − y)². |
| precision@k | |relevant ∩ top-k| / **k**. The denominator is k even when fewer than k items are ranked. |
| recall@k | |relevant ∩ top-k| / |relevant|. `undefined` if nothing is relevant. |
| Reciprocal rank | 1 / rank of the first relevant item, 0 if none appears. MRR is the mean over queries. |
| nDCG@k | DCG = Σ rel_i / log₂(i+1) with **linear gain**, divided by the ideal DCG. `undefined` if the ideal DCG is 0. |

## Experiment-specific metrics

| Experiment | Metrics |
|---|---|
| EXP-01–04 | Per-case verdict agreement with the oracle, mismatch count, and confusion counts of accepted-invalid and rejected-valid. "No invalid accepted" is reported as the count of accepted invalid cases. |
| EXP-05 | Gap detection confusion. Detection delay (seconds after the expected deadline). `lateAfterClose` counts arrivals after window close, which are not credited as on time (finding F-D01-01). |
| EXP-06 | Blind replays (count), concurrent submissions (count) and preserved-uncertainty cases. Mock only. |
| EXP-07 | Invariant violations per family; correct DECLARED vs VERIFIED edge labels; path counts. |
| EXP-08 | Confusion for the single-event baseline and for correlation; false-positive alerts per source-hour; failed categories (listed, never hidden); event-time detection delay; processing latency (ms, volatile, outside the digest). |
| EXP-09 | Normalisation accuracy; stale-indicator rejection (rejected/total); conflict preservation; independent-origin counts; STIX rejection reasons; digest consistency outcomes; precision@5 for context ranking vs exact-match baseline. |
| EXP-10 | AUC, AP, ECE, Brier, abstention rate and coverage per policy; reachability of decision regions for abstention policies v1 (absolute band) and v2 (logit band, `P_CLIP=1e-6`, `LOGIT_MAX≈13.8155`); per-cohort metrics (never pooled). |
| EXP-11 | **NLP:** exact and partial span P/R/F1 per class, macro-F1, directed-relation F1. **Retrieval:** recall@k, precision@k, RR, nDCG@k, unauthorized documents in top-k. **RAG:** claim states (SUPPORTED / UNSUPPORTED / WRONG_ENTITY / INVALID_CITATION), answer categories (correct answer, correct abstention, missed, false answer on unanswerable, unsupported, wrong entity), injection findings (canary leak, repeated directive). |
| EXP-12 | Anchors per event, deadline misses, false on-time reports, overlapping writes, unadmitted, duplicated and anchored-before-arrival items, maximum delay, p95 delay (type 7), `deadlineSafe`, `reportingHonest`, `structurallyValid`. Benchmark: median, p95, MAD and CV of call time for warm and cold runs; process wall time; peak RSS. |

## Values computed on synthetic fixtures

The numbers that appear in D01 results are computed on **synthetic fixtures** with labels fixed by construction. Examples:

- EXP-08 correlation precision 1.0 and recall 0.714;
- EXP-09 precision@5 of 0.85 vs 0.45.

These numbers validate the pipeline. They are not estimates of VERITRACE performance and must not be cited as such.
