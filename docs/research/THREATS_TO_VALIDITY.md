# Threats to scientific validity

| Threat | Required control and disclosure |
|---|---|
| Internal confounding and leakage | Freeze pipeline and time/group split before tuning, prevent shared seeds/near duplicates, use equivalent inputs and explicit instrumentation. |
| Construct validity | Report integrity/authenticity/completeness and risk separately. Use observable gaps and adjudicated CTI relevance; distinguish claim support from truth. |
| External validity and bias | Compare multiple cohorts, provenance clusters, balanced and realistic prevalences, and a separate external corpus. Synthetic errors do not represent all threats. |
| Selection and reporting bias | Preregister all outcomes, baselines, endpoints and stopping rules. Report negatives, exclusions, missing evidence and inconclusive tests. Preserve raw run manifests. |
| Overfitting and model variance | One sealed test evaluation per frozen candidate, versioned fixed seeds and independent repetitions. Report paired confidence intervals by independent unit, multiple comparisons policy and effect sizes. |
| External service variability | Pin exact images/contracts and record version, network, timestamp, outage and retries. Analyse incomplete observations separately. Never substitute mocks in acceptance. |
| Hardware and reproducibility | Pin workload, datasets and environment; report warm/cold runs, hardware constraints, timestamps and percentile convention. Archive scripts, hashes and configuration stripped of secrets. |

No unsupported novelty, leaderboard, compliance or security guarantee belongs in the competition report.