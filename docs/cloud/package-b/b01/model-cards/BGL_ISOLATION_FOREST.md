# Model card: b01-bgl-isolation_forest (0.1.0-research)

**Status:** research reference for P29 / M18 (EXP-10 and BB-13 preparation). It is not approved for promotion (SM-12 candidate only) and does not resolve PD-06. **Redistribution:** LOCAL_ONLY. The artifact stays at `prototypes/artificial-intelligence/b01-ml/runs/BGL/bundles/ISOLATION_FOREST/` and is not tracked in Git.

| Field | Value |
|---|---|
| Algorithm and task | ISOLATION_FOREST: unsupervised novelty scoring |
| Unit of prediction | BGL 300-second time window |
| Hyper-parameters | `{"max_features": 0.5, "max_samples": 2048, "n_estimators": 300}`, seed 20261206 |
| Training data | BGL train split: 8,696 units, 285 features. Dataset digest `972b1b095a014a0a…` |
| Labels used in fit | no (unsupervised) |
| Score semantics | UNCALIBRATED_ANOMALY_SCORE (higher = more isolated; not a probability) |
| Decision threshold | 0.374800 (max F1 on validation) |
| Fit (selection run) | 0.71 s wall, 308 MiB peak process RSS |
| Manifest SHA-256 | `2bf1175f0952b3d53a22cedaa6c889fcef24536d8cc3fc73b6b8be2b3e5df233` |
| Model file SHA-256 | `62fcb915cc04dec1dab2307c4b32e29c1d830fa249eb0c4242eaaab84897052f` (9,469,013 bytes, skops 0.13.0) |
| Software | Python 3.12.3, scikit-learn 1.7.2, numpy 2.3.5 |

## Held-out test (2,166 units, 154 positives, prevalence 0.0711)

| Metric | Value |
|---|---|
| PR-AUC (95 % block-bootstrap CI) | 0.6121 (0.4815 to 0.7144) |
| ROC-AUC | 0.8786 |
| Precision / recall / F1 at threshold | 1.0000 / 0.3182 / 0.4828 |
| FPR / FNR | 0.0000 / 0.6818 |
| Balanced accuracy, macro F1 | 0.6591, 0.7287 |
| Confusion (tp, fp, fn, tn) | 49, 0, 105, 2012 |
| Engine abstention (UNCERTAIN + UNSUPPORTED) | 80.06 % of units; 142 of 154 positives |
| Novel-vector test subset PR-AUC | 0.6455 (1709 units, 147 positives) |
| Padding anomalies with 10 common events: PR-AUC | 0.6280 |
| 20 % of count features zeroed: PR-AUC | 0.5966 |

## Intended and unsupported use

- **Intended:** research comparison and integration-shape reference for the BGL profile only.
- **Unsupported:** production alerting; other log sources; any cryptographic, authenticity, completeness, CTI-reliability or risk decision; promotion without PD-06 closure and an independent BB-13 evaluation.

## Limitations

- Strong temporal drift: 68.4 % of test windows are dominated (>50 %) by event types unseen in training. Validation has 73 positives, so thresholds are noisy. Window labels are legacy alert tags.
- The Isolation Forest score is relative to the fitted training environment. It is not a probability or a risk value, and the threshold uses validation labels.
- The test split has been unsealed once. Any further use of it is a repeated evaluation, not a sealed result.
- Feature importance and context describe reliance on correlated counts, not causation.
