# Model card: b01-bgl-random_forest (0.1.0-research)

**Status:** research reference for P29 / M18 (EXP-10 and BB-13 preparation). It is not approved for promotion (SM-12 candidate only) and does not resolve PD-06. **Redistribution:** LOCAL_ONLY. The artifact stays at `prototypes/artificial-intelligence/b01-ml/runs/BGL/bundles/RANDOM_FOREST/` and is not tracked in Git.

| Field | Value |
|---|---|
| Algorithm and task | RANDOM_FOREST: supervised binary classification |
| Unit of prediction | BGL 300-second time window |
| Hyper-parameters | `{"class_weight": null, "max_depth": null, "min_samples_leaf": 1, "n_estimators": 200}`, seed 20261206 |
| Training data | BGL train split: 8,696 units, 285 features. Dataset digest `972b1b095a014a0a…` |
| Labels used in fit | yes |
| Score semantics | CALIBRATED_PROBABILITY (Platt on calibration split; cohort-specific) |
| Decision threshold | 0.233687 (max F1 on validation) |
| Fit (selection run) | 0.85 s wall, 407 MiB peak process RSS |
| Manifest SHA-256 | `a0aac5d2aa83775e59de8003ab909f2de03b70998b896d0177c4bc21d82a6244` |
| Model file SHA-256 | `f0f3c7e795f220ba88fcd168e0c410b553ff6b46cb11b8abc66f31981dea2918` (11,646,792 bytes, skops 0.13.0) |
| Software | Python 3.12.3, scikit-learn 1.7.2, numpy 2.3.5 |

## Held-out test (2,166 units, 154 positives, prevalence 0.0711)

| Metric | Value |
|---|---|
| PR-AUC (95 % block-bootstrap CI) | 0.5406 (0.4177 to 0.6582) |
| ROC-AUC | 0.8711 |
| Precision / recall / F1 at threshold | 0.4429 / 0.6039 / 0.5110 |
| FPR / FNR | 0.0582 / 0.3961 |
| Balanced accuracy, macro F1 | 0.7729, 0.7331 |
| Confusion (tp, fp, fn, tn) | 93, 117, 61, 1895 |
| Brier: calibrated / uncalibrated / prevalence reference | 0.0472 / 0.0653 / 0.0662 |
| ECE (15 bins): calibrated / uncalibrated | 0.0563 / 0.1123 |
| Engine abstention (UNCERTAIN + UNSUPPORTED) | 80.06 % of units; 142 of 154 positives |
| Novel-vector test subset PR-AUC | 0.6405 (1709 units, 147 positives) |
| Padding anomalies with 10 common events: PR-AUC | 0.4751 |
| 20 % of count features zeroed: PR-AUC | 0.4840 |

## Intended and unsupported use

- **Intended:** research comparison and integration-shape reference for the BGL profile only.
- **Unsupported:** production alerting; other log sources; any cryptographic, authenticity, completeness, CTI-reliability or risk decision; promotion without PD-06 closure and an independent BB-13 evaluation.

## Limitations

- Strong temporal drift: 68.4 % of test windows are dominated (>50 %) by event types unseen in training. Validation has 73 positives, so thresholds are noisy. Window labels are legacy alert tags.
- **Known defect D-B01-01:** the frozen near-threshold band (absolute ±0.10 probability) abstains on most true anomalies when the validation threshold is close to 1. See the engineering report.
- The test split has been unsealed once. Any further use of it is a repeated evaluation, not a sealed result.
- Feature importance and context describe reliance on correlated counts, not causation.
