# Model card: b01-bgl-logistic_regression (0.1.0-research)

**Status:** research reference for P29 / M18 (EXP-10 and BB-13 preparation). It is not approved for promotion (SM-12 candidate only) and does not resolve PD-06. **Redistribution:** LOCAL_ONLY. The artifact stays at `prototypes/artificial-intelligence/b01-ml/runs/BGL/bundles/LOGISTIC_REGRESSION/` and is not tracked in Git.

| Field | Value |
|---|---|
| Algorithm and task | LOGISTIC_REGRESSION: supervised binary classification |
| Unit of prediction | BGL 300-second time window |
| Hyper-parameters | `{"C": 1.0, "class_weight": "balanced"}`, seed 20261206 |
| Training data | BGL train split: 8,696 units, 285 features. Dataset digest `972b1b095a014a0a…` |
| Labels used in fit | yes |
| Score semantics | CALIBRATED_PROBABILITY (Platt on calibration split; cohort-specific) |
| Decision threshold | 0.072469 (max F1 on validation) |
| Fit (selection run) | 1.30 s wall, 407 MiB peak process RSS |
| Manifest SHA-256 | `5ad70d7485d41a1629713e232d7b1a823fab448871a6a3210c65c640bdec0bcf` |
| Model file SHA-256 | `87be6c5f9ec67c263bb48683d5267fd2655b94463658910f8a41611036fa1921` (39,738 bytes, skops 0.13.0) |
| Software | Python 3.12.3, scikit-learn 1.7.2, numpy 2.3.5 |

## Held-out test (2,166 units, 154 positives, prevalence 0.0711)

| Metric | Value |
|---|---|
| PR-AUC (95 % block-bootstrap CI) | 0.5115 (0.3893 to 0.6216) |
| ROC-AUC | 0.7096 |
| Precision / recall / F1 at threshold | 0.0824 / 0.6753 / 0.1469 |
| FPR / FNR | 0.5755 / 0.3247 |
| Balanced accuracy, macro F1 | 0.5499, 0.3663 |
| Confusion (tp, fp, fn, tn) | 104, 1158, 50, 854 |
| Brier: calibrated / uncalibrated / prevalence reference | 0.0706 / 0.5226 / 0.0662 |
| ECE (15 bins): calibrated / uncalibrated | 0.1246 / 0.5793 |
| Engine abstention (UNCERTAIN + UNSUPPORTED) | 99.45 % of units; 142 of 154 positives |
| Novel-vector test subset PR-AUC | 0.5317 (1709 units, 147 positives) |
| Padding anomalies with 10 common events: PR-AUC | 0.5323 |
| 20 % of count features zeroed: PR-AUC | 0.4820 |

## Intended and unsupported use

- **Intended:** research comparison and integration-shape reference for the BGL profile only.
- **Unsupported:** production alerting; other log sources; any cryptographic, authenticity, completeness, CTI-reliability or risk decision; promotion without PD-06 closure and an independent BB-13 evaluation.

## Limitations

- Strong temporal drift: 68.4 % of test windows are dominated (>50 %) by event types unseen in training. Validation has 73 positives, so thresholds are noisy. Window labels are legacy alert tags.
- **Known defect D-B01-01:** the frozen near-threshold band (absolute ±0.10 probability) abstains on most true anomalies when the validation threshold is close to 1. See the engineering report.
- The test split has been unsealed once. Any further use of it is a repeated evaluation, not a sealed result.
- Feature importance and context describe reliance on correlated counts, not causation.
