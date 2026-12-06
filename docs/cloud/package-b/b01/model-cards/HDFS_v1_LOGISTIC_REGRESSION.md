# Model card: b01-hdfs_v1-logistic_regression (0.1.0-research)

**Status:** research reference for P29 / M18 (EXP-10 and BB-13 preparation). It is not approved for promotion (SM-12 candidate only) and does not resolve PD-06. **Redistribution:** LOCAL_ONLY. The artifact stays at `prototypes/artificial-intelligence/b01-ml/runs/HDFS_v1/bundles/LOGISTIC_REGRESSION/` and is not tracked in Git.

| Field | Value |
|---|---|
| Algorithm and task | LOGISTIC_REGRESSION: supervised binary classification |
| Unit of prediction | HDFS block trace (all events sharing one block ID) |
| Hyper-parameters | `{"C": 10.0, "class_weight": "balanced"}`, seed 20261206 |
| Training data | HDFS_v1 train split: 272,902 units, 41 features. Dataset digest `b38ec616fd408868…` |
| Labels used in fit | yes |
| Score semantics | CALIBRATED_PROBABILITY (Platt on calibration split; cohort-specific) |
| Decision threshold | 0.966108 (max F1 on validation) |
| Fit (selection run) | 1.48 s wall, 1222 MiB peak process RSS |
| Manifest SHA-256 | `03d2f35067d13036c0de6477f5623239978db2774adaeb758b58daec6268ff8e` |
| Model file SHA-256 | `16879c77aea0c8962c8351fe45de8ef120c409993e8f27af30bf9d8a9c1406e2` (31,907 bytes, skops 0.13.0) |
| Software | Python 3.12.3, scikit-learn 1.7.2, numpy 2.3.5 |

## Held-out test (86,268 units, 1,116 positives, prevalence 0.0129)

| Metric | Value |
|---|---|
| PR-AUC (95 % block-bootstrap CI) | 0.9990 (0.9980 to 0.9997) |
| ROC-AUC | 1.0000 |
| Precision / recall / F1 at threshold | 1.0000 / 0.9884 / 0.9941 |
| FPR / FNR | 0.0000 / 0.0116 |
| Balanced accuracy, macro F1 | 0.9942, 0.9970 |
| Confusion (tp, fp, fn, tn) | 1103, 0, 13, 85152 |
| Brier: calibrated / uncalibrated / prevalence reference | 0.0015 / 0.0018 / 0.0134 |
| ECE (15 bins): calibrated / uncalibrated | 0.0017 / 0.0021 |
| Engine abstention (UNCERTAIN + UNSUPPORTED) | 1.45 % of units; 1108 of 1116 positives |
| Novel-vector test subset PR-AUC | 0.9889 (4826 units, 292 positives) |
| Padding anomalies with 10 common events: PR-AUC | 0.0147 |
| 20 % of count features zeroed: PR-AUC | 0.0497 |

## Intended and unsupported use

- **Intended:** research comparison and integration-shape reference for the HDFS_v1 profile only.
- **Unsupported:** production alerting; other log sources; any cryptographic, authenticity, completeness, CTI-reliability or risk decision; promotion without PD-06 closure and an independent BB-13 evaluation.

## Limitations

- 94.4 % of test count vectors are identical to a training vector; only 597 distinct vectors exist in the whole dataset. Labels come from handcrafted rules over the same log content. Long-lived blocks (178,702) were purged at split boundaries, so validation and calibration under-represent them.
- **Known defect D-B01-01:** the frozen near-threshold band (absolute ±0.10 probability) abstains on most true anomalies when the validation threshold is close to 1. See the engineering report.
- The test split has been unsealed once. Any further use of it is a repeated evaluation, not a sealed result.
- Feature importance and context describe reliance on correlated counts, not causation.
