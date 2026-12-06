# Model card: b01-hdfs_v1-random_forest (0.1.0-research)

**Status:** research reference for P29 / M18 (EXP-10 and BB-13 preparation). It is not approved for promotion (SM-12 candidate only) and does not resolve PD-06. **Redistribution:** LOCAL_ONLY. The artifact stays at `prototypes/artificial-intelligence/b01-ml/runs/HDFS_v1/bundles/RANDOM_FOREST/` and is not tracked in Git.

| Field | Value |
|---|---|
| Algorithm and task | RANDOM_FOREST: supervised binary classification |
| Unit of prediction | HDFS block trace (all events sharing one block ID) |
| Hyper-parameters | `{"class_weight": null, "max_depth": null, "min_samples_leaf": 1, "n_estimators": 200}`, seed 20261206 |
| Training data | HDFS_v1 train split: 272,902 units, 41 features. Dataset digest `b38ec616fd408868…` |
| Labels used in fit | yes |
| Score semantics | CALIBRATED_PROBABILITY (Platt on calibration split; cohort-specific) |
| Decision threshold | 0.964623 (max F1 on validation) |
| Fit (selection run) | 7.68 s wall, 1267 MiB peak process RSS |
| Manifest SHA-256 | `f4d26f5858c9099e7ed7ec3ccb4e28ceead33965ec52b15a3bd6047e4dadadf8` |
| Model file SHA-256 | `5ae73883029358cb0a4e97d9be7693455eab4c58868b0f53cb64572f50731606` (8,780,844 bytes, skops 0.13.0) |
| Software | Python 3.12.3, scikit-learn 1.7.2, numpy 2.3.5 |

## Held-out test (86,268 units, 1,116 positives, prevalence 0.0129)

| Metric | Value |
|---|---|
| PR-AUC (95 % block-bootstrap CI) | 0.9996 (0.9991 to 0.9999) |
| ROC-AUC | 1.0000 |
| Precision / recall / F1 at threshold | 1.0000 / 0.9875 / 0.9937 |
| FPR / FNR | 0.0000 / 0.0125 |
| Balanced accuracy, macro F1 | 0.9937, 0.9968 |
| Confusion (tp, fp, fn, tn) | 1102, 0, 14, 85152 |
| Brier: calibrated / uncalibrated / prevalence reference | 0.0005 / 0.0004 / 0.0134 |
| ECE (15 bins): calibrated / uncalibrated | 0.0010 / 0.0012 |
| Engine abstention (UNCERTAIN + UNSUPPORTED) | 1.29 % of units; 1105 of 1116 positives |
| Novel-vector test subset PR-AUC | 0.9957 (4826 units, 292 positives) |
| Padding anomalies with 10 common events: PR-AUC | 0.9997 |
| 20 % of count features zeroed: PR-AUC | 0.9471 |

## Intended and unsupported use

- **Intended:** research comparison and integration-shape reference for the HDFS_v1 profile only.
- **Unsupported:** production alerting; other log sources; any cryptographic, authenticity, completeness, CTI-reliability or risk decision; promotion without PD-06 closure and an independent BB-13 evaluation.

## Limitations

- 94.4 % of test count vectors are identical to a training vector; only 597 distinct vectors exist in the whole dataset. Labels come from handcrafted rules over the same log content. Long-lived blocks (178,702) were purged at split boundaries, so validation and calibration under-represent them.
- **Known defect D-B01-01:** the frozen near-threshold band (absolute ±0.10 probability) abstains on most true anomalies when the validation threshold is close to 1. See the engineering report.
- The test split has been unsealed once. Any further use of it is a repeated evaluation, not a sealed result.
- Feature importance and context describe reliance on correlated counts, not causation.
