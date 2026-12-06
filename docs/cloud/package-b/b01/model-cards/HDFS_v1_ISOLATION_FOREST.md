# Model card: b01-hdfs_v1-isolation_forest (0.1.0-research)

**Status:** research reference for P29 / M18 (EXP-10 and BB-13 preparation). It is not approved for promotion (SM-12 candidate only) and does not resolve PD-06. **Redistribution:** LOCAL_ONLY. The artifact stays at `prototypes/artificial-intelligence/b01-ml/runs/HDFS_v1/bundles/ISOLATION_FOREST/` and is not tracked in Git.

| Field | Value |
|---|---|
| Algorithm and task | ISOLATION_FOREST: unsupervised novelty scoring |
| Unit of prediction | HDFS block trace (all events sharing one block ID) |
| Hyper-parameters | `{"max_features": 1.0, "max_samples": 256, "n_estimators": 100}`, seed 20261206 |
| Training data | HDFS_v1 train split: 272,902 units, 41 features. Dataset digest `b38ec616fd408868…` |
| Labels used in fit | no (unsupervised) |
| Score semantics | UNCALIBRATED_ANOMALY_SCORE (higher = more isolated; not a probability) |
| Decision threshold | 0.733900 (max F1 on validation) |
| Fit (selection run) | 0.35 s wall, 625 MiB peak process RSS |
| Manifest SHA-256 | `346dc8c9e708da87fb20ac77a8bde431a634f4bcc691dac1dd998038a0f69a65` |
| Model file SHA-256 | `c8f3267c9e5b5bace2172db7fb1841ebd28a254de68c6ac6155f2191bfc542df` (2,915,450 bytes, skops 0.13.0) |
| Software | Python 3.12.3, scikit-learn 1.7.2, numpy 2.3.5 |

## Held-out test (86,268 units, 1,116 positives, prevalence 0.0129)

| Metric | Value |
|---|---|
| PR-AUC (95 % block-bootstrap CI) | 0.7859 (0.7375 to 0.8323) |
| ROC-AUC | 0.9337 |
| Precision / recall / F1 at threshold | 0.9987 / 0.7142 / 0.8328 |
| FPR / FNR | 0.0000 / 0.2858 |
| Balanced accuracy, macro F1 | 0.8571, 0.9155 |
| Confusion (tp, fp, fn, tn) | 797, 1, 319, 85151 |
| Engine abstention (UNCERTAIN + UNSUPPORTED) | 0.03 % of units; 26 of 1116 positives |
| Novel-vector test subset PR-AUC | 0.1825 (4826 units, 292 positives) |
| Padding anomalies with 10 common events: PR-AUC | 0.8056 |
| 20 % of count features zeroed: PR-AUC | 0.7603 |

## Intended and unsupported use

- **Intended:** research comparison and integration-shape reference for the HDFS_v1 profile only.
- **Unsupported:** production alerting; other log sources; any cryptographic, authenticity, completeness, CTI-reliability or risk decision; promotion without PD-06 closure and an independent BB-13 evaluation.

## Limitations

- 94.4 % of test count vectors are identical to a training vector; only 597 distinct vectors exist in the whole dataset. Labels come from handcrafted rules over the same log content. Long-lived blocks (178,702) were purged at split boundaries, so validation and calibration under-represent them.
- The Isolation Forest score is relative to the fitted training environment. It is not a probability or a risk value, and the threshold uses validation labels.
- The test split has been unsealed once. Any further use of it is a repeated evaluation, not a sealed result.
- Feature importance and context describe reliance on correlated counts, not causation.
