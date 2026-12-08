# F02 EXP-10 protocol: ML pipeline qualification on a synthetic workload

**Recorded before execution (2026-12-08). This run is pipeline qualification, not real-data validation.**

## Why synthetic

The B01 real-data sources (Loghub HDFS_v1 and BGL) cannot be re-acquired in this workspace. The shell has no package or dataset network, and the B01 test splits have already been unsealed once. No real-data claim is made. The B01 historical results stay authoritative for real-data behaviour and are not re-run or overwritten.

## Hypotheses (software qualification)

- **H1 parity.** The F02 JSON artifact reproduces scikit-learn scores exactly (max |Δ| ≤ 1e-12) for all three model families on the sealed test split.
- **H2 guards.** All 9 unknown-input cases (U1 to U9) reach their constructed guard state for all three models.
- **H3 drift visibility.** Under template drift (condition D), coverage on the chronological test split is lower than without drift (condition N). Unseen-template units are returned UNCERTAIN or UNSUPPORTED, never silently decided.
- **H4 baseline comparison.** Each learned model's test F1 is reported next to two transparent baselines: B01 PriorBaseline (always NORMAL) and RobustMadBaseline with the predeclared threshold 3.5. No direction is presumed.

## Design

- **Generator.** `veritrace_ai.ml.synthetic.generate`, version f02-synth-hdfs/1: 6,000 units, prevalence 0.06, label noise 0.01.
- **Seeds.** Condition D uses seed 31337 with drift after 0.85 on 30 % of nodes. Condition N uses seed 31338 with no drift (drift_after = 1.0).
- **Development seed excluded.** Seed 20261208 was used during development smoke tests and is excluded from reporting.
- **Split.** `veritrace_b01.split.chronological_split`, 0.60 / 0.15 / 0.10 / 0.15, with the duplicate-replay guard.
- **Models.** `train.DEFAULT_PARAMS` with no search: IF (100 trees, 256 samples), LR (C = 1, balanced), RF (200 trees, depth 12, min leaf 5, balanced_subsample).
- **Selection.**
  - Platt calibration on the calibration split.
  - Threshold set to max F1 on validation.
  - b01-abstention-v2 margin selected on validation.
  - The test split is opened once per condition, after all bundles are written.

## Metrics

On the test split, for each model:

- Decided-only and end-to-end precision, recall and F1.
- FPR and FNR, plus the confusion matrix.
- Coverage, abstention and unsupported rates (`veritrace_b01.selective.selective_report`).
- ROC-AUC and PR-AUC.
- For calibrated models: Brier score and ECE.
- Per-unit inference latency p50, p95 and p99 (single-unit calls).
- Batch throughput.
- Peak traced memory.
- JSON-versus-scikit-learn parity.

## Threats to validity

- The data is synthetic, written by the same engineer who built the guards.
- Anomaly families are designed, not observed.
- The label-noise ceiling is known by construction.
- There is a single run per condition, with no confidence intervals.
- Laboratory hardware: 2 vCPU, 7 GiB.
