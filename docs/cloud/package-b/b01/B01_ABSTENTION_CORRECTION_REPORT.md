# B01 abstention correction report (D-B01-01)

**Directive:** CLAUDE.B01.PUBLICATION_AND_CORRECTION
**Date:** 2026-12-06
**Base commit:** `9d08bc4af1c308ab8e22249650711b92234db0c2` (original B01 snapshot, unchanged)

**Status labels:**
- `IMPLEMENTATION_CORRECTED`
- `VALIDATION_REGRESSION_PASSED`
- `INDEPENDENT_EVALUATION_PENDING`

**Acceptance:** B01-16 stays **PARTIAL**. B01-26 stays **PARTIAL**. PD-06 and PD-07 stay **UNRESOLVED**.

**Scope.** This is prototype research only. There is no production integration and no formal phase completion. No production threshold was frozen.

**Machine-readable results:** `B01_VALIDATION_CORRECTION_RESULTS.json`.

The original evidence is unchanged:
- `CLAUDE.B01_ENGINEERING_REPORT.md`
- `B01_RESULTS.json`
- `B01_BENCHMARK_RESULTS.json`
- `B01_DATASET_QUALIFICATION.json`
- `manifests/`
- `model-cards/`

The held-out results in those files remain the record of the frozen v1 system. This correction does not replace them.

## 1. Root cause

Policy `b01-abstention-v1` set a unit to UNCERTAIN when |p − t| < 0.10. Here p is the calibrated probability and t is the validation-F1 threshold, and the band is a fixed width in probability units. Because p ∈ [0, 1], this rule has two failure modes:

| Condition | Effect | Affected bundles |
|---|---|---|
| t + 0.10 > 1 | ANOMALOUS is **unreachable**. Every unit with p ≥ t becomes UNCERTAIN. | HDFS_v1 LR (t = 0.9661), HDFS_v1 RF (t = 0.9646) |
| t − 0.10 < 0 | NORMAL is **unreachable**. Every unit with p < t becomes UNCERTAIN. | **BGL LR (t = 0.0725)**. This instance was newly identified here; the original report did not name it. |

The rule conflated the decision threshold with the uncertainty margin in a bounded, asymmetric domain.

There is also a contributing factor. `best_f1_threshold` returns the highest of the tied maximum-F1 thresholds. The HDFS validation data are nearly separable, so this places t close to 1. The selector itself is not changed, because the threshold is part of the frozen evidence.

The original report already noted that the defect was detectable on validation data before the freeze, through `10_validation_guard_diagnostic.json`. The analytic reachability check (`v1_regions_reachable`) now reproduces it without any data. It is recorded per bundle in the results JSON.

The Isolation Forest (IF) bundles are not affected. Their band is defined in score units relative to the validation score spread, so both regions are reachable.

## 2. Correction: policy `b01-abstention-v2`

The code is in `src/veritrace_b01/policy.py`. It is wired into `InferenceEngine.load(..., policy_path=..., expected_policy_sha256=...)`.

### What stays the same

- **Threshold:** unchanged. It is the frozen v1 value.
- **Frozen inputs:** model weights, the feature pipeline and the Platt calibrator are reused from the hash-verified bundles. Nothing was retrained.
- **Guards:**
  - Unsupported profile, or more than 50 % unseen event types → `UNSUPPORTED`.
  - Any unseen event type, or an out-of-range feature → `UNCERTAIN`.
  - Malformed input → `INVALID`.
  - Missing, tampered or unbound bundle or policy → `MODEL_UNAVAILABLE`.
  - ML output never overrides an integrity or cryptographic outcome.
- **UNCERTAIN units:** these keep `model_decision` for transparency. Their state is **never** converted to NORMAL or ANOMALOUS.

### What changes: the margin is separate from the threshold

The margin is measured in a domain where both regions are always non-empty:

| Model | Margin space | UNCERTAIN iff |
|---|---|---|
| Calibrated LR and RF | log-odds | \|logit(p) − logit(t)\| < δ (logit clipped at 1e-6, so \|logit\| ≤ 13.8155) |
| Isolation Forest | raw score | \|s − t\| < δ |

The constructor rejects any δ that would make a region unreachable.

### Preregistered selection rule (validation split only)

- **Grids:**
  - Log-odds: δ ∈ {0, 0.1, 0.25, 0.5, 0.75, 1, 1.5, 2, 2.5, 3, 4}.
  - Isolation Forest: δ ∈ {0, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1} × (p95 − p5 of the validation scores).
- **Rule:** choose the **largest** δ that meets both conditions:
  - Margin-induced abstention is ≤ 5 % **for each class** separately. This means abstention cannot be concentrated on anomalies.
  - Both regions are reachable.

The full selection table is stored in each result entry (`selectionTable`).

### Identity

Each policy is a separate JSON document with its own schema: `veritrace.b01.abstention-policy.v2` and version `b01-abstention-v2`. It is bound to one bundle manifest SHA-256 and loaded only against a trusted digest. The six policies are in `policies/`:

| Policy file | δ | SHA-256 |
|---|---|---|
| HDFS_v1_LOGISTIC_REGRESSION | logit 3.0 | `4856902b75a7e48f7319b55c6d6e76a64229e71dcd1cebdeb8e8f6c7288b8631` |
| HDFS_v1_RANDOM_FOREST | logit 4.0 (grid maximum) | `875beca69d926dc63246e187b859c0337f0c2a80c4bcc1acad3ada5855152096` |
| HDFS_v1_ISOLATION_FOREST | score 0.01353 | `13f74f443baa36300143390ae29ba58631289c260e96ac8fdc83c56a4a6a6d5a` |
| BGL_LOGISTIC_REGRESSION | logit 1.0 | `b042452da09348f2f4f67dc6be7864c170f75396fae7c5667e6cd9e8834b2dba` |
| BGL_RANDOM_FOREST | logit 0.75 | `4302c758ae08c4e89e10984ee643cab27bc32bac1dcb9ad9b4c651311646a416` |
| BGL_ISOLATION_FOREST | score 0.003889 | `7079b955d73d0411dc88788f51476ec3e146407e74aeb2f81118223f0d526e91` |

### Compatibility

`policy_path=None` keeps the **original v1 rule** as the default. As a result, the frozen v1 system can still be reproduced exactly.

Every output now carries `policy_version`, and v2 outputs also carry `policy_id`.

**Engine fix.** `artifact_manifest_sha256` was previously always `null` in engine outputs. It now reports the trusted manifest digest. This is an output-field fix only and does not change any decision.

## 3. Data roles (scientific isolation)

| Split | Role in this correction |
|---|---|
| train | not used (weights are frozen) |
| validation | reproduce D-B01-01 and **select** δ |
| calibration | Platt fit in the original run; here **reporting only** (not used for selection). It is a secondary, **non-independent** check, because the calibrator was fitted on it. |
| test | **not loaded.** It was unsealed once in the original run; it is not re-evaluated and not used for tuning. |

`correct.py` checks that the validation and calibration unit-ID set hashes equal those in the original `01_split.json`.

No new "sealed" split was created from records that had already been used.

**Validation figures are optimistic**, because the same split selected δ. **They are not independent evidence.**

## 4. Results, v1 → v2 (validation, then calibration)

**Definitions.** Denominators are all units of the class. Abstained and UNSUPPORTED anomalies count as missed in the end-to-end figures.

- **NR (not-decided rate):** UNCERTAIN + UNSUPPORTED within the class.
- **Selective risk:** errors among decided units.
- **Decided precision:** precision among decided units.
- **E2E recall / E2E FPR:** end-to-end recall and false-positive rate.

| Data | Model | Split | Coverage | NORMAL/ANOMALOUS counts | Anomaly NR | Normal NR | Selective risk | Decided precision | E2E recall | E2E FPR |
|---|---|---|---|---|---|---|---|---|---|---|
| HDFS_v1 | LR | val | 0.942 → 0.993 | 14146/0 → 14146/772 | 1.000 → 0.028 | 0.006 → 0.006 | 0.000 → 0.000 | — → 1.000 | **0.000 → 0.972** | 0 → 0 |
| HDFS_v1 | LR | cal | 0.976 → 0.999 | 21628/0 → 21627/511 | 0.996 → 0.057 | 0.000 → 0.000 | 0.000 → 0.000 | — → 1.000 | **0.000 → 0.939** | 0 → 0 |
| HDFS_v1 | RF | val | 0.947 → 0.994 | 14223/0 → 14146/787 | 0.996 → 0.009 | 0.000 → 0.006 | 0.000 → 0.000 | — → 1.000 | **0.000 → 0.991** | 0 → 0 |
| HDFS_v1 | RF | cal | 0.976 → 0.999 | 21627/0 → 21627/513 | 0.998 → 0.055 | 0.000 → 0.000 | 0.000 → 0.000 | — → 1.000 | **0.000 → 0.943** | 0 → 0 |
| HDFS_v1 | IF | val | 0.999 → 0.999 | 14291/713 → 14291/712 | 0.019 → 0.019 | 0.000 → 0.000 | 0.005 → 0.004 | 0.914 → 0.914 | 0.897 → 0.897 | 0.000 → 0.000 |
| HDFS_v1 | IF | cal | 1.000 → 1.000 | 21700/467 → 21700/467 | 0.006 → 0.006 | 0.000 → 0.000 | 0.003 → 0.003 | 0.863 → 0.863 | 0.858 → 0.858 | 0.000 → 0.000 |
| BGL | LR | val | **0.023 → 0.927** | 0/51 → 1964/51 | 0.301 → 0.301 | **1.000 → 0.065** | 0.000 → 0.000 | 1.000 → 1.000 | 0.699 → 0.699 | 0 → 0 |
| BGL | LR | cal | **0.020 → 0.692** | 0/29 → 968/29 | 0.659 → 0.659 | **1.000 → 0.286** | 0.000 → 0.000 | 1.000 → 1.000 | 0.341 → 0.341 | 0 → 0 |
| BGL | RF | val | 0.928 → 0.927 | 1962/54 → 1962/53 | 0.274 → 0.288 | 0.065 → 0.065 | 0.000 → 0.000 | 1.000 → 1.000 | 0.726 → **0.712** | 0 → 0 |
| BGL | RF | cal | 0.692 → 0.692 | 968/29 → 968/29 | 0.659 → 0.659 | 0.286 → 0.286 | 0.000 → 0.000 | 1.000 → 1.000 | 0.341 → 0.341 | 0 → 0 |
| BGL | IF | val | 0.927 → 0.924 | 1973/42 → 1969/39 | 0.274 → 0.301 | 0.066 → 0.068 | 0.014 → 0.014 | 0.623 → 0.608 | 0.452 → **0.425** | 0.004 → 0.004 |
| BGL | IF | cal | 0.692 → 0.692 | 972/25 → 972/25 | 0.659 → 0.659 | 0.286 → 0.286 | 0.014 → 0.014 | 0.690 → 0.690 | 0.235 → 0.235 | 0.004 → 0.004 |

The UNSUPPORTED rate does not depend on the policy:
- HDFS: 0.000.
- BGL: 0.034 on validation and 0.203 on calibration.

The JSON also contains:
- class-conditional abstention and unsupported rates;
- decided recall and end-to-end FNR;
- confusion counts;
- risk-coverage curves (log-odds δ from 0 to 6 in steps of 0.25; Isolation Forest δ up to 0.3 × spread).

The vectorised curve was checked against the engine's own v2 states at the selected δ, and they agree.

**Calibration metrics** are unchanged by the policy, because the model and calibrator are the same:

| Split | Model | Brier | ECE (15 bins) |
|---|---|---|---|
| HDFS validation | LR | 0.005 | 0.005 |
| HDFS validation | RF | 0.002 | 0.003 |
| BGL validation | LR | 0.007 | 0.011 |
| BGL validation | RF | 0.005 | 0.011 |
| BGL calibration | LR | 0.025 | 0.014 |
| BGL calibration | RF | 0.025 | 0.011 |

## 5. Trade-offs and limitations

- **HDFS LR and RF.** Both regions are now reachable. Anomalies become decidable, and no decided normal unit turns into a false positive on either split.
  - The RF margin was selected at the **grid maximum** (δ = 4.0). A wider grid might choose a larger δ. The grid was fixed before selection and was not extended afterwards.
  - On RF validation, 77 normal units moved from NORMAL to UNCERTAIN (normal NR 0.000 → 0.006). This is the cost of the margin, and it stays within budget.
- **BGL LR.** NORMAL is reachable again: validation coverage rose from 0.023 to 0.927. Anomaly recall is unchanged, because the defect blocked NORMAL, not ANOMALOUS. On the calibration split, coverage of about 0.69 is driven by the **drift guard** (UNSUPPORTED or unseen types), not by the margin.
- **BGL RF and IF.** These bundles were not defective under v1. The v2 margin gives a small, disclosed **loss** of end-to-end recall on validation: RF from 0.726 to 0.712 (1 anomaly) and IF from 0.452 to 0.425 (2 anomalies). This happens because the v2 band is wider than v1 there: for IF it is 0.00389 vs 0.00097 score units; for RF (t = 0.234) the log-odds band ±0.75 extends above the v1 ±0.10 probability band. Calibration-split results for these bundles are unchanged.
- **Calibration split.** The calibration-split figures are lower for HDFS LR and RF (recall 0.939 and 0.943) than on validation. This is consistent with validation optimism.
- **What the evidence covers.** All figures are validation or calibration evidence on **already-used** records. They show that the defect is corrected and that the regression passes. They do **not** establish held-out performance of v2. **Independent evaluation is pending** (see `B01_EXP10_PROPOSED_EVALUATION_PROTOCOL.md`).
- **Status of v2.** v2 is a prototype policy. It is **not** a production threshold, and it does not resolve PD-06.

## 6. Regression tests

`tests/test_abstention_v2.py` adds 19 tests. The original 93 tests are unchanged and no assertion was weakened.

The new tests cover:
- **v1 defect reproduction.** A helper predicate `high_threshold_anomalies_are_decided` is **False for v1** and **True for v2**, so the suite detects the defect.
- **BGL-style low threshold.** NORMAL is unreachable under v1 and reachable under v2.
- **Edge cases:** probability boundaries 0 and 1, and a high-confidence normal unit.
- **Genuine near-threshold uncertainty.** These units stay UNCERTAIN and keep `model_decision`.
- **A Hypothesis property.** Both regions stay reachable for any valid t and δ.
- **Policy identity, validation and binding**, and score-space policies.
- **Guard preservation.** UNSUPPORTED, INVALID and the integrity passthrough are unchanged under v2.
- **Policy integrity failures.** An untrusted, tampered, mismatched or unbound policy gives `MODEL_UNAVAILABLE` (4 parameterised cases).
- **v1 remains the default.**
- **Known-answer tests** for `select_margin` and `selective_report`. These include a denominator mutation check (abstained anomalies stay in the end-to-end denominator) and a property test against an independent oracle.

| Python | Collected | Passed | Coverage (statements / branches) |
|---|---|---|---|
| 3.12 | 112 (93 + 19) | 112 | 95.49 % / 89.68 % |
| 3.13 | 112 (93 + 19) | 112 | not measured |

`correct.py` is excluded from coverage like the other data-dependent CLI drivers. It needs the licensed datasets.

## 7. Clarifications of the original report (no results changed)

- **Robust-deviation ranking score vs threshold rule.** These are two different uses of one statistic:
  - The ROBUST_MAD baseline's **ranking score** (maximum robust z over count features) is what the PR-AUC comparisons use. HDFS 0.9128 and BGL 0.3301 are valid ranking results.
  - Its **predeclared fixed-threshold rule** (z ≥ 3.5) is a separate decision rule and is a **negative result**: it flags every HDFS unit and 93 % of BGL windows.
  - The per-unit "robust-deviation context" in engine output is descriptive and non-causal. It is not a decision.
- **BGL window reconciliation.**
  - 14,494 non-empty 300 s windows = 14,475 windows in the four partitions (8,696 + 2,173 + 1,440 + 2,166) + **19 removed by the 1 h embargo**.
  - **0 were purged** (`01_split.json`: `purged: 0`, `embargoed: 19`, `embargoSeconds: 3600`).
  - For HDFS, the 178,702 removed units were purged, with no embargo.

## 8. Findings preserved without change

- **HDFS pattern space.**
  - There are 597 distinct count vectors in total, and 94.4 % of test vectors also occur in training.
  - On the unseen-pattern subset (4,826 blocks, 292 positives), PR-AUC is RF 0.9957, LR 0.9889, ROBUST_MAD 0.8670 and IF 0.1825.
- **BGL event-type drift.** The share of windows dominated by unseen types rises from 3.4 % (validation) to 20.3 % (calibration) to 68.4 % (test).
- **LR robustness failures.** PR-AUC drops to 0.050 when 20 % of features are zeroed, and to 0.015 when anomalies are padded.
- **ROBUST_MAD.** The negative result of its fixed-threshold rule is preserved.
- **RF vs LR.** The comparison remains **inconclusive**.
- **Other records:**
  - SD-B01-01: the narrower licence interpretation stays applied.
  - D-B01-01 remains on record as the defect of the frozen v1 system. The v1 held-out abstention figures stay as published.

## 9. Dependency security (B01-26 stays PARTIAL)

- **PyPI.** pip-audit against PyPI advisories found **PYSEC-2026-1845** in pytest 8.4.2 (dev-only). It was remediated by pinning **pytest 9.0.3** in `requirements-dev.lock`. The re-audit reported no known vulnerabilities.
- **OSV.** OSV was blocked by network policy. It was **not retried** in this correction, and the network was not widened.
- **Interpretation.** No advisory found is not proof of security.

Reproducible full audit, for a reviewer such as Codex with OSV access:

```bash
cd prototypes/artificial-intelligence/b01-ml
python3.12 -m venv .venv-audit && . .venv-audit/bin/activate
python -m pip install --require-hashes -r requirements-dev.lock
python -m pip install pip-audit
pip-audit -r requirements.lock -r requirements-dev.lock --require-hashes --disable-pip --vulnerability-service pypi
pip-audit -r requirements.lock -r requirements-dev.lock --require-hashes --disable-pip --vulnerability-service osv
```

Record the advisory database date, the pip-audit version and the full output. B01-26 can move to PASS only after both services report clean, or after every finding is remediated or dispositioned.

## 10. Reproduce the correction

```bash
cd prototypes/artificial-intelligence/b01-ml
python -m veritrace_b01.correct --dataset HDFS_v1
python -m veritrace_b01.correct --dataset BGL
```

The commands need the original verified bundles and `runs/<dataset>/FREEZE_RECORD.json` and `01_split.json`, which are reconstructed by `python -m veritrace_b01.reproduce --dataset <dataset>` from the licensed Zenodo archives.

Each run writes:
- `runs/<dataset>/11_abstention_correction.json`
- `runs/policies/<dataset>_<kind>.policy.json`

The policies are deterministic given identical frozen scores.
