# B01 integration handoff (for Codex)

B01 is a standalone research reference on the local branch `research/veritrace-ml`, uncommitted. Nothing here freezes a shared interface, a production schema or a model policy. PD-06 and PD-07 remain UNRESOLVED.

Paths below are relative to `prototypes/artificial-intelligence/b01-ml/src/veritrace_b01/`.

## 1. Mapping

| B01 function | Canonical target | Status |
|---|---|---|
| `acquire.acquire`, `sources.SOURCES` | CAP-18-01 input requirements (approved dataset and provenance); DS01/DS02 verification plan | Reusable. Registering a dataset needs canonical approval. |
| `adapters.parse_hdfs`, `parse_bgl`, `templating.event_key` | M18 input "versioned feature extraction"; upstream normalized events come from P25 (M13/M14) | Research adapters only. Replace them with adapters from the approved P25 event schema. |
| `split.chronological_split`, `verify_split` | US-M18-001 (seal independent splits), M18 business rule "group and time split" | Reusable |
| `features.FeaturePipeline` (JSON) | US-M18-001 (version permitted features), ENT-FEATURE | Reusable pattern. The feature contract is prototype-only. |
| `models.*`, `calibration.PlattCalibrator`, `experiment.run`, `sealing.SealedTestSet` | US-M18-002 (train and evaluate a versioned candidate), CAP-18-01, EXP-10 | Reusable. Selections are experimental, not PD-06 closure. |
| `inference.InferenceEngine` | US-M18-003, CAP-18-02 (scoped inference, typed signals, OOD and missing-feature guard) | Reusable. Requires correction of defect D-B01-01. |
| `artifacts.save_bundle`, `load_verified` | ENT-MODEL lineage; SM-12 candidate state; SC-20 regression evidence | Reusable |
| Drift indicators (OOV share, out-of-range features, segment metrics) | US-M18-004, CAP-18-03 | Partial: signals only. There is no promotion or rollback workflow and no automatic retraining. |

Story statuses (`PENDING_DESIGN_DECISION`) and P29 (`PLANNED`) are unchanged.

## 2. Reference contracts (prototype only)

**Input** `veritrace.b01.unit.v1`:

```
{schema, profile, unit_id?, events: [{time, component, level, message, node?}], integrity_outcome?}
```

- The input is strict: unknown fields are rejected, there are at most 100,000 events, and each message is at most 4,096 characters.
- `integrity_outcome` uses the Package C vocabulary (VALID, INVALID, UNTRUSTED, MISSING, UNAVAILABLE, INDETERMINATE, NOT_APPLICABLE).

**Output** `veritrace.b01.result.v1` carries these fields:

- `state`: NORMAL, ANOMALOUS, UNCERTAIN, UNSUPPORTED, INVALID or MODEL_UNAVAILABLE
- `model_decision`, `score_semantics`, `raw_score`, `calibrated_probability` (classifiers only), `threshold`
- `uncertainty{unseen_event_share, extrapolated_features, near_threshold_band}`
- `reason_codes[]`, `feature_context[]` (descriptive, non-causal)
- `model_id`, `model_version`
- `authority: "ADVISORY_ONLY"`, `integrity_outcome` (passed through), `integrity_override: false`

**Preprocessing expectations.** The bundle's `feature_pipeline.json` is the only feature transformation. The vocabulary is fitted on training data only, and counts are order-invariant. The engine never refits.

**Artifact requirements:**

- A skops `model.skops`, `feature_pipeline.json`, `decision.json` and `manifest.json`.
- The trusted manifest SHA-256 is supplied out of band.
- The skops type allowlist is `numpy.log1p` and `numpy.dtype`.
- Any digest or type mismatch returns MODEL_UNAVAILABLE.

**Failure behavior:**

| Condition | State |
|---|---|
| Malformed input | INVALID |
| Wrong profile, or more than 50 % unseen event types | UNSUPPORTED |
| Some unseen event types, an out-of-range feature, or a score near the threshold | UNCERTAIN |
| Missing or tampered bundle | MODEL_UNAVAILABLE |

**Dependency constraints.** Python ≥ 3.12 (3.12 and 3.13 verified); numpy 2.3.5, scipy 1.16.3, scikit-learn 1.7.2 and skops 0.13.0, hash-pinned. A skops artifact is tied to the scikit-learn version that wrote it.

## 3. Separation of concerns (must be preserved)

Model prediction ≠ cryptographic integrity ≠ source authenticity ≠ evidence completeness ≠ CTI reliability ≠ operational risk.

- An ML output may appear only as a labelled model input to the M21 trust engine (Package C engine I, `evaluate_trust`) or to the separate `RiskAssessment`. It has no authority over the proof gate.
- A calibrated probability is cohort-specific. A Package C `RiskPolicy.probability_bins` mapping requires a `calibration_ref`, and B01 supplies none that is approved.
- Isolation Forest and robust-MAD scores are not probabilities.

## 4. Integration dependencies

| Phase | Dependency | Source |
|---|---|---|
| P25 SOC/SIEM | Normalized event schema and detections (M13/M14/M15) replace the Loghub adapters. P29 depends on P25. | `ENGINEERING_ROADMAP.json` |
| P26 Missing evidence | Completeness, sequence and timing signals are candidate features, and unavailable telemetry must not be treated as negative. P29 depends on P26. | Roadmap; M18 internal dependency M06/M14 |
| P13 Tenancy | Models and features are tenant-bound (M18 trust boundaries; SC-03/SC-04). B01 has no tenant dimension. | `MODULE_FUNCTIONAL_CONTRACTS.json` |
| P27 CTI | Context features from M16 (M18 internal dependency) must carry provenance and validity. B01 uses none. | M18 contract |

## 5. Open items carried forward

- **D-B01-01.** Correct the guard band and validate it on validation data before freezing.
- **EXP-10.** Preregister numeric effect and resource bounds; none exist canonically.
- **BB-13.** Requires an independent evaluator with a sealed unknown dataset.
- **SD-B01-01.** Licence scope for publishing raw data or artifacts.
- **Spent test splits.** The HDFS_v1 and BGL test splits have each been unsealed once. Any further use is a repeated evaluation.
- **OSV.** The advisory source was blocked.
