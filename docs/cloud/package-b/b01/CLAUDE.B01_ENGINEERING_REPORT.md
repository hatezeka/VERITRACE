# CLAUDE.B01 engineering report: Machine Learning research reference

**Branch:** `research/veritrace-ml` (local only; nothing committed or pushed).
**Baseline:** `28968c9e35f5a7b7231825e94e3bf8bea0950558`.
**Date:** 2026-12-06.
**Status:** preliminary research reference. No formal completion of P29, EXP-10, BB-13 or any gate. PD-06 and PD-07 remain **UNRESOLVED**.

Each statement below is labelled **design** (specified), **implementation** (code present and unit-tested on synthetic fixtures) or **verified** (executed on real data in this session, with recorded evidence in `B01_RESULTS.json` / `B01_BENCHMARK_RESULTS.json`).

## 1. Canonical mapping (read before implementation)

| Item | Canonical source | B01 use |
|---|---|---|
| P29 Machine Learning: "Calibrated baselines and sealed evaluation"; depends on P25 and P26 | `ENGINEERING_ROADMAP.json` | P25 and P26 are PLANNED, so B01 is a standalone research slice, not the P29 phase. |
| M18 contract: group/time split, no leakage, transparent baseline, unknown-input and drift guard, typed scores, no proof authority | `MODULE_FUNCTIONAL_CONTRACTS.json` | Implemented as described in §3–§6. |
| CAP-18-01/02/03; US-M18-001…004 (`PENDING_DESIGN_DECISION`, PD-06) | capability and story registers, `STORY_PHASE_ALLOCATION.csv` | Mapped in the handoff. No story status was changed. |
| EXP-10: PR-AUC, Brier, latency; robust-count and logistic baselines; freeze before sealed holdout; paired intervals by independent group | `SCIENTIFIC_EXPERIMENT_CATALOG.json`, `SCIENTIFIC_EXPERIMENTS.md` | Executed in preliminary form. EXP-10 status remains NOT_EXECUTED (P29/P36/P38). |
| BB-13: an independent evaluator seals an unknown dataset | `BLACK_BOX_SCENARIO_CATALOG.json` | Not executed: it needs an independent evaluator. B01 provides the interface and state vocabulary. |
| SC-09 (input validation), SC-20 (security regression) | `SECURITY_CONTROL_CATALOG.json` | Prototype-level strict input rejection and artifact digest checks. The controls remain PLANNED / NOT_VERIFIED. |
| ML methods, metric definitions, split and calibration rules | `MACHINE_LEARNING_RESEARCH.md`, `THREATS_TO_VALIDITY.md` | Followed. Anomaly scores are never called calibrated risk. |
| Trust vector separate from risk; noncompensatory proof gate | `TRUST_INTELLIGENCE_MATHEMATICAL_MODEL.md`; Package C engine I (inspected read-only at `abc5b7a`) | The engine emits `authority: ADVISORY_ONLY` and never changes an integrity outcome. |

ML, NLP and LLM stay distinct. B01 contains no NLP or LLM component.

## 2. Environment and budgets (verified)

| Resource | Observed |
|---|---|
| Hardware | 4 vCPU Intel Xeon 2.10 GHz, 15 GiB RAM, about 60 GiB free disk, no GPU |
| Python | 3.12.3 (`/usr/bin/python3.12`) and 3.13.18 |
| Network | Limited. `zenodo.org` was added through a personal **VERITRACE** environment, approved by the developer. PyPI is reachable. `api.osv.dev`, `csr.lanl.gov` and the UNB/CIC host are refused, and access was not widened. |
| Download budget | 2 GiB. Used 244,134,578 bytes (11.4 %). |
| Compute | `n_jobs=3`; bounded grids of 8 configurations per family. Each stage's JSON is saved incrementally. |

## 3. Datasets (verified)

Full detail is in `B01_DATASET_QUALIFICATION.json`.

**Qualified and downloaded.** Both datasets come from Loghub, Zenodo record 8196385 (DOI 10.5281/zenodo.8196385):

| Dataset | Archive | Integrity | Records |
|---|---|---|---|
| DS01 HDFS_v1 | 186,645,559 B | Zenodo MD5 matched | 11,175,629 lines; 575,061 labelled blocks, 16,838 anomalous (2.93 %) |
| DS02 BGL | 57,489,019 B | Zenodo MD5 matched | 4,747,963 lines; 348,460 alert lines; 14,494 non-empty 300 s windows, 1,054 alert windows (7.27 %) |

All extracted members passed path, link and size checks.

**Licence.** Research download and training are permitted. Source disagreement SD-B01-01 is logged: Zenodo says CC-BY-4.0, while the repository LICENSE says "research or academic work" with a notice requirement. B01 applies the narrower wording. No raw data or trained artifact is redistributed.

**Excluded or not used:**

- DS03: unlabelled.
- DS04 and DS05: terms unverified, hosts refused, and the DS05 agreement cannot be accepted on the developer's behalf.
- DS06 and DS07: not detection labels.
- DS08: redistribution unresolved.
- DS09: CEIB not implemented.
- Other Loghub sets: not in the canonical register, or over budget.

**Personal-data scan.** No e-mail addresses or usernames were found. HDFS contains only 10.x addresses; BGL contains only `0.0.0.0` outside private ranges.

## 4. Data engineering, features and splits (verified)

- **Parsing.** Both datasets parsed with 0 parse failures. All 575,061 HDFS labels joined one-to-one; the label file was validated for header, values, uniqueness and coverage. The derived datasets are pickle-free `npz` files with a SHA-256 content digest that is checked on load.
- **Event representation.** Fit-free masking produces `component|level|masked message`. Block IDs, IP endpoints, paths, hex values and tokens containing digits are masked. This yields 53 HDFS keys and 751 BGL keys.
- **Excluded as features:** unit identifiers, the BGL alert-tag field (the label), absolute timestamps and node identifiers. BGL uses only the count of distinct nodes.
- **Features.** Counts over a vocabulary fitted on training data only (support ≥ 5, top 300). Fixed features are OOV events, OOV distinct keys, total events, distinct keys and log duration (plus BGL distinct nodes). This gives 41 HDFS features and 285 BGL features.
- **Leakage scan on training data.** No feature separates the classes on its own (AUC ≥ 0.995) and none is identifier-like.
- **Splits.** Chronological 60/15/10/15 train/validation/calibration/test, with **purge** (units whose events cross a boundary are dropped) and an embargo of 1 h for BGL and 0 for HDFS. An independent verifier asserts that IDs are disjoint and that `max(t_end)` of each split is earlier than `min(t_start)` of the next.

| Dataset | Train | Validation | Calibration | Test | Excluded |
|---|---|---|---|---|---|
| HDFS_v1 (units / positives) | 272,902 / 10,272 | 15,019 / 794 | 22,170 / 544 | 86,268 / 1,116 | 178,702 purged |
| BGL (windows / positives) | 8,696 / 742 | 2,173 / 73 | 1,440 / 85 | 2,166 / 154 | 19 embargoed |

**Validity findings (disclosed, not corrected):**

- **HDFS has a tiny pattern space.** There are only 597 distinct count vectors across 575,061 blocks. 94.4 % of test vectors equal a training vector, though none has conflicting labels.
- **HDFS purging is selective.** It removes long-lived blocks, so validation and calibration under-represent them.
- **HDFS prevalence shifts** from 3.76 % in train to 1.29 % in test.
- **BGL has strong event-type drift.** The share of windows dominated (>50 %) by unseen types rises from 3.4 % (validation) to 20.3 % (calibration) to 68.4 % (test). The masking was checked and is not a defect: the late period introduces genuinely new types, for example "data cache search parity error detected".

## 5. Models, selection and freeze (verified)

| Model | Task | Labels used | Search |
|---|---|---|---|
| PRIOR | non-learning constant | prevalence only | none |
| ROBUST_MAD | non-learning rule: max robust z, zero-MAD policy, predeclared z ≥ 3.5 | none | none |
| Isolation Forest | unsupervised novelty score (uncalibrated) | none in fit; validation threshold | 8 configurations |
| Logistic Regression | supervised binary classifier (log1p, standardised, L2) | yes | 8 configurations |
| Random Forest | supervised binary classifier | yes | 8 configurations |

The selection process ran in this order:

1. Each family was selected by **validation PR-AUC**.
2. Platt calibration was fitted on the **calibration split** (LR and RF only).
3. Thresholds were set by max F1 on validation.
4. Bundles were saved, and `FREEZE_RECORD.json` was written with every decision and the test-content SHA-256.
5. The test split was then unsealed **exactly once**, which is logged in `UNSEAL_LOG.jsonl`.

All 48 candidate fits are recorded with wall time, CPU time and peak RSS.

## 6. Held-out results (verified, one unseal per dataset)

PR-AUC is reported with a 95 % block-bootstrap interval (50 contiguous time blocks, 500 replicates, seed 20261206). Decision metrics use the frozen thresholds.

**HDFS_v1** (86,268 units, prevalence 0.0129)

| Model | PR-AUC [95 % CI] | ROC-AUC | Precision | Recall | F1 | FPR | Brier (cal.) | ECE (cal.) |
|---|---|---|---|---|---|---|---|---|
| PRIOR | 0.0129 [0.0116, 0.0143] | 0.5000 | undefined | 0.0000 | undefined | 0.0000 | — | — |
| ROBUST_MAD | 0.9128 [0.8816, 0.9437] | 0.9988 | 0.0129 | 1.0000 | 0.0255 | 1.0000 | — | — |
| Isolation Forest | 0.7859 [0.7375, 0.8323] | 0.9337 | 0.9987 | 0.7142 | 0.8328 | 0.0000 | — | — |
| Logistic Regression | 0.9990 [0.9980, 0.9997] | 1.0000 | 1.0000 | 0.9884 | 0.9941 | 0.0000 | 0.0015 | 0.0017 |
| Random Forest | 0.9996 [0.9991, 0.9999] | 1.0000 | 1.0000 | 0.9875 | 0.9937 | 0.0000 | 0.0005 | 0.0010 |

**BGL** (2,166 windows, prevalence 0.0711)

| Model | PR-AUC [95 % CI] | ROC-AUC | Precision | Recall | F1 | FPR | Brier (cal.) | ECE (cal.) |
|---|---|---|---|---|---|---|---|---|
| PRIOR | 0.0711 [0.0526, 0.0907] | 0.5000 | undefined | 0.0000 | undefined | 0.0000 | — | — |
| ROBUST_MAD | 0.3301 [0.2395, 0.4529] | 0.8515 | 0.0758 | 1.0000 | 0.1409 | 0.9334 | — | — |
| Isolation Forest | 0.6121 [0.4815, 0.7144] | 0.8786 | 1.0000 | 0.3182 | 0.4828 | 0.0000 | — | — |
| Logistic Regression | 0.5115 [0.3893, 0.6216] | 0.7096 | 0.0824 | 0.6753 | 0.1469 | 0.5755 | 0.0706 | 0.1246 |
| Random Forest | 0.5406 [0.4177, 0.6582] | 0.8711 | 0.4429 | 0.6039 | 0.5110 | 0.0582 | 0.0472 | 0.0563 |

### Paired PR-AUC differences (95 % block-bootstrap)

**Against the robust baseline:**

| Comparison | HDFS_v1 | BGL |
|---|---|---|
| Logistic Regression − ROBUST_MAD | [0.056, 0.117] | [0.071, 0.274] |
| Random Forest − ROBUST_MAD | [0.056, 0.117] | [0.076, 0.316] |
| Isolation Forest − ROBUST_MAD | [−0.181, −0.077] (worse) | [0.147, 0.366] |

**Between models:**

| Comparison | HDFS_v1 | BGL |
|---|---|---|
| Random Forest − Logistic Regression | [−0.00002, 0.0015] (inconclusive) | [−0.053, 0.110] (inconclusive) |
| Isolation Forest − Logistic Regression | [−0.262, −0.167] | [0.019, 0.175] |

### How to read these results

- **Comparability.** PR-AUC and ROC-AUC are compared on identical test samples. Comparing the supervised and unsupervised models is valid only as a ranking comparison: Isolation Forest outputs an uncalibrated score, and its threshold uses validation labels.
- **HDFS near-perfect scores reflect a near-closed pattern space.** On the 4,826 test blocks whose vector is *not* in training (292 positives), PR-AUC is RF 0.9957, LR 0.9889, ROBUST_MAD 0.8670 and IF 0.1825. These figures do not show general log-anomaly capability.
- **BGL is the more informative benchmark.** The supervised models beat the robust baseline, but in absolute terms they are modest under drift.
- **The BGL LR threshold transferred badly.** Its frozen validation threshold of 0.072 gives FPR 0.58 on test.
- **The predeclared robust-MAD rule (z ≥ 3.5) is a negative result.** It flags every HDFS unit and 93 % of BGL windows. Zero-MAD count features make almost any deviation extreme. Its ranking (PR-AUC) remains a useful comparator.
- **Calibration helps on BGL.** Platt calibration improved RF Brier from 0.0653 to 0.0472 and ECE from 0.112 to 0.056. LR calibration on BGL remained poor (ECE 0.125). The reliability bins are in `B01_RESULTS.json`.
- **Prevalence sensitivity.** BGL RF PR-AUC falls to 0.14 at 0.5 % prevalence (IF 0.38, LR 0.41). This is reported, not tuned.
- **No numeric EXP-10 effect or resource bound exists in the canonical catalog.** None was invented, so the EXP-10 pass criterion cannot be evaluated.

## 7. Uncertainty, unknown input and robustness

**Engine states on the real held-out data (verified).**

| Dataset | Abstention (UNCERTAIN or UNSUPPORTED) | What drove it |
|---|---|---|
| HDFS_v1 | IF 0.03 %; LR 1.45 %; RF 1.29 % | LR and RF: the near-threshold band (defect D-B01-01) |
| BGL | IF 80.1 %; LR 99.4 %; RF 80.1 % | 1,482 windows `UNSEEN_EVENT_TYPES_DOMINANT`; 234 `UNSEEN_EVENT_TYPES`; 18 `OUTSIDE_TRAINING_RANGE` |

On BGL, the guard behaves as specified: it refuses to interpret drifted input.

**Defect D-B01-01 (found after unsealing; not corrected on the test set):**

- **Cause.** The absolute ±0.10 near-threshold band around a validation-F1 threshold near 1 (HDFS LR 0.966, RF 0.965) covers the calibrated anomaly mass at about 0.994. As a result, 1,108 of 1,116 HDFS positives (LR) and 1,105 (RF) became UNCERTAIN instead of ANOMALOUS.
- **Detectability.** A post-hoc diagnostic on *validation* data (`10_validation_guard_diagnostic.json`) shows the same pattern: 794 of 794 validation positives abstained for LR. The defect was therefore detectable before the freeze. The process gap is that the frozen engine policy was not evaluated on validation before the freeze.
- **Required correction.** Validate the guard policy on validation data before freezing; use a band relative to the threshold's distance from 0 and 1, or a selective-risk target. Then run a **new** sealed evaluation. The current test split is spent for this purpose.

**Robustness (verified, post-freeze, descriptive; no decision revised).** PR-AUC under perturbation:

| Perturbation | HDFS_v1 | BGL |
|---|---|---|
| Event frequency doubled | LR 0.886, RF 0.961, IF 0.836 | RF 0.675, IF 0.635 |
| 20 % of count features zeroed | **LR collapses to 0.050**; RF 0.947; IF 0.760 | RF 0.484, IF 0.597 |
| Anomalies padded with 10 common normal events | **LR collapses to 0.015**; RF 0.9997; IF 0.806 | RF 0.475, IF 0.628 |

Additional observations:

- **Temporal segments.** HDFS LR is stable at 0.989–1.0. BGL is unstable: RF ranges from 0.11 to 0.80 across the five test segments.
- **Duplicate and reordered events.** Count features are order-invariant by construction (verified in tests). Duplicates are counted and flagged with `DUPLICATE_EVENTS_PRESENT`.
- **Invalid input (implementation, tested).** 18 malformed-input classes return INVALID with reason codes. A property test feeds arbitrary JSON-like values and never crashes. Profile mismatch returns UNSUPPORTED; a missing or tampered bundle returns MODEL_UNAVAILABLE.
- **Precedence (tested).** `integrity_outcome: INVALID` passes through unchanged with `integrity_override: false`.

## 8. Explainability (verified, validation data)

**HDFS:**

| Method | Top features |
|---|---|
| LR standardised coefficients | `Receiving block` −4.74; `ask … to replicate` +4.01; `Served block` −3.91 |
| RF impurity importance | `Unexpected error trying to delete block` 0.185 |
| Permutation (LR) | dominated by `Receiving block` (0.558 PR-AUC drop) |

The LR permutation result is consistent with its padding fragility.

**BGL:**

| Method | Top features |
|---|---|
| LR coefficients | `Lustre mount FAILED` +3.55; `rts: kernel terminated` +3.42 |
| RF permutation | `rts panic!` 0.093 |

These importances describe model reliance on correlated counts, not causation. Per-unit engine output adds descriptive robust-deviation context, explicitly labelled non-causal.

## 9. Inference, artifacts and provenance (verified)

- **Bundles.** Every retained model (3 per dataset) is a skops bundle with a manifest: identity, algorithm, hyper-parameters, seed, dataset digest, split-manifest digest, feature-pipeline digest, software versions, file SHA-256 values, intended and unsupported use, and `LOCAL_ONLY` redistribution status.
- **Location.** Copies of the manifests and decision files are in `manifests/`; model cards are in `model-cards/`. The artifacts themselves are not tracked in Git.
- **Loading.** Bundles load only after the trusted manifest digest, the file digests and the skops type allowlist are all verified. Tests confirm refusal of a wrong digest, a tampered model, a tampered decision file, missing files, unreviewed types and pickle files.
- **Raw-log parity.** For 200 held-out units per dataset (100 positive and 100 negative), events re-read from the original logs and scored by the engine give **max |Δscore| = 0** against the experiment path, for all 6 models.
- **Deterministic reconstruction.** Refitting from scratch in a fresh process reproduced the split manifest, the feature-pipeline digest and the validation scores **bit-identically** for all 6 models.

## 10. Tests, independent oracles, coverage (verified)

| Check | Result |
|---|---|
| Test count | 93 tests (unit, property-based and mutation-oriented), all on synthetic fixtures |
| Python 3.12.3 | 93 passed |
| Python 3.13.18 | 93 passed |
| Fresh hash-pinned install, 3.12 | 93 passed |
| Fresh runtime-only install, 3.13 | loaded and ran a verified 3.12-trained bundle |
| Statement coverage | 94.91 % |
| Branch coverage | 88.30 % |

Coverage is measured on `veritrace_b01`, excluding the orchestration scripts (experiment, prepare, bench, e2e_check, reproduce, diagnose), which were exercised by the real runs.

The metric oracles are:

- hand-computed known answers;
- brute-force definitional implementations written separately in the tests (pairwise AUC, step-wise AP);
- scikit-learn as an independent reference, across 200 Hypothesis cases.

The tests also prove that two common errors would be caught: a precision/recall swap and trapezoidal AP. Tests detect deliberate leakage of three kinds: an injected shared unit, temporal overlap, and a feature pipeline fitted on test data.

## 11. Performance (verified; this host only; not a projection for the integrated system)

| Measure | HDFS_v1 | BGL |
|---|---|---|
| Parse and derive (full log) | 177 s for 11.2 M lines | 51 s for 4.7 M lines |
| Peak RSS, preparation | 705 MiB | 705 MiB |
| Templating | 57,920 lines/s | 53,297 lines/s |
| Feature transform | 1.84 M units/s | 2.13 M units/s |
| Fit, median of 3 (IF / LR / RF) | 0.34 / 1.67 / 7.83 s on 272,902 units | 0.71 / 1.18 / 0.85 s on 8,696 windows |
| Peak process RSS during fit | ≤ 906 MiB | ≤ 378 MiB |
| Single-unit engine latency, median / p95 (IF, LR, RF) | 3.3 / 4.4; 0.51 / 0.56; 34.5 / 45.8 ms | 10.8 / 29.3; 0.78 / 18.7; 35.6 / 60.9 ms |
| Engine batch throughput, raw events to result | about 3,700 units/s (23,342 blocks) | about 210 windows/s (479 windows of about 626 events) |
| Model-only scoring at 100k rows (LR / RF / IF) | 2.4 M / 492 k / 332 k rows/s | 318 k / 111 k / 6.4 k rows/s |
| Artifact size, `model.skops` (LR / RF / IF) | 31.9 KB / 8.8 MB / 2.9 MB | 39.7 KB / 11.6 MB / 9.5 MB |
| Bundle verify and load | ≤ 0.42 s | ≤ 0.42 s |
| Experiment wall time | 187 s | 369 s (permutation importance dominates) |

Latency measurements use n = 1,000 units for HDFS and 479 for BGL.

## 12. Dependency security and reproducibility

- **Pins.** Runtime dependencies are numpy 2.3.5, scipy 1.16.3, scikit-learn 1.7.2 and skops 0.13.0. Transitive dependencies are joblib, threadpoolctl, packaging, prettytable, wcwidth and cloudpickle. All are pinned with SHA-256 hashes (`requirements*.lock`, generated by uv for Python 3.12).
- **Licences.** All dependencies use permissive licences (BSD-3, MIT, or Apache-2.0/BSD-2).
- **pip-audit against PyPI advisories.** The first run found **PYSEC-2026-1845** in pytest 8.4.2, a dev-only dependency. It was remediated by pinning pytest 9.0.3; the re-audit reports no known vulnerabilities.
- **OSV.** The OSV advisory service was **BLOCKED** by network policy and was not widened.
- **Interpretation.** The absence of advisories is not proof of security.

## 13. Acceptance criteria

| ID | Result | Basis |
|---|---|---|
| B01-01 | PASS | Branch created fresh from `28968c9`. No prior `research/veritrace-ml` existed locally or remotely. |
| B01-02 | PASS | §1 |
| B01-03 | PASS | `B01_DATASET_QUALIFICATION.json`; SD-B01-01/02 logged |
| B01-04 | PASS | 2 archives, published MD5 matched, safe extraction |
| B01-05 | PASS | §4; derived digest verified on load |
| B01-06 | PASS | §4 |
| B01-07 | PASS | Verified purge/embargo splits with manifests. HDFS selection effect disclosed. |
| B01-08 | PASS | Training-only fit; contamination test; reconstruction |
| B01-09 | PASS | IF trained on real data (2 datasets × 8 configurations) |
| B01-10 | PASS | RF trained on real data |
| B01-11 | PASS | LR trained on real data |
| B01-12 | PASS | PRIOR and ROBUST_MAD evaluated; the MAD rule is a reported negative result |
| B01-13 | PASS | Freeze record before a single logged unseal |
| B01-14 | PASS | §6 |
| B01-15 | PASS | Per-class precision/recall/F1/support, prevalence, FPR/FNR, macro and weighted F1 |
| B01-16 | PARTIAL | Calibration assessed (Brier, ECE, reliability). The uncertainty guard has defect D-B01-01. Threshold sensitivity was assessed only through prevalence and segment analyses. |
| B01-17 | PASS (prototype scope) | Unknown-input states verified on real drifted data and in tests. BB-13 is not executed (it needs an independent evaluator). |
| B01-18 | PASS | 18 malformed classes plus a property test |
| B01-19 | PASS | §8 |
| B01-20 | PASS | Engine operational; exact raw-log parity. Classifier state quality is limited by D-B01-01. |
| B01-21 | PASS | §9 |
| B01-22 | PASS | 93/93 on 3.12 and 3.13 |
| B01-23 | PASS | Brute-force and sklearn oracles, e2e parity, reconstruction |
| B01-24 | PASS | §11 |
| B01-25 | PASS | §2, §11 |
| B01-26 | PARTIAL | PyPI advisory audit completed and remediated; OSV source blocked |
| B01-27 | PASS | Fresh hash-pinned installs; bit-identical retraining |
| B01-28 | PASS | `B01_INTEGRATION_HANDOFF.md` |
| B01-29 | PASS | Repository-wide inventory (§14) |
| B01-30 | PASS | No canonical document, Package C or protected branch modified; P09+ phase states unchanged |

Totals: **28 PASS, 2 PARTIAL, 0 FAIL, 0 BLOCKED.** No synthetic-only result is counted as real-data validation.

## 14. File ownership

All changes are untracked additions under the two authorized paths:

- `prototypes/artificial-intelligence/b01-ml/`
- `docs/cloud/package-b/b01/`

A repository-wide check confirmed this. `git status --porcelain --untracked-files=all` plus `git diff 28968c9` (tracked, staged and unstaged) list no other path.

| Ref | State |
|---|---|
| `main`, `feature/veritrace-v0-foundation` | at `28968c9` |
| `research/veritrace-mathematics` | at `abc5b7a` |

None of these refs was touched. The data, run outputs and virtual environments are ignored by the package-local `.gitignore`. No commit, push, merge or pull request was made.

Environment note: the developer-approved personal "VERITRACE" cloud environment allows `zenodo.org` in addition to package managers. Network access was not made unrestricted.

## 15. Open decisions and next actions

**Open decisions:**

- PD-06: model and evaluation selection (UNRESOLVED).
- PD-07: model-processing permissions (UNRESOLVED).
- Missing preregistered EXP-10 effect and resource bounds.
- Guard policy correction (D-B01-01).
- SD-B01-01: licence scope for publication or production.
- Updating the canonical DS01/DS02 records (read-only to B01).
- Final event schema, which depends on P25.
- Calibration method.

**Next actions:**

1. The developer reviews this report.
2. A separately authorized commit and publication decision.
3. Before any further sealed run: preregister EXP-10 bounds and the corrected guard policy, validated on validation data.
4. An independent BB-13 evaluator seals an unknown dataset.
