# EXP-10 proposed independent evaluation protocol (B01 abstention v2)

**Status: PROPOSED.**
- Not approved. Not executed.
- EXP-10 remains `NOT_EXECUTED` in the scientific experiment catalog.
- PD-06 (model and evaluation selection) is **UNRESOLVED**. This document does not resolve it.
- Every numerical target below is **PROPOSED**. Each needs explicit approval before any data is sealed.

**Date:** 2026-12-06

**Purpose.** This protocol is meant to give the first **independent** evidence for `b01-abstention-v2`. The original HDFS_v1 and BGL test splits cannot provide it. They were unsealed once for the v1 system, and D-B01-01 was diagnosed after that unsealing. Re-running v2 on them would be a repeated evaluation, not an independent one.

## 1. Systems under evaluation (frozen before sealing)

- **The six B01 bundles.** These are identified by their manifest SHA-256 values (`manifests/`).
- **The six v2 policies.** These are identified by their policy SHA-256 values (`policies/`, listed in `B01_ABSTENTION_CORRECTION_REPORT.md` §2).
- **Comparators:** PRIOR, ROBUST_MAD (ranking score for PR-AUC; its z ≥ 3.5 rule is reported as a decision rule) and the v1 policy (for regression comparison only).
- **Freeze rule.** No weight, threshold, calibrator or margin may change after the evaluation dataset is sealed. Any change requires a new protocol version and a new, untouched dataset.

## 2. Dataset qualification and sealing

**Candidate: Loghub Thunderbird.**
- It is not downloaded.
- It is untouched by B01: no record has been read, profiled or used.
- It is from the same Zenodo Loghub record as DS01 and DS02, so the same licence situation applies. SD-B01-01 applies, and the narrower "research or academic" interpretation is kept.

Qualifying it needs explicit approval for each of these blockers:

1. **Canonical registration.** Thunderbird is not in the DS01–DS09 source register, so it needs a registration and a source-hash entry.
2. **Download budget.** The archive is about 2.0 GB, as recorded in `B01_DATASET_QUALIFICATION.json`. 244,134,578 B of the 2 GiB aggregate budget are already used, leaving 1,903,349,070 B. The archive therefore **exceeds** the approved budget. A budget change, or a pre-approved partial acquisition, is needed.
3. **Feature compatibility.** It is a different system, so a domain-specific template and label adapter must be written and verified **before** sealing, using only the documented format and never the data. The trained B01 bundles are HDFS- and BGL-specific. On Thunderbird they can only be tested for the *policy behaviour* of a newly trained, frozen Thunderbird model, or for unknown-input handling (UNSUPPORTED). Which one applies is a PD-06 decision.

Other candidates are recorded but not preferred:
- **OpenStack and HDFS_v3:** unregistered.
- **Hadoop:** label semantics are disputed.
- **Linux:** no labels.

A fresh, later time segment from the same HDFS or BGL source would also qualify, **only** if it lies entirely outside every record used so far.

**No new "sealed" split may be cut from HDFS_v1 or BGL records that were already used.**

### Sealing procedure

These steps follow the B01 `SealedTestSet` pattern:

1. Download with recorded URL, size, MD5 and SHA-256, all verified against the Zenodo listing.
2. A custodian who is not the model developer partitions the data. A chronological tail of at least 30 % becomes the sealed set. Its unit-ID set SHA-256 is recorded in a freeze record **before** any model sees it.
3. The developer gets only the non-sealed partitions (train, validation and calibration roles, if a new model is trained).
4. The freeze record lists the bundle, policy and comparator digests, the analysis code commit, and the metric definitions below. It is committed **before** the seal is opened.
5. The seal is opened **once**. Every metric in §3 is reported, including failures. No result-dependent re-analysis is allowed. Any post-hoc analysis must be labelled exploratory.

## 3. Metrics and proposed targets

**Denominators.** All rates use end-to-end denominators: every unit of the class, with abstained or unsupported anomalies counted as missed. This matches `selective.py`.

**Confidence intervals.** Report 95 % intervals by block bootstrap over independent groups (sessions or time blocks), with at least 2,000 resamples. Paired differences against comparators use the same resamples.

| Metric | Proposed target | Justification |
|---|---|---|
| End-to-end anomaly recall | **≥ 0.80** (lower CI bound ≥ 0.70) | v2 reached 0.94 on the HDFS calibration split (optimistic, in-distribution). BGL under drift is 0.34–0.70. 0.80 tests usefulness without assuming in-distribution performance. |
| End-to-end FPR | **≤ 0.01** (upper CI bound ≤ 0.02) | Validation and calibration FPR was 0 for LR and RF and 0.004 for IF. Alert-fatigue constraint for an analyst-facing signal. |
| Coverage (in-domain units) | **≥ 0.90** | v2 reached 0.92–0.99 on validation without drift. Lower coverage must be explained by guards, not by the margin. |
| Margin-induced abstention per class | **≤ 0.05** each | Same budget as the preregistered selection rule. This checks that it transfers. |
| Selective risk (decided units) | **≤ 0.02** | Observed 0.000–0.014. 0.02 leaves room for shift. |
| Anomaly vs normal not-decided ratio | **≤ 3** | Stops abstention from concentrating on anomalies, the failure mode of D-B01-01. |
| Calibration | Brier and ECE (15 bins) reported; **ECE ≤ 0.05** | Observed ECE ≤ 0.014 on validation and calibration. |
| Unknown input | 100 % of units of an unsupported profile → UNSUPPORTED; 0 converted to NORMAL or ANOMALOUS | Guard contract; this is the black-box scenario BB-13 (independent evaluator, sealed unknown dataset). A hard requirement, not a statistical target. |
| Integrity precedence | 0 cases where ML output overrides an integrity failure | Hard requirement (engine contract: ML never overrides an integrity outcome). |
| Shift robustness | Report recall, FPR and coverage stratified by unseen-type share (0, (0, 0.5], > 0.5), plus the B01 perturbation suite. Recall in the lowest-drift stratum must stay within 0.10 of the overall figure. | BGL showed strong drift, and LR collapsed under perturbation. |
| Comparator | v2 classifiers must beat ROBUST_MAD on PR-AUC with a paired CI that excludes 0. RF vs LR is reported but is not a pass criterion. | RF vs LR was inconclusive in B01. |

Failing a target is a reported negative result. It is not a reason to retune on the sealed set.

## 4. Independent evaluator requirements

- The evaluator is a person or agent **other than** the B01 developer, with no access to the sealed labels before the freeze record is committed.
- The evaluator verifies each of these before opening the seal:
  - dataset hashes;
  - bundle manifest and policy digests (`InferenceEngine.load(..., expected_policy_sha256=...)`);
  - that the engine reports `policy_version = b01-abstention-v2` and the expected `policy_id`.
- The evaluator runs the pinned environment from the lock files with `--require-hashes`, on Python 3.12, and records the interpreter and platform.
- The evaluator publishes the raw per-unit state counts, the full metric JSON and the freeze record, with no dataset content.
- Any disagreement with this protocol is logged as a source disagreement before an interpretation is chosen.

## 5. Readiness

**INDEPENDENT_EVALUATION_PENDING. Not ready.**

Blockers:
- PD-06 approval.
- Dataset registration and budget approval for Thunderbird, or an equivalent untouched source.
- Approval of the targets in §3.
- An appointed independent evaluator.

Nothing in this document was executed, and no new data was downloaded.
