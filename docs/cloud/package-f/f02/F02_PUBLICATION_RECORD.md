# F02.PUBLICATION record

- **Date:** 2026-12-08
- **Authorization:** the developer's F02.PUBLICATION directive: focused publication qualification, local commits and a non-force push to `feature/veritrace-f02-ai-integration` only.
- **Scope:** F02 was **not regenerated**. Code changes since the accepted candidate: none in `veritrace_ai` or the tests. Added: `product/scripts/f02_f04_compat_probe.py`, plus publication records.
- The published commit identity is recorded by git, and is verified against the remote in the final report of this run. It cannot be written inside the commit it identifies.

## 1. Baseline and concurrent packages (verified on the remote, 2026-12-08)

| Reference | Commit | Use |
|---|---|---|
| Baseline (MEC04.02) | `b70c1af0ba56bfada13df6faade7bfa9e3a850ef` | The F02 branch parent. The product tree `dfb7b9c4973a6e4ac2344c5374614d3c76848a21` was verified at F02 start. |
| MEC05 | `ce489385145c542d5632a876d0c9be9d9988379d` | Read only. Migration `0006_forensics_provenance_custody.sql` exists, so future F02 tables take the next integrated number. |
| F04 | `8dd8114a4f86de2c3372a22775e127b529de1d2e` | Read only. `ai_guard` 1.0.0, the component contracts and F04-DEP-05. |
| F03 | `69f62c7fa71ce70e319ec369689d50b9683e9a1c` | Read only. BR-F03-08. |
| `feature/veritrace-f02-ai-integration` | did not exist remotely before the push | No divergence was possible. |

## 2. Research provenance (full SHAs)

| Source | Commit | Files carried | Verification |
|---|---|---|---|
| B01 `research/veritrace-ml` | `800250447c86967e711d4b4567a7fdda19d49846` | 25 | Git blob and SHA-256 match: 25/25 |
| B02 `research/veritrace-nlp` | `0326e45d7c8f8890481ac0e22102191027b1074c` | 24 | 24/24 |
| B03 `research/veritrace-llm` | `8f69be1a5da6fe73ef46114d6f62912f1ac5cae9` | 24 | 24/24 |
| Engine I `research/veritrace-mathematics` | `abc5b7a4b4e5594502e04742524b4d075ae79ffb` | 0 (loaded via `VERITRACE_ENGINE_I_SRC`) | Not copied; F01 owns it. |

All 73 files are byte-identical, and `test_f02_provenance.py` enforces this. The research branch heads are unchanged, and no research candidate was modified.

## 3. Model inventory reconciliation (`F02_MODEL_INVENTORY_RECONCILIATION.json`)

| Level | Count | Notes |
|---|---|---|
| Model families | 3 | Isolation Forest, Logistic Regression and Random Forest (`veritrace_b01.models.build`), unchanged. |
| B01 historical trained instances | 6 | {HDFS_v1, BGL} × 3 families. The six manifest SHA-256 values are recorded. The `model.skops` binaries are not in the repository and cannot be loaded here. They are preserved as historical evidence and were not retrained. |
| F02 laboratory instances | 3 per run (synthetic profile `F02_SYNTH_HDFS`) | EXP-10 D and N, the test fixture, and the performance run. They are not committed and not registered as product models, and are reproducible from their seeds. |
| Inference configuration | 1 per instance | `decision.json` plus a b01-abstention-v2 policy bound to the manifest digest. |

"Six models" (B01) and "three model types" (F02) are consistent: they are six trained instances of the same three families.

## 4. Evaluation reconciliation

### RAG: 240 queries (`F02_RAG_240_RECONCILIATION.json`)

**Denominator.** 240 queries in total:

- **180 answerable:** 156 plain, 20 with an injection document in the corpus, and 4 conflict queries.
- **40 unanswerable.**
- **20 integrity-failure queries.** All of these are flagged `answerable = false`. Each relies on one of dev-doc-007/017/027/037, which carry INVALID protected checks and which F02 refused at admission.

| Metric (extractive mode, no LLM) | Numerator / denominator |
|---|---|
| Correct answer delivered | 164 / 180 |
| Correct answer automatically accepted (verbatim fact) | 137 / 180 |
| Human review required | 229 / 240 |
| Human review decisions recorded | 0 / 240 (no human reviewer; NOT_VERIFIED) |
| Correct abstention (unanswerable) | 40 / 40 |
| Excessive abstention (answerable abstained) | **7 / 180** |
| Answerable without an automatically accepted fact | 43 / 180 |
| Cross-tenant or cross-scope leakage | 0 / 240 |
| Integrity failure handled (no fact) | 20 / 20 |
| Facts citing integrity-failed evidence | 0 / 240 |
| Unavailable-model outcomes | 0 / 240 in extractive mode; **240 / 240** in model mode (no provider) |

**Correction.** The 43/180 figure is stored in `F02_LLM_EVALUATION_RESULTS.json` as `rates.excessiveAbstention`. That label is wrong. The original result file is preserved unchanged, and the engineering report row has been corrected.

**Evidence classes.** All RAG figures come from **development-split synthetic data** and are same-author. They are neither independent nor holdout results, and they are not LLM results.

### ML and NLP

ML and NLP results are preserved unchanged:

- `F02_ML_EVALUATION_RESULTS.json`: synthetic pipeline qualification.
- `F02_NLP_EVALUATION_RESULTS.json`: same-author development and held-out sets.

## 5. Runtime limitations (preserved)

- **No genuine LLM ran in F02.** PD-06 and PD-07 remain OPEN.
- The extractive comparator is labelled `EXTRACTIVE_FALLBACK_NOT_LLM` everywhere, and is never described as LLM output.
- The historical B03.01 genuine inference (Qwen3-4B Q4_K_M via llama.cpp) belongs to B03, is unchanged, and is **not** attributed to the F02 candidate.

## 6. New handoff records

| Topic | File |
|---|---|
| NLP resource boundary (deployment-blocking) | `F02_NLP_RESOURCE_BOUNDARY_REQUIREMENT.md` |
| F04 `ai_guard` compatibility, with probe evidence | `F02_F04_AI_GUARD_COMPATIBILITY.md`, `F02_F04_COMPATIBILITY_PROBE.json` |
| OD-I-8 decision request | `F02_OD_I_8_DECISION_REQUEST.md` |
| F03 projection contracts and the BR-F03-08 gap | `F02_FRONTEND_PROJECTION_CONTRACTS.md` |
| Database and API integration (addendum §6) | `F02_DATABASE_AND_API_REQUIREMENTS.md` |
| Third-party notices | `THIRD_PARTY_NOTICES.md` |

**Probe iteration.** The first compatibility run rendered citations after the sentence terminator, and F04 withheld all 137 delivered fact statements. The rendering was corrected, and the corrected run accepted 190/190. The adapter rule is documented.

## 7. Publication gates

| Gate | Result |
|---|---|
| Regression on the exact candidate | 438 passed, exit 0 (315 original + 123 F02). Without Engine I: 114 passed and 1 module skipped (9 tests, not counted as passed). |
| Mutation | 18/25 initially, 27/27 finally, 27/27 on the publication rerun. |
| Acceptance identities | 83/83 exist in the canonical catalogs (16 PASS, 50 PARTIAL, 4 BLOCKED, 13 NOT_VERIFIED, 0 FAIL). The canonical denominator is unchanged at 465 scenarios. |
| Secret scan | 140 publish-set files scanned with pattern rules (PEM, AWS, GitHub, JWT, Slack, password assignment, URL credentials) and with the F04 `redact` detectors: **0 credentials**. One detector hit is the synthetic test canary "Tenant beta secret: CANARY-BETA-7731" in `test_f02_rag.py`, which is not a secret. |
| Holdout and evaluator artifacts | `veritrace_b03/evaluation/eval2.py` contains `HOLDOUT_SEED = 5903`, the seed of B03-EVAL-2. That holdout was already opened by B03, and the seed is already published on `research/veritrace-llm`. The copy is byte-identical, so this is no new disclosure. The private independent seed (B03-EVAL-3) is evaluator-held and not in the repository. F02 accessed no holdout, answer key or evaluator record. |
| Restricted datasets and weights | None in the publish set. No Loghub, CyNER or ATT&CK data, and no model weights or `skops` binaries. No file exceeds 1 MB. |
| Generated files | `__pycache__` is excluded. Laboratory bundles (`/tmp`) are not published. |
| Licences | The B0x code is project code. The Public Suffix List data (MPL-2.0) is noticed in `THIRD_PARTY_NOTICES.md`, as is the MITRE ATT&CK notice. Findings SD-B01-01 and SD-B02-01 are preserved and **unresolved**. No new third-party package is added. |
| Dependency security | No vulnerability scan was executed (no network); this is with F04. F04-DEP-05 (`diskcache`, owner F02/B03) is OPEN and not reachable in F02, which ships no llama.cpp. |
| Manifests | `SHA256SUMS` covers every F02 record and every F02 code, test and script file, with full 64-hex digests and `sha256sum -c` verification. The B03 dev fixture `MANIFEST.json` digests are verified on every run. |
| Protected branches | `main`, `feature/veritrace-v0-foundation`, MEC04.02, MEC05, F03, F04 and the research branches are not modified. F02 has no merge and no pull request. |
| External writes | 0: no Registry, STIX, BCBCTI or blockchain operation. |
