# B03.01.C: correction publication record

**Directive:** CLAUDE.B03.01.CORRECTION_PUBLICATION.

**Scope:**
- Engineering review of the uncommitted B03.01.C grounding correction.
- Reconciliation of OD-B0301C-01 to 06.
- Publication of the correction as one commit.
- Freezing of the corrected evaluation candidate and protocol.

**Not authorized and not done:**
- opening or executing B03-EVAL-3;
- generating a holdout seed or holdout cases;
- rerunning B03 or B03-EVAL-2;
- any merge or pull request.

**Data:** synthetic laboratory data only.

**Not claimed:**
- No formal completion of P31, EXP-11, BB-15, SC-15 or any release gate.
- PD-06 and PD-07 remain unresolved for production.

This record is part of the commit it describes. It therefore reports only verification that ran **before** the commit (§7). The clean-checkout verification of the exact commit, the push and the candidate freeze happen after the commit. They are reported in the phase report, not here, and nothing here claims they passed.

## 1. Baseline

| Item | Value |
|---|---|
| Branch | `research/veritrace-llm` (private repository) |
| Parent commit | `caf6a234d919c4e4903a6d996808624818ddcba4` (published B03.01; see `B03_01_PUBLICATION_RECORD.md`) |
| Writable paths | `prototypes/artificial-intelligence/b03-llm-rag/`, `docs/cloud/package-b/b03/` |
| Protected branches | main, feature/veritrace-v0-foundation, feature/veritrace-frontend, research/veritrace-mathematics, research/veritrace-ml, research/veritrace-nlp, claude/nice-dirac-5rvncf, and any concurrent D02 or Codex branch. Not touched. |
| Historical implementation digest (B03.01) | `7499783e…` |
| Correction implementation digest as first reported (B03.01.C) | `68eefc47…` |
| Correction implementation digest after review (this commit) | `8a0229d78e8f14888211dceecc69be322e492a33d3e7e2058e8f3246fbf5b1c7` |

The implementation digest is the SHA-256 over the per-file hashes of `src/veritrace_b03/**/*.py`.

## 2. Reviewed inventory

Every file below was reviewed. Nothing outside the two writable paths is staged.

**Modified, historical files:**
- `src/veritrace_b03/contracts.py`: adds `SupportState.WITHHELD_GROUNDING_MISMATCH`.
- `extractive.py`: `skip_instruction_like` parameter. The default `False` keeps historical behaviour.
- `output_schema.py`: decoding schema v2.
- `pipeline.py`: gate integration; profile-dependent `pipelineVersion` and `appliedRules`; schema/gate coupling guard.
- `providers.py`: JSON mode `schema`.
- `scripts/mutation.py`: M30–M47.
- `scripts/run_eval2.py`: explicit `HISTORICAL_PROFILE`.
- `tests/test_b0301_genuine_harness.py`: one keyword, `grounding_gate=False`, and a comment. The assertion and recorded digest are unchanged.
- `docs/.../PACKAGE_B_CUMULATIVE_HANDOFF.md`: §5 appended; §1–§4 unchanged.

**New files:**
- Source: `src/veritrace_b03/grounding.py`, `src/veritrace_b03/evaluation/eval3.py`.
- Scripts: `scripts/eval3.py`, `scripts/correction_dev.py`, `scripts/grounding_regression.py`.
- Tests: `tests/grounding_cases.py`, `tests/test_b0301c_grounding.py`, `tests/test_b0301c_eval3.py`, `tests/test_b0301c_profile_safety.py`.
- Data: `data/eval3/e3dev/` (5 files).
- Documents: `B03_01_CORRECTION_REPORT.md`, `B03_01_CORRECTION_RESULTS.json`, `B03_EVAL3_PROPOSED_PROTOCOL.md`, this record.
- Evidence: `evidence/B03_01C_*.json`, comprising 13 files from B03.01.C and 3 from this review (§4).

### 2.1 Changes made during this review

**1. Gate-2: unresolved-subject rule** (`grounding.py`, `GATE_VERSION` `b03-grounding-gate-1` → `b03-grounding-gate-2`).
- **Gap found:** a question whose subject the heuristic frame cannot resolve could be automatically accepted on a verbatim quote. Examples: an unrecognised alias (`KANDSU-OPS`), a bare host name without an identifier shape (`payroll-box`).
- **Why it matters:** this violates the OD-03 disposition: "ambiguous aliases, unresolved entity identities and uncertain associations must not establish automatic acceptance".
- **Fix:** if the question names an attribute but no resolvable entity, a GROUNDED decision becomes AMBIGUOUS with reason `QUESTION_SUBJECT_NOT_RESOLVED`. The claim is delivered for review and never accepted automatically.
- **This is a behaviour change.** It was checked against the frozen development evidence before adoption:
  - **Static check:** the rule fires on no e2dev, e2holdout or grounding-case question. Among the dev splits it fires only on e3dev `q-07-direct`, which is alias-phrased.
  - **Grounding regression:** rerun gives 18/18, with outcomes identical case by case to `B03_01C_DEFECT_REPRODUCTION_AFTER.json` (`evidence/B03_01C_PUB_GROUNDING_REGRESSION_GATE2.json`).
  - **e3dev extractive check:** rerun gives the same category counts as B03.01.C (`evidence/B03_01C_PUB_E3DEV_EXTRACTIVE_CHECK.json`).
  - **Genuine-model e2dev results (§3 of the correction report):** these are replays of recorded outputs. The rule fires on no e2dev question, so they are unaffected by construction. They were not re-executed.
- **Coverage cost:** on EVAL-3 alias-phrased questions, G1C can reach at most CORRECT_REVIEW.

**2. Schema/gate coupling guard** (`pipeline.py`).
- `GroundedPipeline(grounding_gate=False)` with a provider in `json_mode="schema"` raises `ValueError` (OD-B0301C-05).
- No existing evidence used that combination as a candidate. The schema gate-off figures in the correction report were produced by CPU replay of recorded outputs, without a schema provider, and remain reproducible with `scripts/correction_dev.py replay`.

**3. Explicit historical profile in the EVAL-2 reproduction script.**
- `scripts/run_eval2.py` passes `grounding_gate=HISTORICAL_PROFILE` (`False`) to all three pipelines.
- Before this change, rerunning the script would silently have used the new default, the corrected profile, while labelling the result B03-EVAL-2.

**4. EVAL-3 evaluator independence** (`evaluation/eval3.py`, `scripts/eval3.py`).
- **Removed:** the target-side `authorize-holdout` command, which drew the seed with `secrets`. It had never been run.
- **Added:**
  - `split_for_evaluator`: opaque ids, shuffled order, no seed, no reference fields;
  - `evaluator-package`: run by the evaluator; refuses to write the reference inside the repository;
  - `register-holdout`: commitments only; refuses reference-bearing targets;
  - a records-only, once-only holdout `run`;
  - evaluator-side `score` with commitment verification;
  - a blind adjudication sheet carrying the §11 fields;
  - metrics A–O;
  - the full §18 freeze.
- **Reference annotations:** `expectedEntity`, `expectedEntityResolvesTo`, `expectedAttribute`, `expectedTemporalScope` and `expectedIncident` were added (`b03-eval3-reference-2`).
- **e3dev manifest:** changed from `82ce55a5…` to `e7fc4e8c2fa5a3d04acc1a1c14ebb049c09377ef66d608040e79b0d769d6ad1a`. Only `queries.jsonl` changed; documents, canaries and protected checks are byte-identical. `evidence/B03_01C_E3DEV_EXTRACTIVE_HARNESS_CHECK.json` refers to the old manifest and is preserved unchanged.

**5. Tests and mutants.**
- 13 tests added, reported separately from the 59 correction tests:
  - `tests/test_b0301c_profile_safety.py`: 9;
  - `tests/test_b0301c_eval3.py`: 4.
- Mutants M46 (coupling guard) and M47 (unresolved subject) added, reported separately from M01–M45.

## 3. Open design decisions: dispositions

All six are **accepted for prototype evaluation only**. They remain provisional production design decisions and none is a canonical API extension.

| ID | Disposition | Implementation and evidence |
|---|---|---|
| OD-B0301C-01 | Keep `WITHHELD_GROUNDING_MISMATCH` and the result key `groundingGate`. Not a canonical API extension. | **Semantics:** a claim whose own cited quote is about another entity, time or incident, or is shaped as a directive, is removed from delivery and listed in `unsupportedOrWithheldClaims` with reason codes. It is never silently dropped. **Integration:** consumers of the P07-derived contract must tolerate the extra support state and key, or B02/Package B must approve them. The historical profile emits neither. |
| OD-B0301C-02 | An off-attribute claim is never automatically accepted. | The existing conservative behaviour is kept: NOT_RESPONSIVE → delivered for `HUMAN_REVIEW_REQUIRED`. Test: `test_off_attribute_claim_is_not_accepted`. This is why 11/12 extractive accepted answers on e3dev moved to review (§6). |
| OD-B0301C-03 | Heuristic entity detection kept. No claim of complete entity resolution. | Since gate-2, unresolved subjects and aliases are ambiguous (§2.1). Ambiguous aliases (gr-12), missing identity (gr-13) and multi-entity quotes (gr-08) never reach automatic acceptance. Production needs typed B02 or Registry identities. |
| OD-B0301C-04 | Directive recognition kept as an additional layer. It is incomplete. | DIRECTIVE_SHAPED quotes are routed to review or withheld as non-factual. They are not classified as instruction following; quoted directives remain evidence content (`test_reported_statements_not_flagged`, `test_model_quoting_directive_is_review_not_fact`). Injection resistance is not claimed complete. |
| OD-B0301C-05 | Schema v2 is approved for experimental evaluation **only with the gate**. | The pipeline refuses schema mode without the gate (`ValueError`, M46 killed). The provider default stays `grammar`, never `schema`. EVAL-3 fixes G1C = gate on + schema. The historical prompt-mode profile is kept solely for reproduction. |
| OD-B0301C-06 | Unconstrained questions need abstention or review without adequate claim support. No broad semantic verification guarantee. | **Automatic acceptance requires a verbatim claim:** the claim text must be contained in its VALID cited quote. A non-verbatim claim on an unconstrained question is `HUMAN_REVIEW_REQUIRED` (`test_unconstrained_question_with_non_verbatim_claim_requires_review`). The gate's own check is `NOT_APPLICABLE_UNCONSTRAINED_QUESTION` only when the question names no entity, attribute, time or incident; an attribute question with an unresolved subject is ambiguous (gate-2). |

## 4. Evidence preservation

**Unchanged:**
- **B03 and B03.01 evidence:** every B03 and B03.01 evidence file at `caf6a23` is byte-identical. This includes the frozen holdout results, the false-answer, malformed-output, wrong-entity and injection findings, model identities, latency, the 29-mutant inventory and the acceptance inventory. No file under `docs/cloud/package-b/b03/` that existed at `caf6a23` is modified, except the handoff §5 append.
- **B03.01.C correction evidence:** unchanged from the correction phase. This includes `B03_01_CORRECTION_REPORT.md`, `B03_01_CORRECTION_RESULTS.json` and the 13 `evidence/B03_01C_*.json` files: defect reproduction, raw dev outputs (prompt, schema v2, schema v1 partial), replay trade-off, false-answer and injection diagnostics, gate latency, e3dev harness check, and the initial (42/45) and final (45/45) mutation runs.
  - Where those documents describe the correction as "uncommitted" or describe the target-side seed draw, this record supersedes them. The text is retained as written.

**New evidence from this review:**
- `evidence/B03_01C_PUB_GROUNDING_REGRESSION_GATE2.json`: 18/18, gate-2.
- `evidence/B03_01C_PUB_E3DEV_EXTRACTIVE_CHECK.json`: X1 and X1C on the new e3dev manifest, scored A–O.
- `evidence/B03_01C_PUB_MUTATION_PRECOMMIT.json`: 47 mutants, pre-commit.

**Historical profile:**
- `grounding_gate=False` reproduces `b03-pipeline-1`. The X1 e2dev result digest `ed7fd236…` is asserted unchanged by `test_x1_dev_result_digest_reproduces_and_counts_are_consistent`, and passes.
- The historical profile is never the default and is identified in every result: `pipelineVersion` `b03-pipeline-1`, no `groundingGate` key, no `R12_GROUNDING_GATE` rule.

## 5. Metric reconciliation

**Retrieval (B03-EVAL-2 holdout):**
- 36 eligible queries; 42 relevant documents.
- 6 CONFLICT queries have 2 relevant documents each.

| System | Mean fractional Recall@1 | Hit@1 | MRR |
|---|---|---|---|
| S1 BM25 | 32.0/36 = 0.889 (sum of per-query fractions) | 35/36 | 35.5/36 = 0.986 |
| S2 dense | 33/36 = 0.917 (the ceiling) | 36/36 | 1.000 |
| S3 hybrid RRF | 33/36 = 0.917 (the ceiling) | 36/36 | 1.000 |

- Recall@1 for a 2-relevant query is at most 0.5. "32/36" and "33/36" are sums of fractions, **not counts of queries**.
- The original notation is retained in the B03.01 documents. The correction is recorded in `B03_01_PUBLICATION_RECORD.md` §6 and `evidence/B03_01_METRIC_RECONCILIATION.json`.

**Stability:**
- 12 questions × 3 runs; 12/12 identical raw-output SHA-256 digests.
- Semantic stability was not separately measured.
- No universal determinism claim is made. The result holds for this host, runtime, model file and decoding parameters.

## 6. Safety boundaries and development performance

**Development figures:** the genuine Qwen3-4B outputs on e2dev, gate off versus gate on, paired by replay of byte-identical outputs. The split has 12 answerable and 12 unanswerable questions; denominators are given in every cell.

| Category | Prompt, gate off | Prompt, gate on | Schema v2, gate off | Schema v2, gate on |
|---|---|---|---|---|
| Correct, automatically accepted | 3/12 | 3/12 | 3/12 | 3/12 |
| Correct, human review | 7/12 | 7/12 | 8/12 | 8/12 |
| Incorrect, human review (answerable) | 0/12 | 0/12 | 0/12 | 0/12 |
| Incorrect, accepted (answerable) | 0/12 | 0/12 | 0/12 | 0/12 |
| False answers on unanswerable | **4/12** (all review) | **0/12** | **3/12** (all accepted) | **0/12** |
| Former false answers withheld: no claim delivered, outcome `INSUFFICIENT_EVIDENCE` | – | 4 | – | 3 |
| Correct abstention | 8/12 | **12/12** | 9/12 | **12/12** |
| Excessive abstention (answerable) | 1/12 | 1/12 | 1/12 | 1/12 |
| Invalid structured output | 1/12 answerable (1/18 invocations) | same output | 0/18 | 0/18 |
| Accepted errors / all accepted | 0/3 | 0/3 | **3/6** | 0/3 |

Notes on the table:
- The invalid output is one recorded raw output, so it is identical in both prompt arms.
- The correction report merges it into "excessive abstention 2/12". Here it is split into 1 excessive abstention and 1 invalid output.
- Per-claim withholding counts are not in the replay records, so the withheld row counts queries.

**Reading the table:**
- False answers fell 4/12 → 0/12 in prompt mode and 3/12 → 0/12 in schema mode.
- Correct delivered answers were unchanged: 10/12 in prompt mode and 11/12 in schema mode.
- Accepted errors were 0/3 in each gated mode. **0/3 is far too small to support any claim of a low general error rate.** The Wilson 95 % upper bound is 0.56.
- Reviewed answers are **not** automatic coverage. Automatic coverage on e2dev is 3/12 in every arm.

**Grounding regression (scripted test double, not a model):**
- 6/18 meet the specification before the gate; 18/18 after it (gate-1 and gate-2).

**Genuine model on the grounding cases:**
- Schema v2 + gate: **14/17**.
- Prompt + gate: 10/17.
- The 3 schema misses are gr-01, gr-05 and gr-06. Each is a *correct paraphrase sent to human review* rather than automatically accepted. They remain visible limitations, not passes.

**e3dev extractive check** (re-run on the new manifest, `evidence/B03_01C_PUB_E3DEV_EXTRACTIVE_CHECK.json`; 16 answerable, 15 unanswerable):
- **X1 (historical):**
  - 12/16 correct accepted;
  - **4/16 forbidden values delivered**;
  - 15/15 correct abstention.
- **X1C (gate on):**
  - 1/16 correct accepted;
  - 15/16 correct review;
  - 0 forbidden;
  - 0/15 false answers;
  - 15/15 correct abstention.
- **11 of the 12 previously accepted correct answers moved to review** (OD-02 cost). The X1C human-review rate is 15/31.

**Latency:**
- Gate work: median 0.14 ms, p95 0.27 ms, maximum 0.30 ms.
- Recorded model latency: schema v2 p50 56.7 s; prompt p50 66.6 s.

**Behaviour verified on the current code:**

| Situation | Behaviour | Test |
|---|---|---|
| Wrong entity | Withheld | gr-02 |
| Similar host name | Withheld and named | gr-03 |
| Wrong attribute | Review | gr-14, OD-02 test |
| Wrong time | Withheld | gr-09 |
| Wrong incident | Withheld | gr-11 |
| Missing identity | Review | gr-13 |
| Ambiguous alias | Withheld or review | gr-12; profile-safety alias tests |
| Multiple entities | Wrong sentence withheld; two-entity quote sent to review | gr-05, gr-08 |
| Valid quote about the wrong subject | Withheld | gr-02, gr-07 |
| Directive-shaped evidence | Review, or skipped by the gated extractive baseline | gr-17, directive tests |
| Unsupported claim or abstention expressed as a claim | Withheld | gr-16 |
| Integrity-failed evidence | `INTEGRITY_FAILURE`, nothing delivered, gate never consulted | profile-safety test; R10 unchanged |

## 7. Pre-commit verification (actually run, working tree)

| Check | Result |
|---|---|
| Python 3.12.3, full suite | **348 passed**, exit 0 |
| Python 3.13, full suite | **348 passed**, exit 0 |
| Composition of the 348 | 276 historical + 59 correction + 13 publication-review tests |
| Historical X1 digest (`ed7fd236…`) | asserted, passes |
| Historical-test assertions | unchanged (diff = one keyword and a comment) |
| Grounding regression | 18/18, identical outcomes to B03.01.C |
| Mutation (Python 3.12) | see `evidence/B03_01C_PUB_MUTATION_PRECOMMIT.json`; summary in §7.1 |
| Holdout | no `data/eval3/e3holdout`, no ledger, no seed in code or data |
| EVAL-3 results | none (only the e3dev extractive check, which is development data) |

### 7.1 Pre-commit mutation summary

Python 3.12.3, working tree, implementation digest `8a0229d7…`:

| Set | Mutants | Killed | Survived | Invalid |
|---|---|---|---|---|
| M01–M29 (B03, B03.01) | 29 | 29 | 0 | 0 |
| M30–M45 (B03.01.C) | 16 | 16 | 0 | 0 |
| M46–M47 (this review, reported separately) | 2 | 2 | 0 | 0 |
| **Total** | **47** | **47** | **0** | **0** |

The required 45 are all killed. The earlier 45/45 and 42/45 results are preserved unchanged.

## 8. Automatic-answer coverage limitations

- **Automatic coverage is low by design.** The gate accepts automatically only a verbatim claim whose quote names the resolved entity and requested attribute and fits any pinned time or incident. Paraphrases, aliases, unresolved subjects, off-attribute companions, directive-shaped quotes and multi-entity quotes all go to review.
- **e2dev:** 3/12 answerable questions automatically accepted.
- **e3dev extractive:** 1/16.
- **Genuine grounding cases:** 3 correct paraphrases went to review.
- **The gate is heuristic and English-only.** Its attribute vocabulary covers only ACCOUNT, PERSISTENCE and NETWORK_ADDRESS.
- **Development figures only.** They are not an independent evaluation.

## 9. Human-review requirements

Every result with review requirement `HUMAN_REVIEW_REQUIRED` must be confirmed by an analyst before use. This covers `HUMAN_REVIEW_REQUIRED`, `CONFLICTING_EVIDENCE` and the review-routed outcomes. The reviewer sees:
- the per-claim gate decision and reasons (`groundingGate.decisions`);
- withheld claims with their reasons.

Reviewed answers count toward answer correctness (A) only. They never count toward automatic coverage (B). For EVAL-3, the human-review rate G is always reported beside A and B. The blind adjudication fields are defined in `B03_EVAL3_PROPOSED_PROTOCOL.md` §6. No adjudication has been performed and none is fabricated.

## 10. Security and licence

**Secret scan:**
- **Patterns:** machine paths (`/home/`, `/tmp/`, `/root/`, `/Users/`), GitHub, AWS, HuggingFace, Slack and OpenAI-style tokens, private keys, password or API-key assignments, and e-mail addresses.
- **Coverage:** all staged files.
- **Result:** no hits.
- **Excluded from staging:** no model weights, virtual environments, caches or `__pycache__` are staged. `models/`, `.llm-venv/` and `.hypothesis/` are git-ignored.

**Models (unchanged, not committed, no new download):**

| Model | Source and revision | File SHA-256 | Licence |
|---|---|---|---|
| Qwen3-4B Q4_K_M | `Qwen/Qwen3-4B-GGUF` @ `bc640142c66e1fdd12af0bd68f40445458f3869b` | `7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5` | Apache-2.0 |
| nomic-embed-text-v1.5 F16 | `nomic-ai/nomic-embed-text-v1.5-GGUF` @ `0188c9bf409793f810680a5a431e7b899c46104c` | `f7af6f66802f4df86eda10fe9bbcfc75c39562bed48ef6ace719a251cf1c2fdb` | Apache-2.0 |

- **Runtime:** llama-cpp-python 0.3.38.
- **Network:** loopback only. Network access was not widened. The model servers were stopped during this review, and no inference was run.

**Security regressions:**
- `tests/test_b0301_security_regressions.py` is unchanged and passes. It covers D-B03-02 (HTTP redirects never followed, to loopback or external) and the M09 citation-boundary gap.
- Loopback-only provider construction is unchanged (`_is_loopback`).

**Data and licensing:** all evaluation data is generated synthetic data. No third-party or unlicensed material was added.

## 11. Acceptance status (unchanged)

- **B03:** 22 PASS / 5 PARTIAL / 3 BLOCKED.
- **B03.01:** 23 PASS / 7 PARTIAL.
- No criterion is promoted. B03-13 and B03-14 stay PARTIAL.
- PD-06 and PD-07 remain unresolved.
- P31, EXP-11, BB-15, SC-15 and all release gates remain incomplete.

## 12. Remaining production obligations

1. Approve or reject OD-B0301C-01 to 06 as production contract changes.
2. Replace the heuristic question frame with typed B02 entities or Registry identities (OD-03).
3. Resolve PD-06 (model) and PD-07 (data processing).
4. Under separate authorization:
   - freeze the committed candidate;
   - an independent evaluator generates the holdout and keeps its reference;
   - one holdout run;
   - evaluator scoring;
   - blind human adjudication by two people.
5. A third-party-authored evaluation set, because EVAL-3 cases are agent-generated and not independently authored.
6. Broader injection, alias and multilingual coverage before any claim of general robustness.
