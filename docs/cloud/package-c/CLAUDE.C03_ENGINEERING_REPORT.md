# CLAUDE.C03 Engineering Report: Engines I, J, K

Package: CLAUDE.C03 (Multidimensional Trust Intelligence, Adaptive Merkle Batching, Independent Verification).
Branch: `research/veritrace-mathematics`. Baseline: C02 `f33b4de287b259dfe0cd3af461bb7ed2df11c556`
(C01 `ad03e4b`, original `28968c9`).
Working-tree status: **uncommitted**. No commit, push, merge or pull request was made; the directive requires
separate developer authorization.

Companion artifacts in `docs/cloud/package-c/`:

- `C03_RESULTS.json`: structured results, acceptance and the final fields.
- `C03_BENCHMARK_RESULTS.json`: raw measurements, simulation output and diagnostics.
- `C03_INTEGRATION_HANDOFF.md`: interfaces, failure semantics, trusted inputs, and OD-I/J/K.
- `PACKAGE_C_CUMULATIVE_HANDOFF.md`: all eleven engines.

Code: `prototypes/mathematical-engines/c03/`.

## 0. What this report distinguishes

| Label | Meaning in this report |
|---|---|
| **Design** | Canonical text in Master Architecture V3.0 documents. It is not changed here. |
| **Implemented** | Python reference code in `c03/src/veritrace_c03/`. It runs offline and in memory. |
| **Verified (prototype runtime)** | Behaviour observed by executed tests, oracles, mutants or benchmarks on this machine. |
| **SIMULATED** | Simulator output over synthetic traces and synthetic service times, with cost in caller-supplied arbitrary units. It is not a measurement of Compellio, a blockchain or any production system. |
| **Not done** | Live Registry or chain reads, production persistence, the P24 package format, PD-04 and PD-08 decisions, EXP experiments and BB scenarios. |

No component is an integrated VERITRACE service. Nothing here completes P17, P22, P24 or P32.

## 1. Canonical extraction and source mapping

The canonical documents were read unchanged. `git diff 28968c9 HEAD` over
`docs/{research,product,integrations,architecture,governance,progress}` is empty.

| Canonical source (design) | Requirement extracted | Implementation | Verifying tests |
|---|---|---|---|
| `docs/research/TRUST_INTELLIGENCE_MATHEMATICAL_MODEL.md` §1 | T(e) = (I, A, C, R, Q, U), each a typed record (state, estimate, interval, evidence IDs, time, scope, method). Risk is separate. Probability and ordinal values are not combined unless calibrated. | `trust.DimensionRecord`, `trust.evaluate_trust`; `risk.assess_risk` | `test_trust.py`, `test_risk.py`, `test_trust_scenarios.py` |
| same, noncompensatory paragraph | A proof failure means FAILED regardless of statistical, CTI or AI confidence. Unavailable is not failure. Contradictions are preserved and the engine abstains. Weighted aggregation is deferred. Intervals are separate from disagreement. Reliability comes only from labelled evidence, by cohort. | proof gate `PROOF_*`; no scalar; Wilson interval (`trust.wilson_interval`) over dependency-deduplicated adjudications per (source, cohort); uncertainty components kept separate | trust oracle, scenarios 02/03/07/08/10, 14 property tests |
| `docs/product/TRUST_ENGINE_PRODUCT_SPECIFICATION.md` | Dimension rows, explanation obligation, ML/NLP/LLM non-authority | rule identifiers (`I-*`, `A-*`, `C-*`, `R-*`, `Q-*`, `U-*`) with reasons and evidence refs; `ModelAssessment` recorded with no authority | explanation and model-governance tests |
| `docs/product/INNOVATION_FUNCTIONAL_CONTRACTS.md` IN-01, IN-04, IN-05 | Functional contracts of Engines I, K, J | modules below | all suites |
| `docs/research/ADAPTIVE_MERKLE_BATCHING_MODEL.md` | t_B + s_B − a_i ≤ D_i; non-overlapping writes; objective anchor cost + λ·latency + μ·CPU; λ and μ are sweep parameters with no thresholds; infeasible → explicit degraded state; never a false on-time anchor | `batching.BatchScheduler`, `AdaptiveDeadlinePolicy` (EDF + guard + rent-or-buy), `FixedSizePolicy`, `FixedTimePolicy`, `ACCEPTED_DEADLINE_INFEASIBLE`, `simulator.SerialWriter` | `test_batching.py`, `test_simulator.py`, batch oracle |
| `docs/product/STATE_MACHINE_SPECIFICATION.md` SM-03 | Merkle batch lifecycle | `batching.BatchState`, guarded transitions, history | SM-03 tests |
| same, SM-02 | Verification run lifecycle | `verifier.RunState` | `test_sm02_table_and_terminal_states` |
| `docs/product/INDEPENDENT_VERIFIER_SPECIFICATION.md` | Outcome vocabulary. Composition: required INVALID → fail; required UNTRUSTED → fail; all required N/A → indeterminate; required non-VALID → unresolved; otherwise verified in declared scope | `verifier.compose_disposition`, `verify_package` | `test_composition_matches_oracle` (property) |
| `docs/integrations/CRYPTOGRAPHIC_VERIFICATION_SPECIFICATION.md`; C01 Engine C; P04.01 evidence | Registry checksum representation is unresolved | `registry_contract` INDETERMINATE / CONTRACT_UNRESOLVED; the three comparisons are reported as information | `test_p0401_*` |
| PD-04, PD-08 (`docs/product/PRODUCT_SPECIFICATION.md`) | Open decisions | trust statements are caller-supplied with a mandatory `basis`; all batching numbers are EXPERIMENTAL inputs | OD tables |

Specification identifiers (IN-xx, SM-xx, PD-xx) and requirement identifiers are kept in separate namespaces.
New interpretations are OD-I-1..8, OD-J-1..7 and OD-K-1..9 (handoff §6). None of them is resolved silently.

## 2. Authorized C02 README correction (recorded separately)

| Item | Value |
|---|---|
| File | `prototypes/mathematical-engines/c02/README.md` |
| Change | "22 semantic mutants" → "24 semantic mutants" |
| Basis | C02 mutation result 24/24, as published in the C02 report |
| Other C01/C02 changes | none (`git status`: the only modified tracked file is this README) |
| Effect | It triggers the C02 working-tree guard test (see §6.3) |

## 3. Implementation (implemented)

Eight source modules (`src/veritrace_c03/`, 2,180 statements):

- `common.py`: outcome vocabulary, the `Check` record, deterministic JSON projection and the input snapshot digest. The digest is RFC 8785 through C01 `jcs` plus SHA-256.
- `trust.py` (Engine I):
  - per-dimension evaluators with explicit, distinct states: VERIFIED, FAILED, UNTRUSTED, MISSING, UNKNOWN, UNAVAILABLE, INDETERMINATE, CONFLICTING, NOT_APPLICABLE and ASSESSED (OD-I-1);
  - the proof gate and interpretation;
  - completeness from C02 Engine H;
  - Wilson reliability;
  - quality factors with dependency-deduplicated corroboration;
  - rule-built explanations;
  - model inputs recorded only.
- `risk.py`: a separate RISK record (threat, asset, likelihood or probability, severity, calibration guard). It never reads or writes a trust state.
- `trustconfig.py`: `KeyTrustStore` and trusted Merkle, chain and external checkpoints. Each needs a basis. Conflicting statements become INDETERMINATE (CONFLICTING).
- `batching.py` (Engine J):
  - admission: duplicate, conflicting duplicate, backpressure refusal, HELD scope;
  - per-(tenant, partition) queues;
  - three policies; C01 RFC 9162 roots and inclusion proofs;
  - SM-03; conservation; `validate_batch`; `verify_trusted_binding`. ANCHORED requires an exact trusted (tenant, size, root) and is never set by the simulator.
- `simulator.py`: synthetic traces, a serial writer with synthetic service times, the empirical s_B, cost accounting labelled SIMULATED, and per-batch validation.
- `verifier.py` (Engine K): offline orchestration of C01 Engines A–F and C02 Engines G–H over a **labelled prototype package model**. It covers SM-02, composition, external commitment comparison against supplied and trusted references, and the P04.01 Registry boundary. `external_live_read` is never VALID.
- `workflow.py`: a combined demonstration of all eleven engines (§7).

C01 (`../src`) and C02 (`../c02/src`) are imported, not copied or modified. No dependency was added.

## 4. Defects found and corrected during C03

Each defect was reproduced by a failing test, fixed in C03 code only, and kept as a regression test.

| ID | Engine | Found by | Defect | Fix | Regression evidence |
|---|---|---|---|---|---|
| D-J-1 | J | simulator property test | Adaptive policy fragmented batches while the serial writer was busy (it sealed on each wakeup) | accumulate while the writer is busy; seal at the dispatch decision (OD-J-1) | `test_regression_writer_busy_does_not_fragment_batches`, `test_regression_writer_busy_simulation_stays_bounded`, mutant J-writer-busy-fragmentation |
| D-I-1 | I | unit test | `evaluate_completeness` crashed (`list + tuple`) when only one gap state was present | `by_state.get(..., [])` | `test_regression_single_gap_state_does_not_crash` |
| D-I-2 | I | trust oracle | Wilson lower bound at k = 0 was 3e-21, not 0 (floating-point residue) | exact endpoints at k = 0 and k = n | `test_regression_wilson_exact_boundaries` |
| D-J-2 | J | batch oracle | `FixedSizePolicy` sealed up to the global cap instead of its own size when size < cap | `Policy.batch_limit(cap)`; fixed-size uses `min(size, cap)` | `test_regression_fixed_size_seals_exactly_size_items`, mutant J-fixed-size-limit |
| D-K-1 | K | malformed-input probe | A malformed chain entry raised `AttributeError` out of `verify_package` | malformed component → run FAILED, disposition FAILED_INPUT (OD-K-8) | `test_unreadable_inputs_fail_the_run` |
| (impl.) | workflow | integration test | Custody nodes in the demo lacked a subject | supplied the subject | `test_workflow.py` |
| (impl.) | K | adversarial test | Provenance MALFORMED was masked by NOT_VISIBLE | precedence corrected | test_14 / test_15 |

**Test-side corrections.** No engine change was involved. Seven test expectations were wrong and were fixed to match the canonical semantics:

- a gap-state name (`RESOLVED` → `DELAYED_RESOLVED`, the C02 enum);
- a reliability window (max_age 50 → 150, so the fixture lay inside the window it meant to test);
- a "score" text check, replaced by a key-name check (explanations may mention the word);
- one I-rule expectation;
- an EDF test (two batches are correctly sealed, not one);
- the held-scope correction, which the engine applies atomically and is now asserted as atomic (OD-J-4);
- a C02 `Edge` field name (`receipt_time`).

No security semantic was weakened to make a test pass.

## 5. Testing (verified)

### 5.1 C03 suite

| Run | Tests | Passed | Failed | Skipped | Time |
|---|---|---|---|---|---|
| Python 3.12 (venv) | 359 | 359 | 0 | 0 | 17.0 s |
| Python 3.13.18 (venv) | 359 | 359 | 0 | 0 | 11.9 s |
| Fresh isolated install, Python 3.12, `--require-hashes --no-deps` | 359 | 359 | 0 | 0 | 6.7 s |

The 359 tests are unique; the interpreter runs are not summed. By file:

| File | Tests |
|---|---|
| trust | 145 |
| trust_scenarios | 22 |
| risk | 17 |
| trustconfig | 24 |
| batching | 51 |
| simulator | 24 |
| verifier | 57 |
| workflow | 4 |
| edge_cases | 9 |
| c01_c02_isolation | 6 |

**Git-dependent tests, reported separately.** `test_c01_c02_isolation.py` has 6 tests. They check that the C01 and C02 source and test files are byte-identical to `f33b4de` and that the C03 package imports the repository's C01 and C02. All 6 ran and passed; none was skipped.

**Coverage (identical on 3.12 and 3.13):**

- statements 2180/2180 (100.00 %);
- branches 715/716 (99.86 %);
- combined 99.97 %.

The uncovered branch is `simulator.py` 186→193. That is the exhaustion exit of the bounded post-arrival loop (`for _ in range(1_000_000)`), a safety bound that no finite policy reaches.

**Directive trust scenarios.** All 12 are in `test_trust_scenarios.py`; outcomes are computed, not asserted constants:

1. fully supported evidence;
2. modified evidence (noncompensatory);
3. invalid signature;
4. untrusted key;
5. incomplete provenance;
6. missing expected evidence;
7. conflicting source assessments;
8. unavailable blockchain commitment;
9. high risk with valid integrity;
10. low risk with invalid integrity;
11. missing dimensions;
12. out-of-domain numeric inputs.

**Adversarial verification.** All 20 cases are in `test_verifier.py`, test_01..test_20. The outcomes below are computed by `verify_package` and cross-checked against the verifier oracle where one applies:

| # | Case | Computed result |
|---|---|---|
| 1 | single-byte evidence mutation (property over position and mask) | raw_sha256 INVALID / CONTENT_MISMATCH → FAILED_INVALID |
| 2 | modified manifest | manifest-bound checks INVALID; raw stays VALID → FAILED_INVALID |
| 3 | incorrect manifest hash | manifest_digest INVALID / CONTENT_MISMATCH → FAILED_INVALID |
| 4 | altered signature (property) | ed25519_signature INVALID (oracle agrees) → FAILED_INVALID |
| 5 | incorrect signing key | INVALID_SIGNATURE; signer_trust still VALID → FAILED_INVALID |
| 6 | missing key trust information | INDETERMINATE (TRUST_NOT_CONFIGURED / MISSING_REFERENCE) → UNRESOLVED; untrusted key → FAILED_UNTRUSTED |
| 7 | tampered Merkle proof (property) | merkle_inclusion INVALID → FAILED_INVALID |
| 8 | incorrect root | INVALID / ROOT_MISMATCH against trusted checkpoint; package-only root → UNTRUSTED |
| 9 | incorrect tree size | INVALID / TREE_SIZE_MISMATCH |
| 10 | mismatched trusted checkpoint | INVALID / CONTENT_MISMATCH; two conflicting trusted checkpoints → INDETERMINATE / CONFLICTING_EVIDENCE |
| 11 | broken hash chain | INVALID (oracle agrees) → FAILED_INVALID |
| 12 | truncated chain without a trusted head | MISSING / MISSING_REFERENCE → UNRESOLVED, never VERIFIED; with a trusted head → INVALID |
| 13 | reordered entries | INVALID (INVALID_REFERENCE; CONTENT_MISMATCH with trusted head) |
| 14 | missing provenance references | provenance_lineage MISSING → UNRESOLVED; custody_continuity MISSING |
| 15 | conflicting graph identities | INDETERMINATE / CONFLICTING_EVIDENCE → UNRESOLVED |
| 16 | missing sequence ranges | sequence_completeness MISSING with the exact gap ranges |
| 17 | incorrect external checksum | the three representation comparisons are all INVALID; registry_contract stays INDETERMINATE / CONTRACT_UNRESOLVED; INVALID only under an explicitly policy-scoped representation |
| 18 | incorrect external chain fingerprint | external_chain_identity INVALID / WRONG_CHAIN → FAILED_INVALID |
| 19 | missing external proof | MISSING / MISSING_EVIDENCE → UNRESOLVED |
| 20 | high trust score supplied alongside an invalid proof | FAILED_INVALID; the 0.999 score is listed under ignored producer assertions; Engine I proof gate PROOF_FAILED, interpretation BLOCKED_BY_DETERMINISTIC_FAILURE |

### 5.2 Independent oracles (verified)

Each oracle is an independent re-implementation. None calls the code under test.

| Oracle | Independent basis | Compared against |
|---|---|---|
| `trust_oracle.py` | Wilson score by closed form; noncompensatory decision table | `trust.evaluate_*`, `wilson_interval` |
| `merkle_oracle.py` | Recursive RFC 9162 MTH and PATH | Engine J roots and proofs, via C01 |
| `verifier_oracle.py` | `hashlib`, `rfc8785`, `cryptography` directly: raw, manifest, signature, RFC 9162 §2.1.3.2 inclusion, chain heads, composition | Engine K checks and disposition |
| `batch_oracle.py` | Unit-step brute-force scheduler | sealed batch contents and times |

All oracle comparisons pass on 3.12 and 3.13. Oracle disagreement found D-I-2 and D-J-2.

### 5.3 Property-based tests (verified)

There are 14 Hypothesis `@given` tests. They use a deterministic profile (`derandomize=True`, no example database, max_examples 300) and run inside the 359. Every one passes.

| Area | Property tests |
|---|---|
| Engine I | integrity vs independent decision table; proof gate vs oracle; completeness vs oracle; Wilson interval equals the quadratic roots; model outputs never change proof dimensions |
| trust store | time-window rules vs oracle |
| Engine J | fixed-size vs oracle; fixed-time vs oracle; adaptive vs brute-force oracle; conservation and scope isolation under random admit / correct / step / close sequences |
| Engine K | single-byte mutation; altered signature; tampered Merkle proof; composition vs oracle |

### 5.4 Mutation testing (verified)

`tools/mutation_check.py` applies 37 hand-specified semantic mutants of critical rules to a temporary copy; the repository is never modified. Breakdown:

- Engine I: 17 mutants. They cover the I, A, C, R and Q rules, the proof gate, model governance, and trust-store revocation and conflict.
- Engine J: 10 mutants.
- Engine K: 10 mutants.

The first run killed 36/37. The survivor, `K-sequence-untrusted-boundary`, showed that the tests did not assert untrusted or wrong-scope sequence checkpoints. Assertions were added to `test_sequence_policy_and_scope_controls` with no engine change. The final run on Python 3.13.18 killed **37/37** (scratchpad evidence: `mutation.json`, `mutation.log`; reproducible with the README command). The isolation test is excluded from mutant runs because it is git-state dependent.

## 6. Regression preservation (verified)

### 6.1 C01: 589 tests

589 passed on 3.12 and 589 passed on 3.13. No C01 file changed.

### 6.2 C02: 245 tests

On both 3.12 and 3.13, 244 passed and 1 failed. The failure is
`tests/test_c01_isolation.py::test_no_untracked_or_modified_file_outside_c02_paths` with the message
`tracked file changed:  M prototypes/mathematical-engines/c02/README.md`.

### 6.3 Cause of the C02 failure (verified by control)

That test is C02's git working-tree guard. It fails whenever any tracked file is modified, or any untracked file exists outside C02 paths. A control run was made in a throwaway clone under the scratchpad, never pushed:

- At clean `f33b4de`: C02 passed **245/245**.
- After copying in only the authorized README correction: the same single failure, 244/245.

The C03 untracked files would trip the same guard. All C02 engine tests pass, and the test was not modified, because the directive keeps it read-only. The guard is expected to pass once the working tree is clean, after an authorized commit. That was not exercised here.

## 7. Combined C01–C03 workflow (verified, offline)

`python -m veritrace_c03.workflow` runs all eleven engines over one synthetic world plus the P04.01 boundary:

1. synthetic evidence;
2. raw SHA-256;
3. JCS manifest digest;
4. Ed25519 sign and verify;
5. hash chain;
6. Merkle batching (two sealed batches, 8 items, conservation exact, state QUEUED, `simulated: true`, never ANCHORED);
7. provenance;
8. missing-evidence analysis;
9. trust vector;
10. independent verification;
11. controlled single-byte tampering and re-evaluation.

| Stage | Computed result |
|---|---|
| clean package | all 17 checks VALID or NOT_APPLICABLE → VERIFIED_IN_DECLARED_SCOPE; trust I/A/C VERIFIED, Q ASSESSED, proof gate PROOF_VERIFIED_IN_SCOPE |
| tampered evidence byte | raw_sha256 INVALID / CONTENT_MISMATCH → FAILED_INVALID; proof gate PROOF_FAILED; BLOCKED_BY_DETERMINISTIC_FAILURE; the synthetic ML "INTEGRITY_VERIFIED" assertion is listed as ignored |
| Registry boundary (17 preserved P04.01 commitments) | stored text 17/17, original bytes 16/17, RFC 8785 2/17; `registry_contract` INDETERMINATE / CONTRACT_UNRESOLVED 17/17; approved representation: none; no live read |

Measured demo latency is p50 13.7 ms and p95 22.2 ms (§8.1).

## 8. Performance (measured) and simulation (SIMULATED)

### 8.1 Environment

| Item | Value |
|---|---|
| Interpreter | CPython 3.13.18 (GCC 13.3.0) |
| CPU and memory | Intel Xeon @ 2.30 GHz, 4 logical CPUs, 16.47 GB RAM |
| OS | Linux 6.18 |
| Timer | `time.perf_counter` |
| Isolation | one child process per measurement, with `PYTHONHASHSEED=0` |
| Concurrency | no test suite ran during measurements |
| Seed | 49211 |
| Baseline | uncommitted C03 sources pinned by SHA-256 in the JSON; the hashes were re-checked against the working tree after the runs and are unchanged |
| Repetitions | variability is reported as stdev and as min–max across repetitions |
| Save mode | incremental (one write per case) |

These are single-machine prototype figures. Nothing is extrapolated to the integrated system.

**Engine I, `evaluate_trust`** (200 samples, 10 supplied checks):

| History records | p50 ms | p95 ms | tracemalloc peak |
|---|---|---|---|
| 100 | 0.46 | 0.52 | 97.6 KB |
| 1,000 | 2.40 | 2.52 | — |
| 10,000 | 23.5 | 29.8 | 3.8 MB |
| 100,000 | 294.9 | 319.2 | 37 MB |

At history 1,000:

- 100 checks: p50 3.11 ms, p95 4.58 ms.
- 1,000 checks: p50 8.94 ms, p95 10.5 ms.

Explanation `to_dict` takes about 0.009–0.016 ms.

Time grows linearly with history. A cProfile run at history 10,000 attributes about 65 % (0.385 of 0.594 s over 5 runs) to the input snapshot digest: the JSON projection plus C01 RFC 8785 canonicalization plus SHA-256. That digest binds each assessment to its exact inputs. It is a deliberate integrity cost, not a defect, and was not optimised.

**Engine J**

Adaptive decision over a scope queue of 10 to 1,000,000 pending items: p50 0.0011–0.0014 ms, p95 ≤ 0.0019 ms. The decision does not grow with queue length: it uses running sums plus an earliest-deadline heap with amortised lazy deletion.

End-to-end batching at cap 256 (admission, sealing, C01 roots and all inclusion proofs), 3 repetitions:

| Items | Items/s | Total s | Merkle s | Proofs s |
|---|---|---|---|---|
| 1,000 | 91.9 k | | | |
| 10,000 | 90.2 k | | | |
| 100,000 | 84.0 k | 1.19 | | |
| 1,000,000 | 72.7 k (range 72.1–75.0 k) | 13.7 | 1.27 | 1.12 |

Pending admission state costs about 408–477 bytes per item (446.7 MB at 1 M pending; child RSS 1.42 GB).

Merkle at 65,536 leaves: build 0.071 s, all proofs 0.099 s, verify inclusion p50 0.013 ms, 16 proof nodes maximum.

**Engine K, `verify_package`**:

| Synthetic world size | p50 ms | p95 ms | tracemalloc peak |
|---|---|---|---|
| 8 | 1.83 | 2.38 | 263 KB |
| 64 | 11.1 | 11.4 | |
| 512 | 90.9 | 99.7 | |
| 2,048 | 387.5 | 419.4 | 61.7 MB |

P04.01 boundary over 17 fixtures: p50 5.77 ms, p95 6.53 ms.

**Combined demo:** p50 13.7 ms, p95 22.2 ms.

### 8.2 Static versus adaptive batching (SIMULATED)

**Setup:**

- Traces: synthetic, 20,000 items (2,000 for sparse; 100,000 for large_bounded); relative deadline 5,000 ms.
- Writer: a single serial writer.
- Service time: synthetic, 1,000 ms + exponential jitter with mean 100 ms.
- s_B: 1,468 ms, the empirical p99 of 10,000 synthetic samples (OD-J-7).
- Cap: 256.
- Cost: 1.0 per anchoring operation + λ·Σ completion ms, with λ = 1e-3 unless swept. These are arbitrary units, **not Compellio prices**.

**Policies:**

| Policy | Rule |
|---|---|
| fixed-size | 256 items |
| fixed-size-64 | 64 items |
| fixed-time | 1,000 ms period, deliberately shorter than the mean service time |
| fixed-time-2000 | 2,000 ms period, above s_B |
| adaptive-deadline | λ = 0: EDF deadline trigger only |
| adaptive-cost | λ = 1e-3 |

The two extra static comparators (`fixed-size-64`, `fixed-time-2000`) were added in a simulation-only re-run so that static policies were not represented only by poorly tuned settings. The 37 cases common to both runs were identical field by field, which also confirms determinism.

In **every** one of the 52 runs:

- conserved = true;
- backpressure refusals = 0;
- **anchoredStates = 0**: no simulated batch was ever reported as anchored.

Per-batch validation (root and every proof re-checked, single scope, ordering) ran on the 46 runs of at most 20,000 items, with 0 invalid batches. The six large_bounded (100k) runs skip per-batch validation for time and report conservation only.

"Misses" counts items whose simulated confirmation came after their absolute deadline. "Infeasible" counts items admitted with an explicit ACCEPTED_DEADLINE_INFEASIBLE status.

| Pattern | Policy | Batches | p50 ms | p95 ms | Misses | Infeasible | Cost |
|---|---|---|---|---|---|---|---|
| steady | adaptive-cost | 370 | 1,642 | 2,180 | 0 | 0 | 33,282 |
| steady | adaptive-deadline | 114 | 2,864 | 4,467 | 11 | 0 | 57,350 |
| steady | fixed-size-64 | 313 | 1,740 | 2,403 | 0 | 0 | 35,275 |
| steady | fixed-time-2000 | 200 | 2,097 | 3,002 | 0 | 0 | 42,167 |
| steady | fixed-size | 79 | 3,640 | 6,010 | 4,724 | 0 | 73,158 |
| steady | fixed-time | 395 | 15,117 | 28,421 | 17,239 | 18,660 | 312,272 |
| bursty | **fixed-time** | **100** | 1,959 | **2,246** | 0 | 0 | 38,514 |
| bursty | adaptive-cost | 175 | 2,024 | 2,482 | 0 | 0 | **38,134** |
| bursty | fixed-time-2000 | 100 | 2,925 | 3,145 | 0 | 0 | 52,990 |
| bursty | adaptive-deadline | 100 | 4,174 | 4,628 | 0 | 0 | 67,891 |
| bursty | fixed-size-64 | 313 | 3,533 | 9,737 | 6,174 | 9,923 | 89,062 |
| bursty | fixed-size | 79 | 2,380 | 15,191 | 6,675 | 0 | 91,691 |
| sparse | adaptive-cost | 1,343 | 1,932 | 2,252 | 0 | 0 | 4,957 |
| sparse | fixed-time | 1,300 | 2,032 | 2,290 | 0 | 0 | 5,179 |
| sparse | fixed-time-2000 | 995 | 3,003 | 3,239 | 0 | 0 | 6,191 |
| sparse | adaptive-deadline | 711 | 3,880 | 4,720 | 11 | 0 | 7,737 |
| sparse | fixed-size-64 | 32 | 62,315 | 133,205 | 1,910 | 0 | 128,612 |
| sparse | fixed-size | 8 | 252,347 | 480,904 | 1,982 | 0 | 509,551 |
| rate_change | adaptive-cost | 1,244 | 1,649 | 2,214 | 0 | 0 | 34,390 |
| rate_change | fixed-time-2000 | 659 | 1,983 | 3,023 | 0 | 0 | 41,218 |
| rate_change | adaptive-deadline | 395 | 2,243 | 4,457 | 20 | 0 | 51,050 |
| rate_change | fixed-time | 1,243 | 3,749 | 9,975 | 7,337 | 10,791 | 96,350 |
| rate_change | fixed-size | 79 | 7,463 | 24,674 | 11,262 | 0 | 196,061 |
| rate_change | fixed-size-64 | 313 | 5,926 | 71,184 | 11,836 | 7,435 | 371,169 |
| mixed_urgency | adaptive-cost | 371 | 1,641 | 2,185 | 348 | 1,705 | 33,278 |
| mixed_urgency | adaptive-deadline | 366 | 1,647 | 2,209 | 336 | 1,678 | 33,498 |
| mixed_urgency | fixed-size-64 | 313 | 1,747 | 2,417 | 612 | 1,492 | 35,453 |
| mixed_urgency | fixed-time-2000 | 200 | 2,096 | 3,009 | 1,058 | 891 | 42,186 |
| mixed_urgency | fixed-size | 79 | 3,642 | 6,013 | 5,911 | 357 | 73,183 |
| mixed_urgency | fixed-time | 396 | 15,008 | 28,440 | 17,499 | 18,780 | 310,785 |
| independent_scopes (16) | fixed-size-64 | 320 | 13,269 | 24,363 | 17,732 | 7,937 | 268,864 |
| independent_scopes (16) | adaptive-deadline | 384 | 18,061 | 30,209 | 19,342 | 17,051 | 361,772 |
| independent_scopes (16) | adaptive-cost | 384 | 18,109 | 30,165 | 19,349 | 17,262 | 363,195 |
| independent_scopes (16) | fixed-size | 84 | 42,694 | 80,244 | 19,263 | 924 | 856,996 |
| independent_scopes (16) | fixed-time-2000 | 2,758 | 1.32 M | 2.50 M | 19,970 | 19,870 | 26.3 M |
| independent_scopes (16) | fixed-time | 4,842 | 2.46 M | 4.66 M | 19,983 | 19,931 | 49.2 M |
| large_bounded (100k) | adaptive-cost | 1,826 | 1,652 | 2,207 | 0 | 0 | 167,459 |
| large_bounded (100k) | fixed-size-64 | 1,563 | 1,764 | 2,433 | 0 | 0 | 178,538 |
| large_bounded (100k) | fixed-time-2000 | 995 | 2,110 | 3,014 | 0 | 0 | 211,930 |
| large_bounded (100k) | adaptive-deadline | 566 | 2,878 | 4,478 | 71 | 0 | 288,196 |
| large_bounded (100k) | fixed-size | 391 | 3,646 | 6,018 | 23,705 | 0 | 366,233 |
| large_bounded (100k) | fixed-time | 1,969 | 79,514 | 152,253 | 97,239 | 98,660 | 7.99 M |

**λ sweep (adaptive, SIMULATED):**

| Pattern | λ | Batches | p95 ms | Misses |
|---|---|---|---|---|
| steady | 0 | 114 | 4,467 | 11 |
| steady | 1e-5 | 201 | 3,013 | 0 |
| steady | ≥ 1e-4 | 370 | ≈ 2,180 | 0 |
| sparse | ≤ 1e-4 | 711–715 | ≈ 4,715 | 11 |
| sparse | 1e-3 | 1,343 | 2,252 | 0 |
| sparse | 1e-2 | 1,696 | 2,120 | 0 |

**Findings, including where static policies win.** All findings are SIMULATED.

1. **Static policies win in several cases:**
   - In *bursty*, fixed-time (1,000 ms) has the best p95 (2,246 vs 2,482 ms) with fewer anchoring operations (100 vs 175). Its total cost is within 1 % of adaptive-cost.
   - In *sparse*, fixed-time matches adaptive-cost (p95 2,290 vs 2,252; 1,300 vs 1,343 batches).
   - In *independent_scopes*, fixed-size-64 has the lowest latency and cost of all policies.
   - A well-tuned fixed-time-2000 meets every deadline with **fewer anchoring operations** than adaptive-cost in steady, sparse, rate_change and large_bounded (200 vs 370, 995 vs 1,343, 659 vs 1,244, 995 vs 1,826), at about 0.8 s higher p95.
   - Fixed-size-256 always has the fewest anchoring operations.
2. **Adaptive-cost** never had the worst result. It had zero misses in every single-scope pattern without per-pattern tuning, the lowest p95 in steady, rate_change, mixed_urgency and large_bounded, and the lowest total cost in steady, bursty, sparse, rate_change, mixed_urgency and large_bounded. Its advantage is **robustness without tuning**, not dominance.
3. **Adaptive-deadline (λ = 0)** minimizes anchoring operations subject to the deadline rule. It had 11, 11, 20 and 71 misses (steady, sparse, rate_change, large_bounded). A per-batch diagnostic shows that **every** such miss occurred in a batch whose sampled service time exceeded s_B. s_B is a p99 bound, so about 1 % of services exceed it. No miss came from the scheduling decision itself. A guard above zero or a higher bound quantile trades batches for safety. That is a PD-08 decision.
4. **Static parameters are fragile.** Fixed-time (1,000 ms) collapses under steady, rate_change and large loads because its period is shorter than the mean service time, so the serial writer saturates. Fixed-size collapses on sparse traffic: p95 481 s, waiting for 256 items. Fixed-size-64 fails on bursty and rate_change.
5. **Writer saturation dominates multi-scope load.** With 16 independent scopes and one serial writer, every policy misses most deadlines (the infeasible counts show it at admission). This is a capacity result, not a policy result; per-scope timers make it worse. It needs a P17 / PD-08 decision on parallel guarded writers or admission control. Batching policy alone cannot meet this load.
6. **Mixed urgency.** Both adaptive policies flag about 1,700 urgent items as infeasible at admission (their 1,000 ms deadline is below s_B) and still miss 336–348. Fixed policies miss more. Only a lower service bound or priority dispatch could help, and both are outside C03.
7. In the simulation record, `utilization` means **mean batch fill** (size / cap). It is not writer utilization.

## 9. Dependency vulnerability assessment (PARTIAL)

One bounded attempt was made. Only public package names and versions were sent. No dependency was modified and no tool was installed.

| Source | Result |
|---|---|
| PyPI JSON `vulnerabilities` field, 13 pinned packages: cffi 2.1.1, colorama 0.4.6, coverage 7.18.0, cryptography 51.0.1, hypothesis 6.170.28, iniconfig 2.3.1, packaging 26.4, pluggy 1.7.0, pycparser 3.12, Pygments 2.21.0, pytest 9.2.0, rfc8785 0.1.4, sortedcontainers 2.4.0 | 0 advisories returned for each |
| OSV API (`api.osv.dev`) | refused by the environment proxy (CONNECT 403); not bypassed |
| Bundled OpenSSL in the cryptography 51.0.1 wheel (observed `OpenSSL 4.1.1 1 Dec 2026`) | **not assessed**: no reachable advisory source |

Status: **PARTIAL**. A single source returning zero advisories is not evidence that no vulnerabilities exist. **C01-17 remains PARTIAL.**

## 10. Reproducibility

- One fresh install from `/usr/bin/python3.12` with `--require-hashes --no-deps` against the existing pinned requirements: 359/359 passed.
- Deterministic Hypothesis profile; fixed seeds for traces, service times and keys.
- The simulation re-run reproduced all 37 overlapping cases exactly.
- Benchmarks record the C03 source hashes and git HEAD.
- Commands are in `c03/README.md`.

## 11. Open design decisions

C03 adds 24 open decisions, each with an ID, source, question, assumption, impact, owner and required evidence (handoff §6):

- OD-I-1..8: state names, precedence, Wilson parameters, quality rules, completeness boundary, gate names, risk calibration, model-input governance.
- OD-J-1..7: online rule, leaf order, partition key, HELD correction, backpressure, final partial batch, s_B.
- OD-K-1..9: dispositions, package format, raw-digest field, P04 version index, external reference basis, Registry representation, single trusted endpoint, malformed input, revoked key with untrusted time.

Carried forward unchanged:

- C01: OD-JCS-1, OD-MERKLE-1/2, OD-ED-1, OD-CHAIN-1.
- C02: 16 ODs and 3 SDs.
- C01-07: signed checkpoint encoding, PARTIAL.
- C01-17: audit, PARTIAL.
- PD-04 and PD-08: open, not resolved.
- Registry checksum representation: unresolved.

## 12. Acceptance criteria C03-01..30

| ID | Criterion | Result | Evidence |
|---|---|---|---|
| C03-01 | Approved C02 baseline verified | PASS | HEAD `f33b4de`; clean-clone C02 245/245; isolation tests confirm C01/C02 files are byte-identical to the baseline |
| C03-02 | Branch and file ownership preserved | PASS | branch `research/veritrace-mathematics`; `git status`: only `c03/` (31 files), five C03 / Package C documents in `docs/cloud/package-c/`, and the authorized C02 README line |
| C03-03 | Canonical mathematical definitions mapped | PASS | §1 |
| C03-04 | Multidimensional trust assessment implemented | PASS | `trust.py`; 145 + 22 tests |
| C03-05 | Integrity and authenticity remain distinct | PASS | signature checks feed A only (`test_integrity_mapping_for_trust_excludes_signature_and_irrelevant_checks`); scenarios 03/04 |
| C03-06 | Completeness and uncertainty represented correctly | PASS | distinct MISSING / UNKNOWN / CONFLICTING / INDETERMINATE; C from Engine H with a trusted-boundary rule; separate uncertainty components; scenarios 05/06/07/11 |
| C03-07 | Deterministic cryptographic failures cannot be overridden | PASS | proof gate; scenarios 02/10; adversarial 20; mutants I-failed-not-dominant, X-non-synthetic-model-accepted, P-untrusted-gate-skipped killed |
| C03-08 | Operational risk remains distinct from evidence trust | PASS | `risk.py`; scenarios 09/10; no trust field in RISK and vice versa |
| C03-09 | Evidence-supported explanations implemented | PASS | rule IDs, reasons and evidence refs per dimension; explanation tests |
| C03-10 | Trust model tested against independent oracles | PASS | `trust_oracle.py`; found D-I-2 |
| C03-11 | Adaptive batching implemented within defined policy scope | PASS | `batching.py`; canonical constraint and serial writer; parameters EXPERIMENTAL; PD-08 open; optimality not claimed (OD-J-1) |
| C03-12 | Batch conservation and scope invariants verified | PASS | property tests; conservation true in all 52 simulation runs; 0 invalid batches in the 46 per-batch-validated runs; mutants J-tenant-not-partition, J-conflict-as-duplicate killed |
| C03-13 | Merkle roots and proofs verified | PASS | independent RFC 9162 oracle; per-batch validation |
| C03-14 | Static and adaptive policies compared reproducibly | PASS | §8.2; deterministic re-run identical; static wins reported |
| C03-15 | Simulated costs distinguished from genuine external costs | PASS | SIMULATED labels, arbitrary units, no prices; anchoredStates 0; mutant J-simulated-anchored killed |
| C03-16 | Offline independent verification orchestrator implemented | PASS | `verifier.py` over a labelled prototype input model (P24 format open, OD-K-2) |
| C03-17 | Trusted reference assumptions enforced | PASS | package-supplied roots, heads and keys → UNTRUSTED; basis mandatory; mutants K-untrusted-root-accepted, K-package-key-trusted, K-asserted-external-trusted killed |
| C03-18 | Malformed and tampered evidence rejected | PASS | 20 adversarial cases; FAILED_INPUT for malformed components (D-K-1) |
| C03-19 | Missing or unavailable commitments produce appropriate uncertainty | PASS | MISSING / UNAVAILABLE → UNRESOLVED; outage never tampering (mutant K-outage-as-tampering killed) |
| C03-20 | Registry checksum discrepancy preserved | PASS | 17/17, 16/17, 2/17 reproduced; registry_contract INDETERMINATE 17/17; no representation selected |
| C03-21 | Combined C01–C03 demonstration executed | PASS | §7 |
| C03-22 | Automated and property-based tests executed | PASS | 359/359 on 3.12, 3.13 and the fresh install; 14 property tests |
| C03-23 | Independent reference oracles included | PASS | four oracles (§5.2) |
| C03-24 | Actual performance measurements collected | PASS | §8.1; `C03_BENCHMARK_RESULTS.json` |
| C03-25 | Python compatibility verified | PASS | 3.12 and 3.13.18: 359/359, identical coverage |
| C03-26 | C01 and C02 regression suites preserved | **PARTIAL** | C01 589/589 on both interpreters. C02 244/245 in this working tree: the C02 git-state guard fails because of the authorized README edit and the untracked C03 files. A clean-clone control gives 245/245. No C01/C02 test was modified. |
| C03-27 | Dependency security limitations accurately documented | PASS | §9 documents the limitation; the audit itself remains PARTIAL |
| C03-28 | Reproducible isolated setup established | PASS | fresh hashed install, 359/359; README commands |
| C03-29 | Integration and open-decision handoff prepared | PASS | `C03_INTEGRATION_HANDOFF.md`, `PACKAGE_C_CUMULATIVE_HANDOFF.md` |
| C03-30 | Canonical architecture preserved without unauthorized phase completion | PASS | no canonical document changed; no P17/P22/P24/P32, EXP or BB completion claimed |

Totals: **29 PASS, 1 PARTIAL, 0 FAIL, 0 BLOCKED, 0 NOT_VERIFIED.**

## 13. Known limitations

- The prototype package model is not the P24 format. Adapters are required.
- No live Registry or chain read. External checks compare supplied observations with trusted recorded references (single source; OD-K-5).
- Signature envelope, key distribution, rotation and revocation are not decided (PD-04). Batch thresholds are not decided (PD-08).
- Simulated batching uses synthetic service times. Real confirmation-time and cost distributions are needed before any policy choice.
- All state is in memory. About 450 bytes per pending item; the trust input digest is linear in history.
- Custody attestation encoding is unspecified; `custody_attestation` reports INDETERMINATE.
- Dependency audit is PARTIAL; the bundled OpenSSL is unassessed.

## 14. Next required action

Developer review of C03, then explicit authorization to commit and push C03, the C02 README correction and these documents to `research/veritrace-mathematics`. No other package is begun.
