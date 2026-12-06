# D01 publication record

**Directive:** CLAUDE.D01.PUBLICATION.

This record was written **before** the candidate commit. It records the branch decision, the inventory, the security and licence review, and the verification performed before the commit. The clean-checkout verification of the exact commit, and the remote verification, run after this file is committed. Their results are reported separately in the publication response, not here. Nothing in this file claims that those later checks passed.

## 1. Branch decision

| Item | Value |
|---|---|
| Preferred branch | `research/veritrace-scientific-validation` |
| Actual publication branch | `claude/nice-dirac-5rvncf` (the developer explicitly authorized this fallback) |
| Reason | The cloud session is bound to its assigned branch `claude/nice-dirac-5rvncf` and may push to no other branch without separate permission. The directive authorizes this fallback "if the session requires its assigned Claude branch". Publication goes to exactly one remote branch. |
| Canonical baseline | `28968c9e35f5a7b7231825e94e3bf8bea0950558`. It is the local `HEAD`, `origin/main` and `origin/feature/veritrace-v0-foundation`. |
| Remote state before publication | `claude/nice-dirac-5rvncf` was absent on the remote. Other refs: `main` and `feature/veritrace-v0-foundation` at `28968c9e`, `feature/veritrace-frontend` at `25e2f4cb`, `research/veritrace-llm` at `caf6a234`, `research/veritrace-mathematics` at `abc5b7a4`, `research/veritrace-ml` at `80025044`, `research/veritrace-nlp` at `0326e45d`. No concurrent B03.01 or Codex update was observed. Nothing is merged. |
| Repository visibility | `private: true` (GitHub API) |

## 2. Authorized file inventory

**127 files in total. Every file is new, and no tracked file is modified.**

| Group | Files |
|---|---|
| D01 implementation in `prototypes/validation/scientific/` (verified inventory) | 116 |
| D01 documents in `docs/cloud/package-d/d01/` (verified inventory) | 10 |
| This publication record, added under CLAUDE.D01.PUBLICATION | 1 |

### Implementation files by directory

| Directory | Files | Content |
|---|---|---|
| `src/veritrace_d01/` | 44 | package, oracles, experiments, engine drivers |
| `tests/` | 15 | 197 tests |
| `configs/` | 13 | 12 harness configurations and 1 formal-request example |
| `schemas/` | 2 | |
| `tools/` | 1 | mutation check |
| `runs/` | 36 | 35 retained D01 evidence files and their SHA-256 list |
| root files | 5 | `README.md`, `pyproject.toml`, `requirements.lock`, `requirements-dev.lock`, `.gitignore` |

Excluded by `.gitignore` and absent from the candidate:

- `__pycache__/`
- `.coverage`, `.hypothesis/` and `.pytest_cache/` (these contained local paths and were deleted before the commit)
- `runs/scratch/` (Package C extraction and mutation copies)
- `.venv*/`

## 3. Security and licence review

| Check | Result |
|---|---|
| Credentials, API keys, tokens, private keys | None found. Pattern scan covered PEM private keys, AWS/GitHub/OpenAI/Slack token formats, and `api_key`/`password`/`secret`/`token` assignments. |
| Ed25519 keys | Test-only keys derived deterministically in code from SHA-256 of `"D01-TEST-KEY/<label>"`. They are not secrets and protect nothing. |
| Personal information, developer-machine paths | None found (scan for e-mail patterns, `/home/`, `/root/`, `/tmp/claude`, Windows user paths) |
| Binary files, model weights, raw external datasets | None. All 127 files are text or JSON, about 1.9 MB in total. |
| Private evidence and threat intelligence | None. CTI fixtures use only documentation-reserved addresses (RFC 5737, RFC 3849) and example domains. |
| Temporary environments and caches | Excluded (see §2) |
| Third-party vectors | **Not redistributed.** At runtime D01 reads Package C's published vectors from git objects at `abc5b7a4` and verifies the SHA-256 recorded in its `PROVENANCE.json`. All three sources are Apache-2.0: cyberphone json-canonicalization, transparency-dev merkle, C2SP Wycheproof. Retained results contain only vector names, SHA-256 values and counts. |
| Constants embedded in source | FIPS 180-2 SHA-256 example digests (US government publication) and the RFC 8032 §7.1 TEST 1 values. Both are short factual test values with their source cited. |
| Historical package references | Commit identifiers, document paths and SHA-256 values only. No Package A, B or C content is copied. |
| Dependency lock files | Kept: hash-pinned, binary wheels only, reused from Package C |

## 4. Acceptance results

### Historical results (CLAUDE.D01, preserved unchanged in `D01_RESULTS.json`)

32 PASS, 2 PARTIAL. The PARTIAL criteria were D01-01 (branch name) and D01-30 (dependency audit).

### Reconciled results (CLAUDE.D01.PUBLICATION)

| Criterion | Historical | Reconciled | Basis |
|---|---|---|---|
| D01-01 "Approved branch and baseline verified" | PARTIAL | **PASS** | The developer explicitly approved `claude/nice-dirac-5rvncf`, and the session requires it. The baseline `28968c9e` is verified as the commit's parent. No other prerequisite of the criterion is unmet. |
| D01-30 "Dependencies and reproducibility assessed" | PARTIAL | **PARTIAL** | The dependency-security assessment is still incomplete (§6). |
| All other criteria | PASS | PASS | unchanged |

**Reconciled count: 33 PASS, 1 PARTIAL.** Each PASS applies only to its D01 criterion, never to a formal scientific experiment.

## 5. Verification performed before the commit

All of the following come from the D01 run in this workspace and are retained in `prototypes/validation/scientific/runs/d01-evidence/`.

**Tests and harnesses**
- 197 tests passed on Python 3.12.3 and on Python 3.13.18. The suite was re-run on 3.12.3 after the documents were written: 197 passed.
- 12/12 harnesses PASS. 67/67 deliberate faults detected. 24/24 mutants killed on both interpreters.
- `verify-manifest` OK for 12/12 on both interpreters. `resultDigest` values are identical across interpreters.

**Coverage**
- Statements 97.1%, branches 94.45%.

**Inventory and security**
- The inventory, secret scan, path scan and licence review in §3.

## 6. Dependency-audit limitations (unchanged)

| Item | Status |
|---|---|
| Pinned packages | 13, hash-pinned |
| PyPI advisories | 0 reported, none yanked |
| Positive control | `cryptography` 3.3.1 shows 22 advisories, so the method detects known advisories |
| OSV database | Blocked by the network proxy (HTTP 403). Network access was not widened. |
| pip-audit | Not executed |
| Bundled OpenSSL 4.1.1 | Not assessed |

The dependency audit is **not complete**.

## 7. Reference-engine comparison

| Experiment | Package C engine (commit `abc5b7a4`, extracted read-only) | Agreement |
|---|---|---|
| EXP-01 | engine A, raw SHA-256 | 37/37 |
| EXP-02 | engine B, JCS via the `rfc8785` package | 50/51 |
| EXP-03 | engine F, Ed25519, signature dimension only | 68/68 |
| EXP-04 | engine E, Merkle inclusion, comparable trust inputs only | 373/373 |
| **Total** | | **528/529** |

### OD-JCS-1 (unresolved, preserved)

| Item | Value |
|---|---|
| Case | `EXP02-0027`, stratum `numbers` |
| Input | `{"n":[1E21,1e20,0.000001,1e-7,-0,0.1,100.0,4.50,9007199254740993,333333333.33333329]}` |
| D01 oracle | Accepts the input and canonicalizes it to `{"n":[1e+21,100000000000000000000,0.000001,1e-7,0,0.1,100,4.5,9007199254740992,333333333.3333333]}`, SHA-256 `9a4314f3e02be8490901c49d42cb393823c7036a9a9d28a6ebc0fdd2e4744c49` |
| Engine B | Returns `{"accepted": false, "reason": "UnsupportedValue"}`. The underlying `rfc8785` 0.1.4 raises `IntegerDomainError` because 9007199254740993 exceeds the safe-integer domain. |

**Why this is unresolved.** RFC 8785 requires I-JSON input. I-JSON (RFC 7493 §2.2) says numbers beyond IEEE-754 double precision SHOULD NOT appear, but it does not require rejecting them. Both behaviours are therefore defensible. The specification owner must decide. Neither the expected outcome nor Package C was changed.

**Limits of the comparison.**
- Agreement on a finite set of cases does not establish universal correctness of either implementation.
- EXP-03 and EXP-04 compare only the dimensions both implementations expose.

## 8. Holdout protection

- The six registered opened-holdout digests are preserved (B01 ×2, B02 ×2, B03, B03-EVAL-2). Any dataset with one of these digests is rejected.
- Not reopened or rerun: the B01 holdout, the B03 holdout and B03-EVAL-2. B03-EVAL-3 inputs and reference answers were not accessed.
- **Answer non-disclosure, verified in code.** Each target receives only `{"caseId", "input"}` (`Case.public()`). `assert_public` rejects inputs that carry answer-bearing field names. Expected answers stay in the parent process, under a salted commitment, until every target has run. The commitment is re-verified when the answers are revealed and again by `verify-manifest`.
- **This is a local, digest-based guard, not independent evaluation isolation.**
  - Targets run from the same source tree, which also contains the deterministic generators and the seed.
  - A holdout that is not registered cannot be recognized.
  - Genuine isolation needs an evaluator-controlled environment (see `D01_INDEPENDENT_EVALUATOR_GUIDE.md`).

## 9. Reproducibility scope

- The `resultDigest` covers inputs, expected-answer digests, per-case outputs and verdicts, counts, failures and timeouts.
- Excluded from the digest, but still published:
  - wall-clock and RSS timings;
  - the random seal salt and commitment (re-verified separately);
  - the EXP-12 benchmark `measurements` block.
- No outcome field is excluded.
- Tested only on Linux with Python 3.12 and 3.13.
- **The worker resource limits are not a complete security sandbox.**
  - Workers use POSIX `RLIMIT_AS`, `RLIMIT_CPU`, a separate session and a wall-clock timeout, so they do not run on Windows.
  - There is no filesystem, network or syscall isolation.
  - Run only trusted implementations under the harness.

## 10. Formal experiment status and prerequisites

**All twelve formal integrated-product experiments remain BLOCKED.** A harness PASS is not a formal PASS. Neither P36 nor any release gate is complete.

Prerequisites before any formal run:
- an integrated product target;
- approved preregistered thresholds;
- qualified datasets. DS01–DS08 are metadata-verified, not newly qualified, and DS09 CEIB is still proposed.
- genuine Registry and BCBCTI access where required;
- an independent evaluator.

Limitations that stay in force:
- EXP-06 uses only a labelled mock Registry.
- EXP-08 uses placeholder SOC rules.
- In EXP-07, the checker and the reference implementation share classification code.

None of these components is independent production validation. The per-experiment prerequisites are in `D01_INTEGRATION_HANDOFF.md`.

## 11. Remaining scientific decisions (28, unchanged)

OD-JCS-1, PD-04, OD-ED-1, OD-MERKLE-1, OD-MERKLE-2, OD-A04-03, OD-A04-04, PD-08, OD-H-1..9, OD-G-1..6, OD-PROV-1, OD-SOC-1, OD-SOC-2, OD-SOC-3, OD-CTI-1, OD-CTI-2, OD-CTI-3, PD-06, PD-07, OD-ML-1, OD-ML-2, OD-NLP-1, OD-RAG-1, OD-RAG-2, OD-PERF-1, OD-PERF-2, OD-PERF-3, OD-STAT-1.
