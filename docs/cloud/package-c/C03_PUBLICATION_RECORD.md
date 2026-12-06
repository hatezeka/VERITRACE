# CLAUDE.C03 Publication Record

| Item | Value |
|---|---|
| Directive | CLAUDE.C03.PUBLICATION (developer authorization, 2026-12-06) |
| Repository | `hatezeka/VERITRACE` (private) |
| Branch | `research/veritrace-mathematics` |
| Expected parent | `f33b4de287b259dfe0cd3af461bb7ed2df11c556`, verified as the local HEAD and as the remote branch head before committing |
| Protected branches (remote, before publication) | `main` and `feature/veritrace-v0-foundation` both at `28968c9e35f5a7b7231825e94e3bf8bea0950558`; not touched |
| Accepted status | C03 accepted as preliminary engineering evidence, with 29 PASS and 1 PARTIAL (C03-26) |

This record is committed with the C03 candidate commit. Sections 1–6 describe checks made **before** committing. Section 7 holds the clean-commit regression gate, which can only run **after** the commit exists. Sections 7–12 were added by the documentation-only commit after the gate ran; no result is claimed in advance.

## 1. Reviewed inventory (38 files)

| Group | Files |
|---|---|
| C03 source (`prototypes/mathematical-engines/c03/src/veritrace_c03/`) | `batching.py`, `common.py`, `risk.py`, `simulator.py`, `trust.py`, `trustconfig.py`, `verifier.py`, `workflow.py` (8) |
| C03 tests and oracles (`c03/tests/`) | `conftest.py`, `helpers.py`, `test_batching.py`, `test_c01_c02_isolation.py`, `test_edge_cases.py`, `test_risk.py`, `test_simulator.py`, `test_trust.py`, `test_trust_scenarios.py`, `test_trustconfig.py`, `test_verifier.py`, `test_workflow.py`, `oracles/__init__.py`, `oracles/batch_oracle.py`, `oracles/merkle_oracle.py`, `oracles/trust_oracle.py`, `oracles/verifier_oracle.py` (17) |
| C03 tools and benchmark | `benchmarks/run_benchmarks.py`, `tools/mutation_check.py` (2) |
| C03 configuration | `.gitignore`, `README.md`, `pyproject.toml`, `requirements.txt` (4) |
| Reports (`docs/cloud/package-c/`) | `CLAUDE.C03_ENGINEERING_REPORT.md`, `C03_RESULTS.json`, `C03_BENCHMARK_RESULTS.json`, `C03_INTEGRATION_HANDOFF.md`, `PACKAGE_C_CUMULATIVE_HANDOFF.md`, `C03_PUBLICATION_RECORD.md` (6) |
| Authorized existing-file change | `prototypes/mathematical-engines/c02/README.md`: one line, "22 semantic mutants" → "24 semantic mutants" (1) |

The C03 package therefore has 31 files: 8 source, 17 tests and oracles, 2 tools, 4 configuration. With the six reports and the README line, the commit carries 38 files.

Not included, because they are ignored by `c03/.gitignore`: `.hypothesis/`, `.pytest_cache/`, `__pycache__/` and coverage data.

Not included, because they stay in the session scratchpad: the venvs, JUnit and coverage XML/JSON, mutation logs and the throwaway clones.

No other tracked file differs from `f33b4de`.

## 2. Targeted security review (before commit)

| Check | Method | Result |
|---|---|---|
| Credentials and tokens | regex scan of all candidate files: PEM private-key headers, GitHub `ghp_` / `gho_` / `github_pat_`, AWS `AKIA`, `sk-` keys, Slack `xox`, JWT prefixes, `password=`, `api_key=`, `Authorization:` | none |
| Private keys | as above; key derivation inspected | No key file or embedded private key. Test and demo Ed25519 keys are derived in-process with `public_key_from_seed(sha256(<public constant>))` and labelled SYNTHETIC. They are not secrets and never trust anchors. |
| Personal information | email regex over all candidate files | none |
| Host information | scan for absolute home, tmp and root paths, scratchpad paths and IP literals | none. The benchmark JSON keeps only the metadata the benchmark directive requires: CPU model, logical CPU count, total memory, kernel and libc platform string, Python build. No hostname, user name or path. |
| Temporary environments, binaries, caches | `file` over every candidate | 37 text files (ASCII or UTF-8 Python, Markdown, JSON) and 1 empty `__init__.py`. No binary, venv, wheel, cache or coverage database. |
| Third-party material | inspection | Oracles are written independently. P04.01 evidence is read from the existing `docs/evidence/P04.01` by path, not copied. No vendored code. |
| Dependency manifests | `c03/requirements.txt`, `c03/pyproject.toml` | `dependencies = []`; requirements include only the unchanged C01 hash-pinned sets (`../requirements.txt` with 166 `--hash` lines, `../requirements-dev.txt` with 216). Those sets are byte-identical to `f33b4de`. 13 pinned packages: cffi 2.1.1, cryptography 51.0.1, pycparser 3.12, rfc8785 0.1.4, colorama 0.4.6, coverage 7.18.0, hypothesis 6.170.28, iniconfig 2.3.1, packaging 26.4, pluggy 1.7.0, Pygments 2.21.0, pytest 9.2.0, sortedcontainers 2.4.0. |

## 3. Dependency limitations (unchanged; not re-queried)

The C03 dependency assessment remains **PARTIAL**, and **C01-17 remains PARTIAL**:

- One bounded attempt was made. The PyPI JSON `vulnerabilities` field returned 0 advisories for each of the 13 pinned packages. That is **not** evidence that no vulnerabilities exist.
- The OSV API was refused by the environment proxy (CONNECT 403). It was not bypassed and was not re-queried for publication.
- The OpenSSL 4.1.1 build bundled in the `cryptography` 51.0.1 wheel is **not assessed**. Assessing it is an explicit integration obligation.
- Publishing to a private research branch is **not** production security approval.

## 4. Scientific evidence preserved

**Simulation (SIMULATED).** `C03_BENCHMARK_RESULTS.json` holds all 52 batching simulations in full. They cover 6 policies across 7 patterns, plus λ sweeps over the steady and sparse patterns. The runs use synthetic traces and service times, and costs are in arbitrary units. No simulated batch is described as a Compellio registration or as anchored: `anchoredStates` is 0 in every run.

The engineering report §8.2 preserves:

- no policy wins every scenario;
- fixed-time instability when its period is below the service time;
- better-performing tuned static comparators (`fixed-time-2000`, `fixed-size-64`);
- adaptive-deadline misses, attributed by diagnostic to service times above s_B;
- explicit EXPERIMENTAL policy parameters;
- PD-08 unresolved.

**Benchmark integrity.** Both source-hash sets recorded in `C03_BENCHMARK_RESULTS.json` (`environment`, `algorithm_environment`) were re-computed against the files being committed: 8/8 match each. The benchmark script itself gained two comparators and a `--simulation-only` flag before the simulation re-run; engine sources did not change after measurement. Benchmarks were **not** re-run for publication.

**Verification boundaries.** These are preserved unchanged:

- explicitly trusted references only;
- cryptographic failure precedence;
- distinct uncertainty outcomes;
- separate RISK record;
- package-supplied references UNTRUSTED;
- `registry_contract` INDETERMINATE / CONTRACT_UNRESOLVED for all 17 P04.01 commitments;
- the representation comparisons, with their exact definitions: stored text 17/17, original bytes 16/17, RFC 8785 2/17;
- no representation approved;
- no live blockchain or Registry verification.

**Historical evidence.** The defects (D-J-1, D-I-1, D-I-2, D-J-2, D-K-1), the first mutation run (36/37), the test corrections and the original C02 244/245 result are all retained in the engineering report and `C03_RESULTS.json`.

## 5. Integration restrictions

The reference engines are research prototypes:

- no production API, database schema, authentication contract or package format is defined;
- no phase (P16, P17, P20, P22, P24, P26, P32), EXP experiment, BB scenario or release gate is completed;
- the 24 new C03 decisions (OD-I-1..8, OD-J-1..7, OD-K-1..9) and all C01 and C02 decisions remain open, as do PD-04, PD-08, C01-07, C01-17 and the Registry representation.

See `PACKAGE_C_CUMULATIVE_HANDOFF.md`.

## 6. Pre-commit test results (uncommitted working tree, 2026-12-06)

Each suite was run separately and sequentially from its own package directory.

| Suite | Python 3.12 | Python 3.13.18 |
|---|---|---|
| C01 (589) | 589 passed | 589 passed |
| C02 (245) | 244 passed, 1 failed | 244 passed, 1 failed |
| C03 (359) | 359 passed | 359 passed |

**The C02 failure** is `tests/test_c01_isolation.py::test_no_untracked_or_modified_file_outside_c02_paths`, with the message `tracked file changed:  M prototypes/mathematical-engines/c02/README.md`.

- **Assertion inspected.** The test runs `git status --porcelain --untracked-files=all`. Every line must be `??` or `A ` and must lie under `c02/` or be a `docs/cloud/package-c/` file containing `C02`. The authorized README modification (` M`) fails the first condition, and the untracked C03 files would fail the second.
- **Inspection finding.** A second C02 git test, `test_no_c01_tracked_file_differs_from_baseline`, runs `git diff --name-only ad03e4b -- prototypes/mathematical-engines ':(exclude)prototypes/mathematical-engines/c02'`. That diff includes tracked files under `c03/`. It passes in the working tree only because the C03 files are still untracked. Committing them may therefore cause this test to fail. That is why the clean-commit gate (§7) must decide, and the result is not assumed.

## 7. Clean-commit regression gate: first attempt (historical, FAILED)

Candidate `d8fdb1988accc35aed1c0471a42dd34393ad76ff` (parent `f33b4de`). The gate ran on a fresh `git clone --no-local` of the branch, with full `.git` metadata and a clean tree before and after every suite. Suites ran separately on Python 3.12 and 3.13.18.

| Suite | Python 3.12 | Python 3.13.18 |
|---|---|---|
| C01 | 589 passed | 589 passed |
| C02 | 244 passed, **1 failed** | 244 passed, **1 failed** |
| C03 | 359 passed | 359 passed |

**Publication blocker.** The failing test was `c02/tests/test_c01_isolation.py::test_no_c01_tracked_file_differs_from_baseline`, line 37: `assert r.returncode == 0 and r.stdout.strip() == ""`. The command it runs is

```
git diff --name-only ad03e4b -- prototypes/mathematical-engines ':(exclude)prototypes/mathematical-engines/c02'
```

That diff listed exactly the 31 new `c03/` files and no C01 file.

**Root cause.** C02 treats the whole `prototypes/mathematical-engines` tree as C01 (`C01_ROOT`) and excludes only its own `c02/` subdirectory. It did not anticipate a sibling package. While C03 was untracked, the diff was empty. The original working-tree failure, `test_no_untracked_or_modified_file_outside_c02_paths`, **passed** on the clean commit. Committing therefore resolved that failure but exposed this one.

Nothing was pushed. Both the working-tree result (244/245) and this first clean-commit result (244/245) are kept as historical evidence.

## 8. Authorized correction (developer approval, CLAUDE.C03.PUBLICATION.FIX)

Corrective commit `c0f715bbccaf77b799b31587e38432593967f302` (parent `d8fdb19`, which is preserved unamended). It changes exactly two files.

**Correction A**, in `prototypes/mathematical-engines/c02/tests/test_c01_isolation.py` (one line):

```diff
-    r = git("diff", "--name-only", C01_BASELINE, "--", c01, f":(exclude){c01}/c02")
+    r = git("diff", "--name-only", C01_BASELINE, "--", c01, f":(exclude){c01}/c02", f":(exclude){c01}/c03")
```

The pathspec was verified against git. At `ad03e4b`, no file exists under `c03/`, so all 245 C01 files tracked there remain inside the comparison. With the correction the diff against the candidate is empty, where it previously listed 31 files.

**Correction B**, in `prototypes/mathematical-engines/c03/tests/test_c01_c02_isolation.py` (+18 / −3 lines):

- `test_only_the_authorized_readme_line_differs_in_c01_and_c02` now allows only `{README, C02_GUARD}` to differ from `f33b4de`.
- It requires the C02 guard's `-U0` diff to equal **exactly** the removed and added lines above, indentation included, or to be empty. A filename match is not enough.
- `test_no_file_outside_the_authorized_paths_changed` accepts a ` M` status for the guard file, as it already did for the README.
- The docstring records both authorized corrections.

No engine source, mathematical definition, cryptographic algorithm, benchmark result or other test changed. The test inventory is unchanged: 589 / 245 / 359.

## 9. Negative isolation regression (disposable clone of `c0f715b`, Python 3.13.18)

**Method.** Each deliberate unauthorized change was applied twice: once uncommitted in the working tree, and once committed with a throwaway identity in the disposable clone. After each application the two guard files ran: the C02 file has 8 tests, 3 of them git-dependent; the C03 file has 6 tests, 3 of them git-dependent. Then `git reset --hard c0f715b` and `git clean -fdx` restored the clone, followed by an assertion that the tree was clean and HEAD was correct. Before any mutation, all 14 guard tests passed.

| Deliberate change | Uncommitted: failing guards | Committed: failing guards |
|---|---|---|
| C01 source (`src/veritrace_math/raw.py`) | C02 C01-diff, C02 status, C03 status, C03 diff | C02 C01-diff, C03 diff |
| C01 test (`tests/test_raw.py`) | same 4 | same 2 |
| C01 file deletion (`vectors/sha256_kat.json`) | same 4 | same 2 |
| C01 file rename (`scripts/record_provenance.py`) | same 4 | same 2 |
| C01 report (`CLAUDE.C01_ENGINEERING_REPORT.md`) | C02 C01-diff, C02 status, C03 status | C02 C01-diff |
| C02 source (`c02/src/veritrace_c02/gaps.py`) | C02 status, C03 status, C03 diff | C03 diff |
| C02 test (`c02/tests/helpers.py`) | C02 status, C03 status, C03 diff | C03 diff |
| Corrected C02 guard: extra exclusion of `src` (a weakening attempt) | C02 status, C03 diff | C03 diff |
| Corrected C02 guard: a different assertion line weakened | C02 status, C03 diff | C03 diff |
| Corrected C02 guard: line appended | C02 status, C03 diff | C03 diff |
| C02 README: additional change | C02 status, C03 diff | C03 diff |
| Outside package paths: canonical `MASTER_ARCHITECTURE_V3.0.md` | C02 status, C03 status | **none** (see note) |
| Outside package paths: new root file | C02 status, C03 status | **none** (see note) |
| **Positive control**: legitimate new C03 module | C02 status only (C02 requires a clean tree outside `c02/`); the C01-diff guard passes | **none** (no false C01 modification) |

Every unauthorized change to C01 or C02 is detected in both modes, including attempts to weaken the corrected guard itself. Legitimate C03 growth is no longer classified as a C01 modification.

**Note on committed changes outside the package paths.** These are not detected by any package guard. This predates the correction: the same cases run against the published C02 commit `f33b4de`, and against `d8fdb19`, show identical behaviour. At `d8fdb19` the only failure was the C03 false positive itself. The package guards protect the historical packages; their checks of other paths cover the working tree only. Committed repository-wide scope is enforced at publication by the changed-file inventory check against the parent (§10). A repository-wide committed-scope guard would be a separate hardening decision and is **not** part of this authorization.

After the regression, all mutations were discarded with the disposable clone. The project repository was never mutated: it was clean at `c0f715b`, whose diff from `d8fdb19` contains only the two corrected files.

## 10. Corrected clean-commit regression gate (`c0f715b`)

The gate ran on a fresh `--no-local` clone with full `.git` metadata. The tree was clean before and after every suite, and each suite ran separately.

| Suite | Python 3.12 | Python 3.13.18 |
|---|---|---|
| C01 | 589 passed | 589 passed |
| C02 | **245 passed** | **245 passed** |
| C03 | 359 passed | 359 passed |

No failures, errors or skips. Every isolation test executed with git metadata present, none skipped: C02 8/8 (3 git-dependent) and C03 6/6 (3 git-dependent).

**Changed-file inventory against `f33b4de`.** The only paths outside `prototypes/mathematical-engines/c03/` and the C03 / Package C reports are `c02/README.md` (one authorized line) and `c02/tests/test_c01_isolation.py` (one authorized line).

The final documentation commit, which adds this record, is re-verified with the same gate before pushing. That last re-verification is reported in the publication response and is not claimed here in advance. If it fails, nothing is pushed.

## 11. C03-26 final decision

**C03-26 (C01 and C02 regression suites preserved): PASS on the corrected clean commit.**

- C01: 589/589 on both interpreters.
- C02: 245/245 on both interpreters.
- No C01 or C02 engine or source file changed.
- The only C02 test change is the approved one-line scope correction, and its exactness is itself enforced by C03.

The acceptance table in `CLAUDE.C03_ENGINEERING_REPORT.md` §12 and in `C03_RESULTS.json` is **not** rewritten. It records the review-time result: 29 PASS, 1 PARTIAL. With this publication decision the cumulative C03 result becomes 30 PASS.

## 12. Remaining security and integration limitations

- The dependency assessment stays **PARTIAL**, and so does **C01-17**:
  - PyPI returned zero advisories, which is not evidence of absence;
  - OSV was unreachable through the environment proxy;
  - the bundled OpenSSL 4.1.1 is unassessed and remains an integration obligation.
- **C01-07** (signed checkpoint encoding) is PARTIAL. **PD-04**, **PD-08** and the **Registry checksum representation** remain open; `registry_contract` is INDETERMINATE for all 17 P04.01 commitments.
- All open design decisions remain open: C01 (5), C02 (16 decisions and 3 source disagreements), C03 (24).
- Simulated batching results are model outputs, not Compellio registrations.
- Package guards do not police committed changes outside package paths (§9). Repository-wide scope relies on review and the publication inventory check.
- This is a private research publication. It is not production security approval and completes no roadmap phase, experiment, black-box scenario or release gate.
