# CLAUDE.C03 Publication Record

| Item | Value |
|---|---|
| Directive | CLAUDE.C03.PUBLICATION (developer authorization, 2026-12-06) |
| Repository | `hatezeka/VERITRACE` (private) |
| Branch | `research/veritrace-mathematics` |
| Expected parent | `f33b4de287b259dfe0cd3af461bb7ed2df11c556`, verified as the local HEAD and as the remote branch head before committing |
| Protected branches (remote, before publication) | `main` and `feature/veritrace-v0-foundation` both at `28968c9e35f5a7b7231825e94e3bf8bea0950558`; not touched |
| Accepted status | C03 accepted as preliminary engineering evidence, with 29 PASS and 1 PARTIAL (C03-26) |

This record is committed with the C03 candidate commit. Sections 1–6 describe checks made **before** committing. Section 7 holds the clean-commit regression gate, which can only run **after** the commit exists. Its results are recorded in a separate documentation-only commit, never claimed in advance.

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

## 7. Clean-commit regression gate

**Status: NOT YET EXECUTED** when this file was committed. The results of testing the actual candidate commit in a clean checkout are recorded in a follow-up documentation-only commit, or reported as a publication blocker if the gate fails. In the blocker case nothing is pushed.
