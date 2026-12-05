# CLAUDE.C02 publication record

| Item | Value |
|---|---|
| Authorization | Developer directive CLAUDE.C02.PUBLICATION: one isolated C02 commit and push to `research/veritrace-mathematics` of the private repository `hatezeka/VERITRACE`. No merge, no pull request, no C03. |
| Parent (baseline) commit | `ad03e4bc3a21b31c25f17c7a37f9e277b575bc22` (C01). Local HEAD and `origin/research/veritrace-mathematics` matched it after a fetch, and the remote had no newer commit. |
| Commit message | `feat(research): implement C02 provenance and missing evidence engines` |
| Scope | Private research prototype only. This record does **not** authorize production integration and does not mark P20, P26, EXP-05, EXP-07, any BB scenario or any release gate complete. |
| Protected branches | `main` and `feature/veritrace-v0-foundation`: not modified, not committed to, not pushed (both at `28968c9e35f5a7b7231825e94e3bf8bea0950558`) |

A commit cannot contain its own hash. The published commit SHA and the remote verification are therefore reported in the publication result, not in this file.

## 1. Targeted publication security review (performed on the actual candidate files)

| Check | Result |
|---|---|
| Credentials, API keys, tokens, private keys (pattern scan: PEM blocks, AWS, GitHub, Slack, OpenAI/Anthropic, Google key formats, `password=`/`secret=`/`api_key=` literals, bearer tokens) | None found |
| Personal information (e-mail addresses, account names) | None found |
| Local paths, proxy settings, environment dumps | None found. The benchmark `environment` block records only interpreter version, OS kernel string, CPU model, CPU count, memory size, seed, git HEAD and source hashes. |
| Temporary environments, dependency caches, generated binaries | None staged. Virtual environments, coverage data and benchmark scratch output stay outside the repository; `__pycache__`, `.hypothesis`, `.pytest_cache` and `.coverage*` are excluded by `c02/.gitignore`. The only non-text-typed file is the empty `tests/oracles/__init__.py` (0 bytes). |
| Third-party content | None copied. All C02 code, oracles and fixtures are original; the fixture data is synthetic. The license field follows the C01 private convention. |
| Dependency pinning | C02 adds **no** dependency (`dependencies = []`). `c02/requirements.txt` only includes `../requirements.txt` (4 requirements) and `../requirements-dev.txt` (9). All 13 are exact-pinned with SHA-256 hashes, and both files are unchanged from C01. A fresh Python 3.12 venv installed with `--require-hashes --only-binary :all:` and passed 245/245. |
| Vulnerability audit | **Not performed in C02.** The open C01 obligation still applies unchanged: the OSV / `pip-audit` run that `api.osv.dev` refused during C01 is part of C01-17 (PARTIAL), and its reproducible commands are in `C01_PUBLICATION_RECORD.md`. Adding no new dependency does not amount to a complete audit. |

## 2. Publication inventory (31 implementation and documentation files plus this record)

| File | Bytes | SHA-256 (prefix) |
|---|---|---|
| `docs/cloud/package-c/C02_BENCHMARK_RESULTS.json` | 82,696 | `3646cf736750e4c0…` |
| `docs/cloud/package-c/C02_INTEGRATION_HANDOFF.md` | 14,385 | `e84243be46203ec1…` |
| `docs/cloud/package-c/C02_RESULTS.json` | 9,561 | `a54bd543e5c74a1d…` |
| `docs/cloud/package-c/CLAUDE.C02_ENGINEERING_REPORT.md` | 34,015 | `7fbc194f07c01d29…` |
| `prototypes/mathematical-engines/c02/.gitignore` | 64 | `de6921cfb784717e…` |
| `prototypes/mathematical-engines/c02/README.md` | 5,940 | `43a5a382976c845a…` |
| `prototypes/mathematical-engines/c02/benchmarks/run_benchmarks.py` | 16,970 | `66d2a2478f4ba807…` |
| `prototypes/mathematical-engines/c02/fixtures/combined_scenarios.json` | 35,841 | `8072ccf0ce082b99…` |
| `prototypes/mathematical-engines/c02/pyproject.toml` | 686 | `9176341cf5e7d9bc…` |
| `prototypes/mathematical-engines/c02/requirements.txt` | 396 | `d15df1a7aad02eb0…` |
| `prototypes/mathematical-engines/c02/src/veritrace_c02/__init__.py` | 410 | `923ddd4de245b96c…` |
| `prototypes/mathematical-engines/c02/src/veritrace_c02/common.py` | 2,918 | `1a786bd28119084c…` |
| `prototypes/mathematical-engines/c02/src/veritrace_c02/consistency.py` | 10,461 | `662f8d05622caa0b…` |
| `prototypes/mathematical-engines/c02/src/veritrace_c02/gaps.py` | 48,813 | `c278af70efdac118…` |
| `prototypes/mathematical-engines/c02/src/veritrace_c02/graph.py` | 55,938 | `034ee73e917f3e77…` |
| `prototypes/mathematical-engines/c02/src/veritrace_c02/scenarios.py` | 13,531 | `2cc89904b38c7fd3…` |
| `prototypes/mathematical-engines/c02/tests/conftest.py` | 432 | `60360aca12e9514c…` |
| `prototypes/mathematical-engines/c02/tests/helpers.py` | 1,812 | `541f5a91c8e63de1…` |
| `prototypes/mathematical-engines/c02/tests/oracles/__init__.py` | 0 | `e3b0c44298fc1c14…` |
| `prototypes/mathematical-engines/c02/tests/oracles/graph_oracle.py` | 2,912 | `efd0b77242216b99…` |
| `prototypes/mathematical-engines/c02/tests/oracles/sequence_oracle.py` | 3,527 | `6f19b67feeeb9769…` |
| `prototypes/mathematical-engines/c02/tests/test_c01_isolation.py` | 3,676 | `0b0e7af2e4f47c5c…` |
| `prototypes/mathematical-engines/c02/tests/test_consistency.py` | 11,187 | `01a4569737b9af2e…` |
| `prototypes/mathematical-engines/c02/tests/test_edge_cases.py` | 5,563 | `b29459f596a112c2…` |
| `prototypes/mathematical-engines/c02/tests/test_gaps.py` | 28,046 | `8d7207b3a5bb4bb8…` |
| `prototypes/mathematical-engines/c02/tests/test_graph.py` | 36,383 | `48f1cd3c6f123331…` |
| `prototypes/mathematical-engines/c02/tests/test_graph_oracle.py` | 6,967 | `e8e464be825e0be6…` |
| `prototypes/mathematical-engines/c02/tests/test_scenarios.py` | 8,038 | `5b841e5a1bb79fc9…` |
| `prototypes/mathematical-engines/c02/tests/test_sequence_oracle.py` | 4,920 | `b7e4485478b98010…` |
| `prototypes/mathematical-engines/c02/tests/test_state_machine.py` | 9,138 | `f3681e54122b940f…` |
| `prototypes/mathematical-engines/c02/tools/mutation_check.py` | 7,883 | `075926f8bd5882ab…` |
| `docs/cloud/package-c/C02_PUBLICATION_RECORD.md` | (this file) | — |

`C02_INTEGRATION_HANDOFF.md` gained §6, a decision handoff for the 16 open interpretations and 3 source disagreements. That is a documentation-only change made during publication. No algorithm was changed during publication. One **test-only** correction was made: `tests/test_c01_isolation.py::test_no_untracked_or_modified_file_outside_c02_paths` required every new file to be untracked (`??`), so it failed once publication staged those same files (`A `). It now accepts a staged addition as well. Any modified, deleted or renamed tracked file still fails it: a temporary probe edit to a C01 file made 2 isolation tests fail, and the probe was reverted byte-identically.

## 3. Regression results

| Suite | Result | Where |
|---|---|---|
| C02 | 245 passed on 3.13.18; earlier also 245 passed on 3.12.3 and 245 in a fresh hash-pinned 3.12 venv | Run on the candidate content before this record was added; rerun on the exact staged snapshot before the commit (reported in the publication result) |
| C01 regression | 589 passed (3.13.18); earlier also 589 passed on 3.12.3; coverage 98.33 % statements / 97.60 % branches, as at baseline | Same |
| Coverage, C02 | 99.33 % statements (1,926/1,939), 98.38 % branches (667/678) | Engineering report §7.1 |
| Mutation analysis | 24/24 killed | Engineering report §7.1 |
| Benchmark integrity | The source hashes in `C02_BENCHMARK_RESULTS.json` and `C02_RESULTS.json` equal the published `src/veritrace_c02/*.py` | Verified at publication |

C01 and C02 counts belong to separate suites and are never summed. Tracked-file diff against `ad03e4b` is empty, so every C01 file and report is unchanged.

## 4. Open engineering obligations (preserved, not approved)

- Open interpretations: OD-G-1…OD-G-6, OD-H-1…OD-H-9 and OD-X-1. Source disagreements: SD-C02-1…SD-C02-3. Each has a description, affected requirement, assumption, impact and required owner decision in `C02_INTEGRATION_HANDOFF.md` §6.
- Still deferred:
  - CAP-14-03 mechanisms B–D (until PD-08);
  - checkpoint signature encoding;
  - C01-07 PARTIAL and C01-17 PARTIAL;
  - the unresolved Registry checksum contract;
  - persistence, API, authentication, RLS, rate-limiting and audit adapters;
  - Registry and anchoring integration.

## 5. Benchmark limitations (actual measurements, standalone, Python 3.13 only)

- Evaluating 999,999 sparse gaps took 13.2 s; peak RSS for one million sparse gaps was about 2.5 GiB.
- An unbounded adversarial cycle check grows quadratically (0.28 → 1.18 → 3.17 ms per edge for 500 / 2,000 / 5,000 chains). With a bound of 1,000 nodes, every check is refused fail-closed (`CYCLE_CHECK_BUDGET_EXCEEDED`). Sizes above 5,000 were not run unbounded.
- Graph traversals are bounded by an explicit `Budget`; truncated results are labelled PARTIAL or UNDETERMINED and never reported as complete.
- Reordered observations retain about 2 KB each, against about 474 B in order, because split history is retained by design.
- Short test runs overlapped the dense 10k–100k graph measurements on other cores, so those medians may carry extra noise.
- These figures are not integrated production performance and are not extrapolated.

## 6. Integration restrictions

This is a private, isolated research prototype. It is not wired into the product, defines no final API or database schema, and freezes no operational policy. Integration needs separate authorization, the decisions in the handoff §6, and the production adapters in handoff §4.

## 7. Included deliverables

- `CLAUDE.C02_ENGINEERING_REPORT.md`
- `C02_RESULTS.json`
- `C02_BENCHMARK_RESULTS.json`
- `C02_INTEGRATION_HANDOFF.md`
- `C02_PUBLICATION_RECORD.md` (this file)
