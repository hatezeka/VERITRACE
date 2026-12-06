# D02 Publication Record (CLAUDE.D02.PUBLICATION)

This record documents the publication of the D02 prototype black-box evaluation framework. It reports the checks completed **before** the candidate commit. The clean-checkout verification of the exact candidate commit runs after this file is committed, so its results are reported separately with the publication result, not here.

## 1. Status separation

| Dimension | Status |
|---|---|
| D02 framework implementation | Implemented (prototype), accepted by the developer as a preliminary framework |
| Harness validation (controlled synthetic targets) | 18/18 harness PASS |
| Formal black-box scenarios (integrated product) | **BLOCKED** 18/18 |
| Independent evaluator execution | NOT_EXECUTED |
| P38 | NOT_VERIFIED (P35, P36, P37 PLANNED) |
| Release gates | Not complete; none declared |

## 2. Branch and baseline

- Canonical baseline: `28968c9e35f5a7b7231825e94e3bf8bea0950558` (equal to `main` and `feature/veritrace-v0-foundation` on the remote at publication time).
- Branch: **`claude/kind-franklin-cn3oby`**, the explicitly authorized fallback. This cloud session may push only to its assigned branch, so the preferred `research/veritrace-black-box` was not used. Exactly one branch is published.
- One commit, parent = baseline. No merge, no force push, no pull request.

## 3. Authorized file inventory

- 162 D02 files, created during D02, all untracked before this commit:
  - 10 under `docs/cloud/package-d/d02/`;
  - 152 under `prototypes/validation/black-box/`.
- Added by this publication directive: this file, `docs/cloud/package-d/d02/D02_PUBLICATION_RECORD.md`.
- Documentation addenda (no evidence changed) were made by this directive to three existing D02 files:
  - `D02_THREATS_TO_VALIDITY.md` (T13);
  - `CLAUDE.D02_ENGINEERING_REPORT.md` (section 4);
  - `D02_RESULTS.json` (`publicationAddendum`).
- Total committed: **163 files**, all inside the two authorized paths. Zero tracked files modified. No D01, Package A, B or C file is touched.
- Excluded from the commit: interpreter caches, `.hypothesis/`, `runs/scratch/` (including the read-only Package C extraction), and `*.log` files (ignored by the repository `.gitignore`). JSON equivalents of the clean-install logs are committed.

## 4. Pre-commit verification (this workspace, before the commit)

| Check | Result |
|---|---|
| Automated tests | 106 passed on Python 3.12.3 and 106 on Python 3.13.18 |
| Harness run-all | 18/18 harness PASS, formal BLOCKED, on both interpreters |
| Inventory | 429 cases: 425 scored, 4 diagnostic |
| Negative controls | 106/106 deliberately faulty targets detected on each interpreter; no survivors |
| Metamorphic relations | 20/20 hold |
| Result digests | 18/18 identical between 3.12 and 3.13 |
| Manifests | `verify-manifest` ok for py3.12 and py3.13 (24 files each) |
| Replay | Full and partial replays matched |
| Clean installation | PASS on 3.12 and 3.13: hash-verified, binary wheels only, dev dependencies absent |
| Source pins | 18/18 canonical documents match their pinned SHA-256 |
| Coverage (3.12, evaluator modules) | Statements 93.87% (3905/4160); branches 88.96% (1064/1196) |
| Mutation | Round 1 20/30, round 2 30/30, round 3 34/34 killed |

The run evidence records `frameworkWorkingTreeUncommitted: true` because it was produced before this commit. Its `sourceTreeSha256` (`ee70a6fd…`) identifies the source that is being committed unchanged.

## 5. Acceptance inventory (unchanged by publication)

38 PASS and 2 PARTIAL out of 40:
- **D02-23 (BB-17)** is PARTIAL because genuine Registry and blockchain verification are unavailable.
- **D02-37** is PARTIAL because no vulnerability-database audit and no independent-machine reproduction have been performed.

The fallback branch satisfies D02-01 because its baseline and ownership are verified. Publication promotes no criterion.

## 6. Reference comparisons (Package C engines, read-only)

| Scenario | Agreeing / comparable | Not comparable |
|---|---|---|
| BB-02 | 36/36 | 0 |
| BB-03 | 42/42 | 1 |
| BB-04 | 4/4 | 1 |
| BB-17 | 23/23 | 1 |

In total 105/105 comparable cases agree, and 3 comparisons are not comparable. These 3 are reference-comparison rows. They are recorded separately from the 4 unscored diagnostic cases in the generated inventory (BB-03 1, BB-04 1, BB-17 2), and the two populations are not assumed to be identical.

The Ed25519 implementation (`cryptography`) is shared by oracle and fixture targets. Agreement does not prove universal correctness or full implementation independence.

## 7. Negative controls and mutation history

- Detection: 106/106 faults detected on each interpreter; per-scenario counts are in `D02_NEGATIVE_CONTROL_RESULTS.json`.
- Mutation history:
  - Round 1: 20/30 killed (10 masked checks, all fixed);
  - Round 2: 30/30;
  - Round 3: 34/34, covering the bound, halting and evaluator-binding checks.
- Mutation testing does not show that arbitrary future defects will be detected.

## 8. Holdout and evaluator boundaries

- No historical holdout was reopened: not B01, not B03.
- B03-EVAL-2 was not rerun and B03-EVAL-3 was not accessed. No real evaluator-private holdout was created.
- The holdout ledger binds:
  - the seed commitment;
  - the candidate digest;
  - the generator version;
  - the evaluator identity.
- It refuses seeds or ledgers inside the repository and allows a single run. Opening requires an authorizing party and a decision reference.
- The target sees only scenario inputs and execution metadata. The leakage guard filters by key name, key stem and planted sentinel strings. It is **not** a complete information-flow control, and leakage hidden in values is not excluded.
- Ordinary subprocess limits apply: rlimits, `setsid`, a scrubbed environment and an in-process network refusal. They are **not** a sandbox against hostile code.

## 9. Security review (candidate files)

| Item | Result |
|---|---|
| Credentials, tokens, API keys, private-key blocks | None found |
| Email addresses and personal information | None found |
| Binaries, model weights, raw datasets, caches, virtual environments | None in the candidate |
| Developer-machine or Windows-laboratory paths | None |
| Absolute paths | One: `/home/user/VERITRACE/…/runs/scratch/pkgc-abc5b7a4b4e5/…` (see below) |
| Host information in reports | Kernel string and architecture only |
| Synthetic key material | RFC 8032 section 7.1 test vectors; keys derived from the public development seed (`d02-lab-key\|…`) |

- **Absolute path.** The ephemeral cloud checkout path appears in the `extra_path` of the Package C reference engine in the BB-02, BB-03, BB-04 and BB-17 results. It contains no user or host name. It is retained because rewriting it would invalidate the evidence manifests.
- **Host information.** The kernel string (`Linux-6.18.44-fc-v1252`) and architecture appear in the manifests. There are no hostnames, user names or environment variables.
- **Synthetic key material** is labelled synthetic in BB-04 `SCOPE_LIMITS`. All indicators are documentation-reserved (RFC 5737, RFC 3849, RFC 2606/6761).

## 10. Dependencies and licences

| Use | Packages and licences |
|---|---|
| Runtime | cryptography 51.0.1 (Apache-2.0 OR BSD-3-Clause), rfc8785 0.1.4 (Apache-2.0), cffi 2.1.1 (MIT-0), pycparser 3.12 (BSD-3-Clause) |
| Development | pytest 9.2.0 (MIT), hypothesis 6.170.28 (MPL-2.0), coverage 7.18.0 (Apache-2.0), iniconfig (MIT), packaging (Apache-2.0 OR BSD-2-Clause), pluggy (MIT), pygments (BSD-2-Clause), sortedcontainers (Apache-2.0), colorama (BSD, Windows only) |

- No third-party code is vendored. The packages appear only as hash-pinned lock entries.
- MPL-2.0 file-level copyleft would apply only if Hypothesis were redistributed. It is a dev-only dependency and is not redistributed.
- The RFC 8032 and RFC 9162/6962 known-answer values are published IETF test vectors, used with attribution. The Merkle known answers are computed values, not copied text.
- **Advisory review.** The PyPI per-release JSON vulnerability field (sourced from OSV) lists **0** advisories for all 13 locked packages. `api.osv.dev` itself was refused by the environment's network policy, and network access was not widened. This is a targeted check, **not** a complete dependency-security audit. D02-37 remains PARTIAL.
- **Platform.** Runtime validation covers Linux only. Independent-machine reproduction is pending.

## 11. Published reference qualification

- The historical qualifications are preserved for Packages A, B01, B02, B03 (`be676d6a07d8`), B03.01 (`caf6a234d919`), C and D01. They are structural (identity, ancestry, owned-path scope) and do not validate every scientific claim.
- **The B03 correction `8f69be1a5da6fe73ef46114d6f62912f1ac5cae9` was qualified by Git metadata only.**
  - It is a direct child of `caf6a234d919`, its subject is `fix(research): enforce evidence-grounded entity and context validation for B03`, and it descends from the baseline.
  - It changes only `docs/cloud/package-b/b03/` and `prototypes/artificial-intelligence/b03-llm-rag/`.
  - Some of those changes fall under `data/eval3/`. Therefore **no file content was opened**, and its corrective effect is **not assessed**.
- BB-15 historical findings remain pinned to `caf6a234d919`.
- Two retained notes are stale: `qualification.py`'s B03.01 note and the BB-15 `HISTORICAL` text ("Not corrected by any later commit").
  - They were true when the evidence was produced.
  - They are left unchanged so that the committed source matches the recorded `sourceTreeSha256`.
  - A run made now reports `matchesRemoteTip: false` for B03.01.
  - Updating them is a follow-up item.

## 12. Threats, open decisions and prerequisites

- **Threats.** T01–T18 in `D02_THREATS_TO_VALIDITY.md`.
- **Open decisions, unresolved and not selected by D02:**
  - OD-JCS-1, OD-ED-1, OD-MERKLE-1;
  - PKG-0016, PKG-0013;
  - PD-04, PD-06, PD-07, PD-08;
  - OD-G-1, OD-G-6, OD-CHAIN-1.
  - The JCS integer-domain case stays an unscored diagnostic.
- **Interfaces.** IR-01..IR-52 remain proposed. IF-28..IF-32, including IF-31, remain logical contracts without approved wire schemas. The scenario-to-interface mappings in the handoff are D02 inferences.
- **Independent evaluator limitations:**
  - one author wrote the generators, oracles and fixtures;
  - no independent evaluator, private seed or real holdout was used;
  - reproduction has been confined to one cloud workspace.
- **Formal P38 prerequisites:**
  - P35, P36 and P37;
  - approved interfaces and wire schemas;
  - product adapters;
  - genuine or sandbox Registry, blockchain and BCBCTI services with authorization;
  - an OS-level sandbox;
  - an independent evaluator who freezes the candidate, runs the holdout and reproduces it on a second machine.

D03 and Package E are not begun.
