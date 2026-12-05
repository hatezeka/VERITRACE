# CLAUDE.C01.PUBLICATION record

> **Classification.** This is a publication record for preliminary engineering evidence (a prototype). It has no effect on any phase gate. Nothing here changes a phase, EXP, BB or gate status. The C01 acceptance outcomes are kept exactly as reported in `CLAUDE.C01_ENGINEERING_REPORT.md` and `C01_RESULTS.json`.

## 1. Publication scope

| Item | Value |
|---|---|
| Baseline commit | `28968c9e35f5a7b7231825e94e3bf8bea0950558` (main, feature/veritrace-v0-foundation and origin HEAD all point here at review time) |
| Target branch | `research/veritrace-mathematics` (preferred). `claude/hopeful-curie-25kvsp` is the authorized fallback, used only if the environment refuses the preferred branch. One branch is used. |
| Commit message | `feat(research): implement C01 cryptographic reference engines` |
| Paths published | `prototypes/mathematical-engines/` and `docs/cloud/package-c/` only |
| Files | 248 reviewed C01 files plus this record, 249 in total. No existing tracked file is modified. |
| Protected branches | main and feature/veritrace-v0-foundation: not modified, not committed to, not pushed |
| Not done | No pull request, no merge, no force-push, and no history rewrite. CLAUDE.C02 has not started. |

A commit cannot contain its own hash. The published commit SHA and the remote verification are therefore reported in the publication result, not in this file.

## 2. Changes made at publication

1. **Report erratum (OpenSSL version).** The engineering report previously gave `cryptography` 51.0.1 as using OpenSSL 3.0.13. In fact the `cryptography` wheel ships its own **OpenSSL 4.1.1 (1 Dec 2026)**, verified on both the 3.12 and 3.13 venvs. OpenSSL 3.0.13 is the version used by the Python standard-library `ssl` module, and that is the value recorded in the `openssl` field of `C01_BENCHMARK_RESULTS.json`. The benchmark JSON is raw recorded evidence and is left unchanged. The report's two sentences are corrected in place. No measurement or outcome changes.
2. **This record was added.** No code, test, vector or acceptance outcome changed.

## 3. Targeted security review

| Check | Result |
|---|---|
| Private keys | None outside public known-answer material. The only literal secret key is the RFC 8032 §7.1 Test 1 public KAT secret (`tests/test_signature.py`). All other keys are derived at runtime from synthetic fixed seeds that protect nothing: demo `random.Random(0xC01)`, tests seeds 25519 and 1, benchmark seed 7. |
| Wycheproof Ed25519 vectors | Public-key fields only (`publicKey`, `pk`, `publicKeyDer`, `publicKeyPem`, `publicKeyJwk`) |
| API keys, access tokens, credentials | None found. Pattern hits were JSON `"d"` members in JCS test data and `PYTHONPATH` strings. |
| Blockchain wallet material, mnemonics | None |
| Environment dumps, secrets | None. The benchmark environment block holds CPU model, core count, memory size, platform and library versions only. |
| Personal data | No e-mail addresses, home-directory paths or session scratch paths in any published file |
| Temporary environments, caches | None. Virtual environments live outside the repository. There is no `__pycache__`, `.pytest_cache`, `.hypothesis` or `.coverage` directory, and `.gitignore` excludes them. |
| Compiled binaries, downloaded wheels | None. Every published file is text (Python, JSON, Markdown, Go source, licence text, `.mjs`, TOML, requirements). |
| Unrelated artifacts | None. Every file is under the two authorized paths. |

## 4. Licence and provenance

| Material | Licence | Provenance |
|---|---|---|
| cyberphone/json-canonicalization test data | Apache-2.0 (`LICENSE` kept) | commit `32a48195b9b20fe67b1795e39e4509f14d860b45` |
| transparency-dev/merkle test data and `testonly/constants.go` | Apache-2.0 (`LICENSE` kept; Google copyright header in `constants.go` kept) | commit `29b90f24a06d3f3fc564771b568414cb76227931` |
| C2SP/wycheproof `ed25519_test.json` | Apache-2.0 (`LICENSE` kept) | commit `c0cfeee0654850a5f407628a00381e6e685227cd` |
| FIPS 180-2 SHA-256 known answers | Public standard values | `vectors/sha256_kat.json` |

At publication, all 213 third-party files were re-hashed and compared both with `vectors/PROVENANCE.json` and with fresh clones of the pinned upstream commits: **0 mismatches**. None of the three upstreams ships a NOTICE file at the pinned commit, so Apache-2.0 §4(d) adds no obligation. Apache-2.0 §4(b) is satisfied: the vector files are copied unmodified, and their provenance is recorded. Redistribution rights for every published third-party file are resolved.

Dependencies are not redistributed; they are pinned by hash. Runtime: `rfc8785` 0.1.4 (Apache-2.0), `cryptography` 51.0.1 (Apache-2.0 OR BSD-3-Clause), `cffi` 2.1.1 (MIT-0), `pycparser` 3.12 (BSD-3-Clause). Test-only: `pytest` (MIT), `hypothesis` (MPL-2.0, not distributed), `coverage` (Apache-2.0) and their dependencies.

## 5. Dependency vulnerability assessment (one bounded attempt)

**Source used.** PyPI JSON API, release endpoint `https://pypi.org/pypi/<name>/<version>/json`, field `vulnerabilities`. PyPI fills this field from the PyPA advisory database through OSV, with GHSA aliases. Only public package names and versions were sent. No repository file or engineering evidence left the container.

**Executed.** 2026-12-05T17:19:04Z, for all 13 hash-pinned packages.

| Package | Version | Advisories | Yanked |
|---|---|---|---|
| cffi | 2.1.1 | 0 | no |
| colorama | 0.4.6 | 0 | no |
| coverage | 7.18.0 | 0 | no |
| cryptography | 51.0.1 | 0 | no |
| hypothesis | 6.170.28 | 0 | no |
| iniconfig | 2.3.1 | 0 | no |
| packaging | 26.4 | 0 | no |
| pluggy | 1.7.0 | 0 | no |
| pycparser | 3.12 | 0 | no |
| pygments | 2.21.0 | 0 | no |
| pytest | 9.2.0 | 0 | no |
| rfc8785 | 0.1.4 | 0 | no |
| sortedcontainers | 2.4.0 | 0 | no |

**Positive control.** The same query for `cryptography` 3.3.1 returned 22 advisories (for example PYSEC-2021-63 and GHSA-rhm9-p9w5-fwm7). The source is live and is not silently returning empty results.

**Limitations. C01-17 stays PARTIAL.**
- `api.osv.dev` is still refused by the environment proxy (`CONNECT tunnel failed, response 403`). No OSV batch query and no `pip-audit` run was possible.
- The PyPI field covers PyPI-ecosystem package advisories only. It does **not** cover CVEs in the C library OpenSSL 4.1.1 that is statically bundled in the `cryptography` wheel. That library was not assessed.
- The result is a point-in-time observation, not continuous monitoring.
- The other part of the original C01-17 rationale is still open: the OpenSSL verifier policy question, OD-ED-1 / PD-04.

**Reproducible audit for Codex** (run on a host with OSV access, in a throwaway venv outside the repository):

```bash
cd prototypes/mathematical-engines
python3.12 -m venv /tmp/vt-audit
/tmp/vt-audit/bin/python -m pip install pip-audit
/tmp/vt-audit/bin/pip-audit --strict --require-hashes --disable-pip -r requirements.txt -r requirements-dev.txt --vulnerability-service osv --format json --output /tmp/vt-audit/c01-pip-audit.json
/tmp/vt-audit/bin/pip-audit --strict --require-hashes --disable-pip -r requirements.txt -r requirements-dev.txt --vulnerability-service pypi
```

Bundled OpenSSL: print the version, then check it against the OpenSSL security advisories (openssl-library.org/news/vulnerabilities) and the `cryptography` changelog.

```bash
/tmp/vt-audit/bin/python -m pip install --require-hashes --only-binary :all: -r requirements.txt && /tmp/vt-audit/bin/python -c "from cryptography.hazmat.backends.openssl.backend import backend as b; print(b.openssl_version_text())"
```

C01-17 may be raised to PASS only when the developer accepts audit output that covers both the Python packages and the bundled OpenSSL.

## 6. Open design decisions, carried forward and not decided here

| Id | Decision | Owner |
|---|---|---|
| OD-JCS-1 | Number admission beyond RFC 8785. The prototype rejects overflow, non-zero underflow and silently rounded integer tokens, and accepts the ECMAScript shortest rendering. | P16 |
| OD-MERKLE-1 | RFC 9162 proofs do not authenticate tree size. Size, scope and algorithm must be bound into the anchored, signed checkpoint. | P17 / PD-08 |
| OD-MERKLE-2 | Strict 32-byte root width diverges from one transparency-dev vector (12-byte placeholder root). Recorded as a stricter divergence. | P17 |
| OD-ED-1 | OpenSSL accepts the 29 Wycheproof "acceptable" small- or mixed-order key cases. Strict key policy not frozen. | PD-04 |
| OD-CHAIN-1 | Chain formula has no domain tag, tenant, stream, epoch or position. Binding belongs to the signed checkpoint, whose encoding is unspecified. C01-07 stays PARTIAL. | P17 / PD-04 |
| PD-04 | Key management, trust anchors, rotation, revocation and tenant key ownership. `signer_trust` always INDETERMINATE. | Developer |
| PD-08 | Batch scope, sequence and algorithm binding; batching and timing policy | Developer |
| External Registry checksum contract | Guide v1.1 says RFC 8785, but pinned Registry commit 341ddd7a hashes `RootElement.ToString()` (matches 17/17 stored text, 2/17 RFC 8785). Three representations are kept separate. No representation approved. Contract check is INDETERMINATE / CONTRACT_UNRESOLVED. | Developer, with Compellio clarification |

## 7. Acceptance status (unchanged)

18 PASS (C01-01 to C01-06, C01-08 to C01-16, C01-18 to C01-20) and 2 PARTIAL: **C01-07** (signed checkpoint encoding unspecified) and **C01-17** (vulnerability-database scan incomplete; see §5). The test corrections made during implementation are preserved as recorded in the engineering report: the 2^60 ECMAScript expectation, JCS idempotence, the hash-chain cascade pattern, Merkle size non-authentication, and the 12-byte root divergence.

## 8. Final verification against staged content

The repository index was exported with `git checkout-index -a` to a directory outside the working tree. That export contained the 249 staged files plus the baseline tree, so `docs/evidence/P04.01` was present. The suite was run there once with Python 3.13.18, branch coverage on, and no bytecode or pytest cache.

| Measure | Result |
|---|---|
| Tests | **589 passed**, 0 failed, 0 errors, 0 skipped (8.0 s) |
| Statements | 720, with 12 missed: **98.3 %** statement coverage |
| Branches | 208, with 203 covered and 5 partial: **97.6 %** branch coverage |
| Combined | 98.17 %, reported as 98 %. This is coverage.py's `(statements hit + branches hit) / (statements + branches)` measure, the definition behind the "98 %" in `C01_RESULTS.json`. |

The earlier Python 3.12.3 and 3.13.18 runs (589/589 each, identical coverage) and the fresh-environment README replay (589 passed) are reused as recorded. The implementation is unchanged since those runs. Only this record and two report sentences (§2) changed, and neither is executable, so the benchmarks were not repeated.

The staged tree before this section was filled in was `95a2e9764f45d585f955b133ca61a9dcf6863fcf`. After that, the only change to the index is this file.
