# D03 dependency security report

**Evidence class:** LOCAL_REFERENCE_COMPUTATION.
**Status:** INCOMPLETE. This is not a complete vulnerability assessment.

The data comes from `runs/d03-evidence/py3.12/dependencies.json`. The py3.13 and py3.12-rerun runs produced identical deterministic results.

## Scope

D03 read 12 lock sources from their published commits through `git show`, read-only. The working trees of other packages were not touched.

| Lock | Commit | Packages | Structural findings |
|---|---|---|---|
| C `requirements.txt` / `requirements-dev.txt` | abc5b7a4 | 4 / 9 | none |
| B01 `requirements.lock` / `requirements-dev.lock` | 80025044 | 10 / 43 | none |
| B02 `requirements-dev.lock` | 0326e45d | 39 | none |
| B03 `requirements-dev.lock` / `runtime-llm.lock` | 8f69be1a | 9 / 24 | none |
| A `package-lock.json` | 25e2f4cb | 197 | conflicting versions: dom-accessibility-api, react-is (normal npm nesting); no integrity field on 6 entries (@emnapi/core, @emnapi/runtime, @emnapi/wasi-threads, @napi-rs/wasm-runtime, @tybys/wasm-util, tslib); not re-assessed by D03 |
| D01, D02 `requirements.lock` | d9cf9f6b, a5db5bdf | 4 / 4 | none |
| D03 `requirements.lock` / `requirements-dev.lock` | workspace | 4 / 9 | none |

There are 282 unique package identities in total. The D03 locks are hash-pinned, installed with `--require-hashes --only-binary :all:`, and verified clean by `pip check` on Python 3.12.3 and 3.13.18.

D03 licences come from the installed metadata, are recorded in `dependencies.json`, and are all permissive or MPL-2.0. The colorama metadata has no licence field.

## Advisory sources

| Source | Result |
|---|---|
| PyPI JSON `vulnerabilities` (targeted; sends package name and version only) | 85/85 PyPI identities checked |
| npm identities (197) | NOT_SUPPORTED_BY_ROUTE. Package A's published `npm audit` result (0 over 196) is preserved, not re-run. |
| OSV (`api.osv.dev`) | UNREACHABLE: the egress proxy refused it with 403. It stays blocked, and D03 does not work around it. |
| Live positive control | `cryptography==3.3.1`: 22 advisories returned. The package was queried only; it was neither installed nor executed. |
| Offline positive control | The synthetic advisory D03-FIXTURE-ADV-0001 was matched by the matcher. |

## Findings

| Package | Where | Identifiers | Fixed in | Disposition |
|---|---|---|---|---|
| diskcache 5.6.3 | B03 `runtime-llm.lock` at 8f69be1a, a transitive dependency of the llama-cpp-python runtime | CVE-2025-69872, GHSA-w8v5-vhqr-4h9v, PYSEC-2026-2447: one vulnerability | none listed | **New and unresolved.** It is not in B03's published audit. D03 cannot modify B03, so the finding is escalated to the B03 owner. |

The advisory describes DiskCache's default pickle serialization, which allows code execution by an attacker who can write to the cache directory. Exposure depends on whether the runtime uses diskcache with a directory that is shared or writable by others. D03 did not assess that.

No advisories were returned for any other PyPI identity, and that includes every D03 dependency.

## Not assessed

- **OpenSSL 4.1.1**, statically bundled in the cryptography 51.0.1 wheel. This continues C01-17, D01-30 and D02-37, which are all PARTIAL.
- **llama.cpp**, vendored by B03's llama-cpp-python 0.3.38. B03 recorded 13 published advisories, and their fixes were not individually verified.
- **Transitive npm advisories** beyond Package A's published audit.
- **Licence policy.** No approved policy exists, so licences are recorded but not judged.

## Historical results (preserved, not re-executed)

- **C, D01, D02:** the PyPI JSON route returned 0 advisories over 13 packages; the positive control returned 22.
- **B01:** pip-audit found PYSEC-2026-1845 in pytest 8.4.2, fixed in 9.0.3. OSV was blocked.
- **B02:** pip-audit reported 0. OSV was not queried.
- **B03:** CVE-2025-71176 in pytest 9.0.2 was fixed. OSV was refused with 403.
- **A:** npm audit reported 0 over 196 packages.
