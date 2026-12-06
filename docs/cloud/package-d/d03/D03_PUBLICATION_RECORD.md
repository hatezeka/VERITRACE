# D03 publication record

**Directive:** CLAUDE.D03.PUBLICATION.

This record was written **before** the candidate commit. It states only what was verified before committing. Results of the clean-checkout verification and of the push are reported separately after the commit, and are not claimed here.

## 1. Branch and baseline

| Item | Value |
|---|---|
| Preferred branch | `research/veritrace-security-validation`: not used |
| Publication branch | `claude/peaceful-ptolemy-gzlkhz`, the explicitly authorized fallback |
| Reason | The cloud session is bound to its assigned branch and may push to no other branch. |
| Parent commit | `28968c9e35f5a7b7231825e94e3bf8bea0950558`, the canonical baseline. Local HEAD equals the baseline. |
| Remote before publication | `claude/peaceful-ptolemy-gzlkhz` absent. `main` and `feature/veritrace-v0-foundation` at `28968c9e`. `feature/veritrace-frontend` at `25e2f4cb`. `research/veritrace-mathematics` at `abc5b7a4`. `research/veritrace-ml` at `80025044`. `research/veritrace-nlp` at `0326e45d`. `research/veritrace-llm` at `8f69be1a`. `claude/nice-dirac-5rvncf` at `d9cf9f6b`. `claude/kind-franklin-cn3oby` at `a5db5bdf`. |

## 2. File inventory

There are no modified tracked files; every file is new.

| Group | Files |
|---|---|
| D03 implementation and evidence (`prototypes/validation/security-performance/`), as reported by the engineering run | 207 |
| D03 engineering documents (`docs/cloud/package-d/d03/`), as reported | 12 |
| **Reported engineering inventory** | **219** (verified) |
| Added under this directive: `tools/secret_scan_reconcile.py`, `runs/d03-evidence/publication/secret-scan-reconciliation.json` | 2 |
| Added under this directive: `D03_B03_DEPENDENCY_SECURITY_FINDING.md`, `D03_PUBLICATION_RECORD.md` | 2 |
| **Publication candidate** | **223** |

One existing engineering document changed under this directive. `D03_INTEGRATION_HANDOFF.md` gained an appended "Open security finding" section, as directive §18 requires. No other engineering file or evidence was changed, and no evidence was regenerated.

The implementation digest is computed over `src/`, `configs/`, `schemas/` and the locks. It is still `906796ee36ef6b63bf35ddef9dc5446e442ff205ede6e2e86297769ee225f23d`, the value recorded in all three preserved run manifests. The preserved evidence therefore corresponds to the code being committed.

## 3. Pre-commit verification (working tree, Python 3.12.3)

- 132 tests passed.
- `verify-manifest` returned `ok: true` for each of `py3.12`, `py3.13` and `py3.12-rerun`.
- All three preserved runs share the deterministic digest `943ce2b7516886d02c10ef2cbd885b61c54ddb3a796538b5ab403347ee19a090`.
- Preserved engineering evidence:
  - 20/20 harnesses PASS;
  - 184 correct-target cases;
  - 108/108 faulty variants detected;
  - 20/20 reference-checker self-checks;
  - mutation 36/36. This includes 8 reference-checker (oracle) mutants (OR-03, OR-04, OR-07, OR-10, OR-12, OR-12b, OR-18, OR-18b) and 2 reference-target boundary mutants (TG-18a, TG-18b). **Correction:** the post-engineering summary message and the publication directive stated "7" reference-checker mutants; the preserved record `runs/d03-evidence/mutation-check.json` contains 8, all killed. No engineering document contained the figure 7;
  - coverage: statements 93.91%, branches 87.74%;
  - clean installs on 3.12.3 and 3.13.18 (132/132 each).
- Original history preserved:
  - **Mutation round 1:** 33 mutants: 29 killed, 3 surviving valid mutants (BE-3, RG-2, OR-18) and 1 **invalid pattern** (FW-1). The invalid pattern is not a surviving mutant.
  - **Initial surviving faulty targets:** SC-06 `shared_key`, SC-08 `redact_password_only` and SC-16 `ignore_missing_files`. All three were corrected and are now detected.

## 4. Acceptance (unchanged by publication)

The tally is **44 PASS and 2 PARTIAL** out of 46. The two PARTIAL criteria are:

- **D03-09:** genuine PostgreSQL RLS has not been tested; only static assessment was done.
- **D03-41:** the dependency-security assessment is incomplete. Independent-machine reproduction has also not been verified.

The following levels remain distinct:

| Level | Status |
|---|---|
| Framework implementation | done |
| Controlled harness validation | done |
| Integrated-product security assessment | not performed |
| Independent evaluator execution | not performed |
| Formal release authorization | none |

All 20 formal security controls remain **BLOCKED**. All 7 release gates remain **NOT_PASSED**. P35 and P37 are not complete.

## 5. Security review

The review covered all 223 candidate files. All are text: 122 JSON and 101 plain-text or Python files. There are no binaries, model weights, datasets, virtual environments, caches, `__pycache__` directories or `.coverage` files.

| Check | Result |
|---|---|
| Machine-specific paths | None. The clean-install records replace the scratch path with `<scratch>`. |
| Email addresses / personal data | None |
| IP addresses | Only loopback (127.0.0.1), TEST-NET (192.0.2.x) and a `0.0.0.0` bind fixture inside a container-assessor case |
| Private evidence | None. All tenants, keys, tokens and records are synthetic and generated per run. Repository-scan outputs hold path, line, rule and a per-run salted 48-bit fingerprint, never values. |
| B03-EVAL-3 | Not accessed. No target package, seed, expected answers or unpublished evidence is included. |
| Restricted third-party content | None vendored. The RFC 8032 test 1, FIPS-197 C.3 and RFC 9162 test material are public standards vectors and are named in code. |

### Secret-scan reconciliation

The reconciliation tool is `tools/secret_scan_reconcile.py`. Its output is in `runs/d03-evidence/publication/secret-scan-reconciliation.json`. Values are never printed or stored.

**Rules.** Each 0x-prefixed 256-bit hex value is classified by its JSON key or JSON-RPC method on the same line:
- **Digest context:** the key is a hash, root, checksum, commitment or genesis field, or appears in the params of `eth_getTransactionByHash`/`eth_getTransactionReceipt`, or in the result of `eth_sendRawTransaction`, `eth_getStorageAt`, `eth_call` or `web3_sha3`.
- **Signature parts:** the ECDSA `r` and `s` fields.
- **Cross-reference:** an occurrence is a digest if the same value appears under a digest key elsewhere.

Other rules use an explicit reviewed list of (path, rule) or (path, key). Nothing is blanket-allowed.

| Scope | Files | Verified non-secret digest | Known public signature part | Synthetic test marker | False positive | Confirmed sensitive | Unresolved |
|---|---|---|---|---|---|---|---|
| Publication candidate (scan of the final file list; see the JSON) | 223 | 0 | 0 | 20 | 0 | 0 | **0** |
| Broader repository (tracked files at baseline; read-only) | 293 | 2,886 | 63 | 4 | 0 | 0 | **0** |

**Repository scope.**
- The 2,953 repository hits (2,886 + 63 + 4) reproduce the engineering report's count.
- They are in Ethereum JSON-RPC and Registry evidence under `docs/evidence/P03.08`, `docs/evidence/P04.*`, `docs/reports` and one lab script:
  - block, state and receipt roots;
  - transaction and block hashes;
  - log topics;
  - content checksums and commitments;
  - genesis hashes;
  - `r`/`s` signature components.
- The 7 hits that were initially unresolved were reviewed individually in tamper-control records:
  - 3 digests computed over shown synthetic bytes;
  - 4 deliberately wrong "claimed" or "expected" values next to the authentic ones.

**Candidate scope.** The 20 synthetic markers are planted fixture templates in the SC-01, SC-08 and SC-14 harnesses and targets, in the assessors' own rule text, and in unit tests. Each was reviewed line by line during engineering.

No sensitive value was found in either scope.

## 6. Dependencies and licences

**Locks.** The D03 locks hold 13 hash-pinned packages (`--require-hashes --only-binary :all:`), and `pip check` is clean on 3.12 and 3.13. Licences come from the installed metadata:

| Licence | Packages |
|---|---|
| Apache-2.0 OR BSD-3-Clause | cryptography |
| Apache | rfc8785, sortedcontainers |
| MIT-0 | cffi |
| BSD-3-Clause | pycparser |
| MIT | pytest, pluggy, iniconfig |
| MPL-2.0 | hypothesis (development only, not redistributed) |
| Apache-2.0 | coverage |
| Apache-2.0 OR BSD-2-Clause | packaging |
| BSD-2-Clause | pygments |

colorama's metadata has no licence field; it is BSD-3-Clause upstream and is marked `sys_platform == 'win32'`.

**Assessment coverage.** These are separate measures:

| Measure | Result |
|---|---|
| Package inventory | 12 locks; 356 lock entries; **282 unique (ecosystem, name, version) identities** |
| Advisory query | 85/85 PyPI identities queried; 197 npm identities not supported by the route |
| Advisory database | PyPI JSON field only. OSV was blocked by the network proxy (403) and was not bypassed. |
| Native libraries | OpenSSL 4.1.1 bundled in the cryptography wheel and llama.cpp vendored by B03: **not assessed** |
| Runtime reachability | not assessed |
| Remediation | none performed |

**Finding.** CVE-2025-69872 (aliases GHSA-w8v5-vhqr-4h9v and PYSEC-2026-2447) affects `diskcache==5.6.3` in the B03 runtime lock at `8f69be1a`. It is **one vulnerability**, it is open, and it has not been remediated. See `D03_B03_DEPENDENCY_SECURITY_FINDING.md`.

## 7. Laboratory container findings (static, unchanged)

These come from the static assessment of `infrastructure/compellio/registry-lab/compose.yaml` and `infrastructure/compellio/bcbcti-lab/compose.yaml`. Both files are JSON-formatted compose definitions.

Findings reported for each file:
- `DEVELOPMENT_MODE`
- `RUNS_AS_ROOT_OR_UNSET_USER`
- `NO_RESOURCE_LIMITS`
- `SECRET_VIA_ENV_VARIABLE`
- `PROCESS_BIND_ALL_INTERFACES`
- `FILESYSTEM_NOT_READ_ONLY`
- `NO_CAP_DROP_ALL`
- `NO_NEW_PRIVILEGES_UNSET`
- `NO_HEALTHCHECK`
- `IMAGE_DIGEST_INDIRECT_UNVERIFIED`

These are development-laboratory definitions, not a production deployment, and they say nothing about one. The files were not modified. Docker was not accessed. Runtime container security remains unverified. SC-05 and SC-14 are static-only assessments.

## 8. Performance and recovery limitations

**Performance.** Benchmarks are local reference computations on one shared 4-vCPU container. Per-run medians, with the median over 3 runs:

| Benchmark | Operations/second |
|---|---|
| SHA-256 1 MiB | 1,453 |
| SHA-256 64 KiB × 4 | 22,875 |
| Ed25519 verification | 9,356 |
| Merkle proof (65,536 leaves) | 82,936 |
| JCS (1,000 members) | 240 |
| Manifest processing (1,000 members) | 1,205 |
| Audit-chain verification (1,000 entries) | 191 |

- These operations differ in kind and size and are not comparable with one another.
- Peak worker RSS was 28–34 MiB.
- Fault-injection totals: 385 attempted = 300 succeeded + 55 failed + 30 timed out.
- Nothing is extrapolated to the product, and no NFR threshold is evaluated.

**Recovery.**
- 5 restart scenarios checked against 6 invariants, using real SIGKILL and restart.
- Backup restored to a separate location with an identical logical dump.
- 0 duplicates, 0 lost and 0 unresolved operations in the tested scenarios.
- 3/3 faulty variants detected.
- Observed recovery took about 0.04–0.10 s.
- The external ledger is a **mock**.
- No production durability is claimed, and no RTO or RPO is approved.

## 9. Package D cumulative status

These are separate inventories and not one integrated suite. The counting units differ: D01 counts faults injected into experiment drivers, D02 counts faulty black-box targets, and D03 counts faulty control-target variants.

| | D01 | D02 | D03 | Total |
|---|---|---|---|---|
| Mechanisms | 12 experiments | 18 scenarios | 20 controls | 50 |
| Tests | 197 | 106 | 132 | 435 |
| Deliberate faults detected | 67 | 106 | 108 | 281 |
| Final mutants killed | 24 | 34 | 36 | 94 |
| Acceptance | 33 PASS / 1 PARTIAL (34) | 38 PASS / 2 PARTIAL (40) | 44 PASS / 2 PARTIAL (46) | 115 PASS / 5 PARTIAL (120) |

## 10. Prerequisites for formal validation, and independent-evaluator limitations

**Prerequisites:**
- the integrated product (P34);
- approved interfaces: IF-28..IF-32 are unapproved, IR-01..IR-52 are proposed, and the IF-26/IF-27 wire schemas are not refined;
- genuine Compellio Registry, BCBCTI and Asset Explorer integrations;
- approved thresholds (NFR-02..07, NFR-09, NFR-16);
- decisions on PD-04, OD-JCS-1, OD-K-7, OD-K-9, OD-CHAIN-1, OD-MERKLE-1/2, OD-ED-1 and C01-07;
- PostgreSQL for SC-05;
- approved advisory sources;
- resolution of CVE-2025-69872 for the B03 runtime.

**Independent-evaluator limitations.** D03 was engineered and verified within one cloud session. It is not an independent evaluator. Reproduction has been shown within one workspace only.
