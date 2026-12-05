# CLAUDE.C01 engineering report: independent cryptographic and mathematical reference engines

| Field | Value |
|---|---|
| Date | 5 December 2026 (cloud session) |
| Package | C, authorized by the developer after GIT.02 |
| Branch | `research/veritrace-mathematics`, created locally from `28968c9e35f5a7b7231825e94e3bf8bea0950558`. Not pushed. No commits. |
| Writable paths used | `prototypes/mathematical-engines/` and `docs/cloud/package-c/` only |
| Classification | **Preliminary engineering evidence (prototype).** No phase gate, experiment, black-box scenario or release gate is satisfied. Design, implementation and verified runtime behaviour are reported separately below. |

Machine-readable results are in [C01_RESULTS.json](C01_RESULTS.json) and [C01_BENCHMARK_RESULTS.json](C01_BENCHMARK_RESULTS.json). Setup instructions and the Codex interface handoff are in [the package README](../../../prototypes/mathematical-engines/README.md).

## 1. Canonical sources used

| Topic | Source | Status in sources |
|---|---|---|
| H_E, H_M, Ed25519 message, chain, Merkle shape | `docs/research/CRYPTOGRAPHY_RESEARCH.md` ("Proposed byte-level contract"), `docs/product/EVIDENCE_LIFECYCLE_SPECIFICATION.md` ("Byte and proof contract") | Specified byte-exactly |
| JCS rules and Registry discrepancy | `docs/integrations/CRYPTOGRAPHIC_VERIFICATION_SPECIFICATION.md` | CONFLICTING_EVIDENCE, preserved |
| Check outcomes | `docs/product/INDEPENDENT_VERIFIER_SPECIFICATION.md` | Canonical outcome names reused |
| Merkle model | `docs/research/ADAPTIVE_MERKLE_BATCHING_MODEL.md` | RFC 9162 topology; batching policy is PD-08 |
| Vectors and evidence | `docs/integrations/runtime/P04_JCS_VECTORS.json`; `docs/evidence/P04.01/{SYNTHETIC_FIXTURES,CHECKSUM_COMPARISON}.json`, `RPC_EVIDENCE.jsonl`, `EXPERIMENT_OUTCOMES.md` | Read-only; SHA-256 recorded in C01_RESULTS.json |
| Experiments, controls, scenarios | `SCIENTIFIC_EXPERIMENT_CATALOG.json` (EXP-01–04), `SECURITY_CONTROL_CATALOG.json` (SC-07, SC-09, SC-17, SC-20), `BLACK_BOX_SCENARIO_CATALOG.json` (BB-02–05, BB-17) | Remain NOT_EXECUTED |

No mathematical definition had to be invented. Where a definition is absent, the component is deferred (section 4).

## 2. Implemented engines

The library is in `src/veritrace_math/`: 1,328 lines of source code, with 1,534 lines of tests and oracles.

**Engine A: raw evidence (`raw.py`)**
- Implements H_E = SHA-256 over the exact bytes, using one-shot, streaming and file hashing, with a byte bound.
- Never encodes or normalizes text. A `str` input raises `TypeError`.

**Engine B: RFC 8785 (`jcs.py`)**
- Serialization is delegated to `rfc8785` 0.1.4, and I reviewed its source.
- The strict parsing boundary is implemented here. It rejects:
  - non-UTF-8 input and BOMs;
  - duplicate member names, compared after unescaping;
  - NaN and ±Infinity;
  - overflow;
  - non-zero underflow;
  - lone surrogates in strings or member names;
  - integer tokens that would be silently rounded;
  - excessive nesting.

**Engine C: Registry checksum (`registry.py`)**
- Keeps three representations separate: `ORIGINAL_BYTES`, `RFC8785_CANONICAL` and `REGISTRY_STORED_TEXT`.
- The contract-level check returns INDETERMINATE / CONTRACT_UNRESOLVED unless a caller explicitly supplies an approved representation. This package approves none.
- `observed_root_text_model` reproduces the P04.01 observation that whitespace outside the root is absent. It is labelled as an observed model, not an upstream contract.

**Engine D: hash chain (`hashchain.py`)**
- Implements C_0 = 0^32 and C_i = SHA-256(C_{i−1} ‖ H_Mi) exactly. Verification covers per-link and segment checks, from genesis or from a trusted checkpoint.
- The overall result is never VALID without a trusted head.
- A repeated digest is reported as an observation, because replay control is a separate canonical mechanism.

**Engine E: Merkle (`merkle.py`)**
- Implements the RFC 9162 shape, with the last node promoted and never duplicated.
- Generates inclusion and consistency proofs.
- Verifies with the RFC 9162 §2.1.3.2 and §2.1.4.2 algorithms.
- Offers a VERITRACE profile in which each leaf is H(0x00 ‖ H_Mi) and H_Mi must be 32 bytes.

**Engine F: Ed25519 (`signature.py`)**
- Implements pure Ed25519 through `cryptography` 51.0.1 (its bundled OpenSSL 4.1.1; corrected at publication, see `C01_PUBLICATION_RECORD.md`) over the canonical 54-byte message `"VERITRACE/MANIFEST/v1" ‖ 0x00 ‖ H_M`.
- Signing is test-only and uses synthetic seeds.
- `signer_trust` always returns INDETERMINATE (PD-04).

**Result model (`outcomes.py`)**
- Uses the canonical outcomes: VALID, INVALID, UNTRUSTED, MISSING, UNAVAILABLE, INDETERMINATE and NOT_APPLICABLE.
- Reason codes are a local prototype vocabulary. The directive's status names map onto them as follows: VERIFIED→VALID; CONTENT_MISMATCH, INVALID_PROOF, INVALID_SIGNATURE and INVALID_REFERENCE → INVALID; MISSING_EVIDENCE→MISSING; UNSUPPORTED_REPRESENTATION→INDETERMINATE.
- Every serialized result states that integrity is separate from accuracy, authenticity, completeness, trust and risk.

**Demonstration (`demo.py`)**
- Runs an end-to-end pipeline on synthetic data, with controlled tampering.
- It shows that a raw byte flip affects only H_E, while a changed manifest field invalidates the JCS digest, the signature, the Merkle inclusion and the chain.

## 3. Verification performed (actual runs)

| Run | Collected | Passed | Failed | Skipped |
|---|---|---|---|---|
| CPython 3.12.3 (hash-verified venv) | 589 | 589 | 0 | 0 |
| CPython 3.13.18 (hash-verified venv) | 589 | 589 | 0 | 0 |
| Fresh environment from README commands (3.12.3) | 589 | 589 | 0 | 0 |

**Coverage.** `coverage` 7.18.0 with branch measurement gives identical results on both interpreters: 720 statements with 12 missed, 208 branches with 5 partial, and **98 % combined**. The uncovered paths are:
- an OpenSSL invalid-point rejection for a 32-byte public key (`signature.py` 64–65);
- the unknown-`Representation` guard;
- defensive type guards;
- two re-parse fallbacks in the chain verifier.

**Independent oracles.** None of these reuses the implementation's algorithm.

| Area | Oracle | Result |
|---|---|---|
| SHA-256 | Four FIPS 180-2 KATs, re-checked with GNU coreutils `sha256sum`; a 24 MiB+7 file compared with `sha256sum` | All match |
| JCS | Repository P04 vectors J01–J12 | 12/12 |
| JCS | cyberphone/json-canonicalization testdata (6 files) | 6/6 |
| JCS | RFC 8785 Appendix B (9 values) | 9/9 |
| JCS | **Node.js v22.23.5 ECMAScript engine**: 100,240 IEEE-754 bit patterns | 0 mismatches |
| JCS | Node.js v22.23.5: 3,000 random Unicode-heavy documents | 0 mismatches |
| Merkle | transparency-dev roots for sizes 0–8 | 9/9 |
| Merkle | transparency-dev inclusion and consistency vectors (98 + 98, positive and mutated) | 195 agree; 1 documented stricter divergence (section 5) |
| Merkle | Spec-literal recursive RFC 9162 oracle (`tests/oracles/rfc9162_reference.py`) | Roots for n = 0–300; every inclusion path for n ≤ 64 and selected larger n; every consistency pair for n ≤ 40; a 16,387-leaf tree |
| Ed25519 | Wycheproof (210 cases, including RFC 8032 §7.1 Tests 1, 2, 3 and 1024) | 117 valid→VALID; 64 invalid→non-VALID (52 INVALID, 12 INDETERMINATE malformed); 29 "acceptable"→VALID |
| Hash chain | Spec-literal fold, plus a first-link KAT checked with `sha256sum` | Match |

**Property-based tests.** Seven Hypothesis properties each ran 300 passing examples with no failures, under a derandomized profile with no example database. They cover:
- chunking invariance;
- JCS idempotence and member-order and whitespace invariance;
- array-order significance;
- detection of any single chain mutation;
- chain-versus-oracle agreement;
- Merkle proof validity and wrong-index rejection.

**Tamper and negative tests.** Every single-bit flip is rejected across 64 bytes of evidence (512 flips), every bit of every Merkle sibling, and all 512 bits of a signature. The suite also covers:
- appended, truncated and normalized bytes;
- 26 malformed or out-of-domain JSON inputs;
- six invalid-UTF-8 and BOM byte inputs;
- 14 inclusion-proof manipulations;
- consistency manipulations;
- a removed, reordered, duplicated or changed chain entry, an invalid predecessor, and a wrong head or length;
- malformed digests, checksums, keys and signatures.

### Historical evidence reproduction (Engine C)

On-chain words were taken from the **raw `eth_call` responses** in `RPC_EVIDENCE.jsonl`. All 17 equal the summary file's values.

| Representation | Recomputed matches | Agrees with preserved record |
|---|---|---|
| Exact stored Registry root text (`pinnedRootUtf8`) | **17 / 17** | yes (`independentPinnedInputMatches`) |
| RFC 8785 of submitted bytes | **2 / 17** (J04-1, J06-2) | yes (`rfc8785Matches`) |
| Exact submitted request bytes | 16 / 17 (configuration-change differs) | yes (`exactRequestMatches`) |

Further results:
- **JCS protocol verdicts.** Deriving them from digests gives **9 FAIL** (J01–J03, J05–J09, J12). J04 passes, and the parser rejects J10 and J11. This equals the preserved `EXPERIMENT_OUTCOMES.md` table.
- **Canonical bytes.** Our JCS output equals the historical Node output for all 17 fixtures.
- **Vector identity.** `P04_JCS_VECTORS.json` hashes to the `vectorsSha256` recorded by P04.01.
- **V01 not reproduced.** Its contract-index evidence is outside Package C.

**The upstream discrepancy is not resolved by this work.** The Guide v1.1 RFC 8785 claim still conflicts with the pinned Registry `RootElement.ToString()` behaviour, and the Compellio clarification remains required.

## 4. Deferred components

| Component | Reason |
|---|---|
| Signed chain checkpoint encoding and signing (tenant, stream, epoch, position and head) | Byte encoding is not specified canonically (P17, PD-04) |
| Manifest schema, detached envelope and package format | P16/P24 freeze these |
| Key management, distribution, trust anchors, rotation, revocation and tenant key ownership | PD-04, explicitly not frozen |
| Batch scope, sequence and algorithm binding into the anchored manifest; batching and timing policy | PD-08 and P17; schema unspecified |
| Registry contract verdict, TAR and RPC retrieval, chain identity and version mapping | Needs the Compellio clarification and genuine integration (P22/P24) |
| CLI, exit codes, final reason codes | P24 |
| Streaming or out-of-core Merkle builder | Not needed for the prototype bounds; the current tree materializes O(n) nodes |

## 5. Findings and open decisions (escalated, not resolved)

- **OD-JCS-1 (number admission).** RFC 8785 maps every number to a double. The prototype additionally rejects overflow, non-zero underflow and integer tokens that would be silently rounded (for example `9007199254740993`). It still accepts the ECMAScript shortest rendering of a double, such as `48766610556726940`, which JCS itself emits above 2^53.
  - The first draft rejected every inexact integer. That broke idempotence on JCS's own output, and the property test caught it, so the rule was refined.
  - This boundary is a local choice. The strict I-JSON schema that P16 owns must confirm it.
- **OD-MERKLE-1 (size authentication).** An RFC 9162 proof does not authenticate the tree size.
  - A size-11 proof for index 6 verifies with a claimed size of 12, and consistency (5→13) verifies for claimed second sizes 9–16.
  - This is inherent to RFC 9162, not a defect. It confirms the canonical requirement to bind the size into the anchored manifest. Callers must take the size and root from the same trusted checkpoint.
- **OD-MERKLE-2 (strict width).** One transparency-dev vector expects acceptance of a 12-byte placeholder root when the sizes are equal. The prototype applies the canonical strict-width rule and returns INDETERMINATE / MALFORMED_REFERENCE. The test asserts this divergence explicitly.
- **OD-ED-1 (key policy).** OpenSSL accepts all 29 Wycheproof "acceptable" cases (small- or mixed-order public keys that satisfy the cofactored equation). Whether VERITRACE requires a strict subgroup or key policy belongs to PD-04.
- **OD-CHAIN-1 (no framing).** The canonical chain formula has no domain tag or position. Its 64-byte input differs in length from the 65-byte Merkle interior input, so the two cannot be confused. Scope binding relies entirely on the checkpoint, which is deferred.
- **Registry contract.** Unchanged: CONFLICTING_EVIDENCE and UNRESOLVED.

## 6. Measured performance (bounded; EXP-01–04 preparation only)

**Environment.** Intel Xeon @ 2.30 GHz, 4 logical CPUs, 15.7 GiB RAM, a shared virtualized cloud container. The benchmark JSON `openssl` field (3.0.13) is the Python standard-library `ssl` module; `cryptography` uses its bundled OpenSSL 4.1.1 (corrected at publication). Timings are medians, with p05/p95, min/max, standard deviation and coefficient of variation recorded in the JSON.

**Run-to-run variability.** I ran the full benchmark twice on Python 3.13. The two runs differed by under 5 % on every headline metric. Python 3.12 is within ±25 % (Merkle build 87 ms versus 68–72 ms).

| Measurement (Python 3.13.18, run 1) | Result |
|---|---|
| SHA-256 in memory | 1 KiB: 1.0 µs · 64 KiB: 35 µs (1,781 MiB/s) · 1 MiB: 568 µs (1,760 MiB/s) · 16 MiB: 9.6 ms · 64 MiB: 50.7 ms (1,262 MiB/s; higher variance) |
| SHA-256 file stream (128 MiB, page-cached) | 1,397 MiB/s (64 KiB chunks) · 1,324 MiB/s (1 MiB chunks); about 1 MiB peak traced memory |
| JCS + SHA-256 | 10 members: 122 µs · 100: 1.10 ms · 1,000: 11.0 ms · 10,000 members (1.76 MB): 118 ms, 7.8 MB peak traced |
| Merkle root build | 1,000 leaves: 0.95 ms · 65,536: 68 ms (10.2 MB) · 131,072: 142 ms (20.3 MB peak traced) |
| Inclusion proof, per proof | 131,072 leaves: generate 1.3 µs, verify 12.4 µs; 17 nodes = 544 bytes (= ⌈log₂ n⌉) |
| Hash chain, 100,000 entries | build 94 ms · verify stored links 310 ms · recompute from digests 46 ms; 20.5 MB peak traced |
| Ed25519 (54-byte message) | sign 52 µs · verify 88 µs (p95 104 µs) |
| Process maximum RSS | 178 MiB (full run, including 128 MiB test buffers) |

**Measurement limitations:**
- This is a single shared virtual machine, with no CPU pinning and no isolation from other tenants.
- Python-level timing includes interpreter overhead.
- `tracemalloc` peaks count Python allocations only.
- File throughput is measured from the page cache, not disk.
- Consistency-proof generation for non-aligned sizes recomputes partial subtrees (for example 199 µs at n = 1,000).

**Scope.** These numbers describe this pure-Python prototype only. They are **not** EXP-01–04 results and must not be extrapolated to the integrated system.

## 7. Dependency integrity and licensing

- **Pinning.** All packages are pinned with `--require-hashes` and installed as binary-only wheels from PyPI into venvs outside the repository. No global or repository manifest was changed.
- **Licences.** Runtime dependencies are Apache-2.0, BSD-3-Clause and MIT-0. Test-only dependencies are MIT, MPL-2.0 (Hypothesis, not distributed) and Apache-2.0. The third-party vectors are Apache-2.0, with each `LICENSE` file kept, and pinned by commit with per-file SHA-256 in `vectors/PROVENANCE.json`. A test re-verifies all 213 files.
- **Review.** I reviewed the source of `rfc8785` 0.1.4.
- **Vulnerability scan NOT performed.** `api.osv.dev` was refused by the environment proxy and no scanner was installed. This, together with the `cryptography` OpenSSL-backend policy question (OD-ED-1), keeps C01-17 at PARTIAL.
- **Official artifacts.** The competition artifacts (C, T, G) were **not** hash-verified in the cloud, because they are absent from the repository by design.

## 8. Acceptance conditions

| ID | Result | Evidence |
|---|---|---|
| C01-01 | PASS | HEAD and remote `main` and `feature/veritrace-v0-foundation` are all `28968c9e…`; the branch was created from it |
| C01-02 | PASS | 248 new untracked files, all under the two authorized paths; no tracked file modified; no commits or pushes |
| C01-03 | PASS | Engine A; KATs plus coreutils; bit-flip, normalization, bound and invalid-digest tests |
| C01-04 | PASS | Repository, cyberphone and Appendix B vectors, plus Node differential (100,240 numbers, 3,000 documents) |
| C01-05 | PASS | Three separate representation functions; contract check INDETERMINATE without approval |
| C01-06 | PASS | Reproduced 17/17, 2/17 and 9 FAIL from raw evidence; discrepancy preserved and unresolved |
| C01-07 | PARTIAL | Chain construction and verification fully implemented and tested; signed-checkpoint encoding deferred (unspecified) |
| C01-08 | PASS | Roots equal transparency-dev and the recursive oracle for n = 0–300 and 16,387 |
| C01-09 | PASS | Inclusion and consistency generation equal to the oracle; RFC 9162 verifiers |
| C01-10 | PASS | Mutated vectors, sibling bit flips and 14 manipulations rejected; size-authentication limit documented |
| C01-11 | PASS | Malformed JSON, UTF-8, digests, checksums, keys, signatures, proofs and bounds tested |
| C01-12 | PASS | Ed25519 primitive assessed with RFC 8032 and Wycheproof; PD-04 not frozen; OD-ED-1 raised |
| C01-13 | PASS | 589/589 on 3.12.3 and 3.13.18; fresh-environment replay |
| C01-14 | PASS | coreutils, Node ECMAScript, recursive RFC 9162, third-party vectors, preserved P04 evidence |
| C01-15 | PASS | Three measured runs recorded with environment and variability |
| C01-16 | PASS | README commands replayed from scratch: 589 passed, demo and quick benchmark ran |
| C01-17 | PARTIAL | Hashes and licences assessed; vulnerability-database scan blocked |
| C01-18 | PASS | README interface handoff |
| C01-19 | PASS | No canonical, contract, schema, specification, laboratory, progress, blocker, report or evidence file touched |
| C01-20 | PASS | No phase, EXP, BB or gate status claimed or changed |

## 9. Next required action

The developer reviews this report and the branch contents, then decides on:
1. publication (push of `research/veritrace-mathematics`, or the session-designated branch if the environment requires it);
2. OD-JCS-1, OD-MERKLE-1 and OD-ED-1, for routing to the P16, P17 and PD-04 owners;
3. whether Codex should adopt, wrap or reject the library for P16, P17, P22 and P24.

Until then, nothing is committed.
