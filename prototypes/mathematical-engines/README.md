# VERITRACE mathematical and cryptographic reference engines (CLAUDE.C01)

> **Prototype.** This package provides preliminary engineering evidence only. It does not pass P16, P17 or P24. It does not complete EXP-01–EXP-04 or any BB scenario, and it does not count toward a release gate. It defines no backend route, database schema, authentication contract or key-management policy. [Engineering report](../../docs/cloud/package-c/CLAUDE.C01_ENGINEERING_REPORT.md)

The package is a standalone pure-Python library. It runs with no database, web framework, authentication, Docker, Compellio runtime, blockchain access, AI API or GPU.

## Setup

Requires CPython 3.12 or 3.13. It has been tested on 3.12.3 and 3.13.18. Every dependency is pinned with hashes, and the virtual environment lives outside the repository.

```bash
cd prototypes/mathematical-engines
python3.12 -m venv /tmp/vt-math && /tmp/vt-math/bin/python -m pip install --require-hashes --only-binary :all: -r requirements.txt -r requirements-dev.txt
/tmp/vt-math/bin/python -m pytest -q                                   # 589 tests
/tmp/vt-math/bin/python -m coverage run -m pytest -q && /tmp/vt-math/bin/python -m coverage report
PYTHONPATH=src /tmp/vt-math/bin/python -m veritrace_math.demo          # synthetic end-to-end demo
PYTHONPATH=src /tmp/vt-math/bin/python benchmarks/run_benchmarks.py --quick
```

Test prerequisites:
- `node` (≥ 20) runs the independent JCS oracle.
- GNU coreutils `sha256sum` is the independent SHA-256 oracle.
- `docs/evidence/P04.01` must be present in the checkout for the historical reproduction tests.

Only these tests skip when a prerequisite is absent. Hypothesis runs with a derandomized profile and no example database.

| Path | Purpose |
|---|---|
| `src/veritrace_math/` | Engines A–F, digest parsing, result model, demo |
| `tests/` | Unit, known-answer, property, differential, historical and tamper tests |
| `tests/oracles/` | Independent oracles: spec-literal recursive RFC 9162 (Python) and ECMAScript JCS (Node) |
| `vectors/` | FIPS 180-2 SHA-256 KATs, plus pinned third-party vectors with per-file SHA-256 in `PROVENANCE.json` |
| `benchmarks/` | Bounded micro-benchmarks, used as EXP-01–04 preparation only |
| `scripts/record_provenance.py` | Regenerates `vectors/PROVENANCE.json` after a deliberate vector update |

## Interface handoff for Codex

The canonical byte contracts come from `docs/research/CRYPTOGRAPHY_RESEARCH.md` and `docs/product/EVIDENCE_LIFECYCLE_SPECIFICATION.md`. All digests are 32 binary bytes. Hex is presentation only, and `parse_digest` accepts exactly 64 hex characters or exactly 32 bytes.

### Results

Every `verify_*` function returns a `CheckResult(check, outcome, reason, detail, observed)`.
- **`outcome`** uses the canonical verifier outcomes: VALID, INVALID, UNTRUSTED, MISSING, UNAVAILABLE, INDETERMINATE, NOT_APPLICABLE.
- **`reason`** is a **local prototype** vocabulary; P24 owns the final reason codes.
- **Never VALID without a reference:** a missing reference gives MISSING.
- **Malformed input or reference** gives INDETERMINATE.
- **Mismatch** gives INVALID.
- **Scope of VALID:** it establishes cryptographic integrity relative to the supplied commitment only. It does not establish accuracy, authenticity, completeness, trust or risk.

### Engines

| Engine | Functions | Contract | Error behaviour |
|---|---|---|---|
| A Raw (M07/M08, CAP-07-01) | `sha256_bytes`, `sha256_stream`, `sha256_file`, `verify_bytes`, `verify_file` | H_E = SHA-256(exact bytes). No normalization. `str` input is refused. | `TypeError` for text; `BoundExceeded` above `max_bytes`; missing file → MISSING |
| B JCS (M07) | `parse_strict`, `canonicalize`, `canonicalize_value`, `jcs_sha256`, `verify_jcs_digest` | RFC 8785 via `rfc8785` 0.1.4, plus a strict parsing boundary. H_M = SHA-256(JCS(M)) | `MalformedJSON`, `DuplicateMember`, `UnsupportedValue` (all `JCSError`) |
| C Registry (M12/M22) | `Representation`, `representation_digest`, `verify_representation`, `compare_representations`, `verify_registry_contract`, `parse_registry_checksum`, `observed_root_text_model` | Three separate representations: ORIGINAL_BYTES, RFC8785_CANONICAL, REGISTRY_STORED_TEXT. Never interchanged. | The contract-level check is INDETERMINATE / CONTRACT_UNRESOLVED unless the caller passes an explicitly approved representation |
| D Hash chain (M07, CAP-07-03) | `GENESIS`, `link`, `build_chain`, `chain_head`, `verify_link`, `verify_chain`, `verify_digest_sequence` | C_0 = 0^32; C_i = SHA-256(C_{i−1} ‖ H_Mi) | Not VALID without a trusted head (MISSING). Duplicate digests are reported, not failed. |
| E Merkle (M07/M22, IN-05) | `leaf_hash`, `node_hash`, `veritrace_leaf_hash`, `MerkleTree` (`root`, `inclusion_proof`, `consistency_proof`), `root_from_inclusion_proof`, `verify_inclusion`, `verify_manifest_inclusion`, `verify_consistency` | RFC 9162 shape: H(empty); leaf H(0x00 ‖ H_Mi); interior H(0x01 ‖ l ‖ r); split at the largest power of two below n; promote, never duplicate | Structural errors → INVALID / INVALID_PROOF. A malformed root → INDETERMINATE. |
| F Ed25519 (M07/M22, CAP-07-02) | `manifest_signing_message`, `verify_manifest_signature`, `verify_ed25519`, `signer_trust`; `sign_manifest_digest_for_testing` (synthetic keys only) | Pure Ed25519 over `"VERITRACE/MANIFEST/v1" ‖ 0x00 ‖ H_M` (54 bytes) | Malformed signature or key → INDETERMINATE. `signer_trust` is always INDETERMINATE (PD-04). |

### Assumptions callers must honour

- **Merkle tree size.** Proofs do not authenticate tree size by themselves (an RFC 9162 property). Take the size and root from the same trusted checkpoint, and bind size, scope and algorithm into the anchored manifest as the canonical spec requires.
- **Hash chain.** The chain formula carries no tenant, stream, epoch or position. Those belong in the signed checkpoint, whose encoding is not yet specified.
- **JCS input.** JCS accepts JSON *text*. Number tokens become IEEE doubles. Silent-precision integer tokens are rejected, and underflow and overflow are rejected (see report OD-JCS-1).
- **Ed25519 policy.** Verification uses OpenSSL's verifier, which accepts small- or mixed-order public keys that satisfy the cofactored equation (all 29 Wycheproof "acceptable" cases). A stricter key policy is a PD-04 decision.

### Future adapters required (not provided)

- Approved manifest schema, envelope and package formats (P16/P24).
- Checkpoint encoding and signing (P17).
- Key, trust and revocation configuration (PD-04).
- Batch scope binding and timing (PD-08).
- Exact TAR and RPC retrieval with an approved representation for each Registry build (P22/P24, after the Compellio clarification).
- Persistence and outbox (P11+).
- CLI and exit codes (P24).
- A streaming or out-of-core Merkle builder for very large batches. The current tree materializes all nodes.

### Dependencies

All are pinned by hash in `requirements*.txt`:
- Runtime: `rfc8785` 0.1.4 (Apache-2.0) and `cryptography` 51.0.1 (Apache-2.0 OR BSD-3-Clause), which pull in `cffi` 2.1.1 (MIT-0) and `pycparser` 3.12 (BSD-3-Clause).
- Development: `pytest` 9.2.0 (MIT), `hypothesis` 6.170.28 (MPL-2.0, used for tests only and not distributed), `coverage` 7.18.0 (Apache-2.0).
