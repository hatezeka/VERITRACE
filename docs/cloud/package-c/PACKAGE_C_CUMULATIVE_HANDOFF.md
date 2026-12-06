# Package C: Cumulative Handoff (C01 + C02 + C03, eleven reference engines)

Package C contains research prototypes only, in `prototypes/mathematical-engines/` on branch `research/veritrace-mathematics`. None of them is an integrated VERITRACE component. Package C has no database, API, authentication, Docker service, Compellio registration, live chain read or AI inference.

| Package | Commit |
|---|---|
| C01 | `ad03e4b` |
| C02 | `f33b4de` |
| C03 | published per `C03_PUBLICATION_RECORD.md` |

Detail lives in the per-package documents, which this handoff summarises without replacing:

- `CLAUDE.C01_ENGINEERING_REPORT.md` (C01 has no separate handoff; see its §2 and §4–§7)
- `C02_INTEGRATION_HANDOFF.md`
- `C03_INTEGRATION_HANDOFF.md`
- the three engineering reports, and the `*_RESULTS.json` and `*_BENCHMARK_RESULTS.json` files

**Reading rule.** Each item below is one of three kinds:

- **Reusable**: executable reference code with tests, which the integration may adopt, wrap or re-implement against the oracles.
- **Requires development**: absent from Package C.
- **Open**: an unresolved decision. A prototype assumption is never a permanent architecture decision.

## 1. Engines, paths, interfaces and contracts

Paths are relative to `prototypes/mathematical-engines/`. Python packages: `veritrace_math` (C01, `src/`), `veritrace_c02` (`c02/src/`) and `veritrace_c03` (`c03/src/`). Every check returns the canonical outcome vocabulary: VALID, INVALID, UNTRUSTED, MISSING, UNAVAILABLE, INDETERMINATE, NOT_APPLICABLE. The C01 `CheckResult` carries a local, non-contractual `Reason`.

| # | Engine | Source path | Public interface (reference) | Input → output contract | Mathematical assumption |
|---|---|---|---|---|---|
| A | Raw SHA-256 | `src/veritrace_math/raw.py` | `sha256_bytes`, `sha256_stream`, `sha256_file`, `verify_bytes`, `verify_file` | exact bytes (bounded) + expected 32-byte digest → `CheckResult` | FIPS 180-4 over exact bytes; no normalisation |
| B | RFC 8785 JCS digest | `src/veritrace_math/jcs.py` | `parse_strict`, `canonicalize`, `canonicalize_value`, `jcs_sha256`, `verify_jcs_digest` | manifest JSON → canonical bytes / H_M → `CheckResult` | RFC 8785; duplicate members rejected; number admission OD-JCS-1 |
| C | Registry checksum representations | `src/veritrace_math/registry.py` | `Representation`, `parse_registry_checksum`, `representation_digest`, `verify_representation`, `compare_representations`, `verify_registry_contract` | submitted bytes + rendered checksum → per-representation `CheckResult`; contract verdict unresolved | three explicitly defined representations: ORIGINAL_BYTES, RFC8785_CANONICAL, REGISTRY_STORED_TEXT; none approved |
| D | Hash chain | `src/veritrace_math/hashchain.py` | `link`, `build_chain`, `chain_head`, `verify_link`, `verify_chain`, `verify_digest_sequence` | manifest digests (+ trusted head and length) → `ChainReport` | C_i = SHA-256(C_(i−1) ‖ H_Mi), genesis 0^32; no framing (OD-CHAIN-1) |
| E | RFC 9162 Merkle | `src/veritrace_math/merkle.py` | `MerkleTree.from_manifest_digests`, `.root`, `.inclusion_proof`, `.consistency_proof`; `verify_inclusion`, `verify_manifest_inclusion`, `verify_consistency`, `veritrace_leaf_hash` | leaves / proof + trusted (size, root) → `CheckResult` | RFC 9162 MTH; VERITRACE leaf 0x00 ‖ H_M; size not authenticated by proof (OD-MERKLE-1); strict width (OD-MERKLE-2) |
| F | Ed25519 manifest signature | `src/veritrace_math/signature.py` | `manifest_signing_message`, `verify_ed25519`, `verify_manifest_signature`, `signer_trust` (always non-VALID: trust is external); `sign_manifest_digest_for_testing` (tests only) | public key + H_M + signature → `CheckResult` | RFC 8032 via `cryptography`; message "VERITRACE/MANIFEST/v1" ‖ 0x00 ‖ H_M; key policy OD-ED-1 |
| G | Provenance graph | `c02/src/veritrace_c02/graph.py`, `consistency.py` | `ProvenanceGraph.add_node`, `add_edge`, `dispute_edge`, `record_availability`, lineage queries, `support_status`, `projection_digest`, `verify_snapshot`; `consistency.*` | tenant-qualified nodes and edges (append-only, `expected_revision`) → `MutationResult`, traversals labelled COMPLETE / PARTIAL / NOT_VISIBLE | edges are assertions; only `derived_from` and `custody_successor` acyclic; endpoint types OD-G-1 |
| H | Missing-evidence detection | `c02/src/veritrace_c02/gaps.py` | `MissingEvidenceDetector.register_profile`, `register_epoch`, `observe`, `apply_checkpoint`, `record_heartbeat`, `evaluate`, `close_scope`, `revise_basis`, `gaps`, `missing_intervals` | observations, epochs, trusted checkpoints → SM-06 gap states and transitions | gaps only within authenticated epochs; grace policies are experimental inputs (PD-08) |
| I | Multidimensional trust intelligence | `c03/src/veritrace_c03/trust.py`, `risk.py` | `trust.evaluate_trust(TrustInput, TrustPolicy)`, `trust.completeness_from_detector`, `trust.wilson_interval`; `risk.assess_risk(RiskInput, RiskPolicy)` | per-check results, completeness, reliability, quality, labelled model inputs → `TrustAssessment` with T(e,p) = (I, A, C, R, Q, U), proof gate, explanation; separate `RiskAssessment` | noncompensatory proof gate; no scalar score; Wilson interval per (source, cohort) over dependency-deduplicated adjudications; models have no authority |
| J | Adaptive Merkle batching | `c03/src/veritrace_c03/batching.py`, `simulator.py` | `BatchScheduler.admit`, `step`, `close`, `resolve_held`, `record_anchor_observation`, `conservation`; `FixedSizePolicy`, `FixedTimePolicy`, `AdaptiveDeadlinePolicy`; `validate_batch`, `verify_trusted_binding`, `deadline_report`; `simulator.simulate` | `BatchItem` (tenant, ref, H_M, arrival, deadline, scope) → `AdmissionResult`, `SealedBatch` (root, proofs, SM-03 state), `ConservationReport` | t_B + s_B − a_i ≤ D_i with guard; serial guarded writer; rent-or-buy cost trigger (OD-J-1, not proven optimal); ANCHORED only with a trusted exact (tenant, size, root) |
| K | Independent verification toolkit | `c03/src/veritrace_c03/verifier.py`, `trustconfig.py` | `verifier.verify_package(VerificationPackage, VerificationPolicy, TrustConfiguration)`, `verifier.compose_disposition`, `verifier.integrity_checks_for_trust`; P04.01 boundary via `workflow.registry_boundary`; `trustconfig.KeyTrustStore.resolve`, trusted checkpoint and external reference types | labelled prototype package + independently selected policy + independent trust config → `VerificationReport` (every check, SM-02 history, disposition, ignored producer assertions) | composition rule from INDEPENDENT_VERIFIER_SPECIFICATION; package-supplied references UNTRUSTED |

The combined demonstration is `c03/src/veritrace_c03/workflow.py` (`python -m veritrace_c03.workflow`). It runs all eleven engines.

**Dependency order:** A and B, then C, D, E and F, then G and H, then I, J and K.

- Engine K orchestrates A–H.
- Engine I consumes K's per-check results and H's completeness evidence.
- Engine J uses E for roots and proofs. It feeds trusted checkpoints to K only after **verified** anchoring, never from simulation.

## 2. Canonical phase mapping

Phases are taken from `ENGINEERING_ROADMAP.json`. The mapping is for reference only; no phase is completed.

| Engines | Phases | Production obligations not met by Package C |
|---|---|---|
| A, B, F | P16 Hashing and Digital Signatures | approved manifest schema and I-JSON profile; signature envelope, key distribution, rotation, revocation (PD-04) |
| C | P04 Compellio Integration Proof, P22 Compellio Registry Gateway | approved Registry checksum representation |
| D, E | P17 Hash Chains and Merkle Trees | signed checkpoint encoding (C01-07); authenticated tree size (OD-MERKLE-1) |
| G | P20 Evidence Provenance Graph | persistence; tenant-scoped storage |
| H | P26 Missing Evidence Detection | PD-08 gap timing; persistence |
| I | P32 Cyber Trust Intelligence Engine | approved state vocabulary and precedence; calibrated reliability and risk scales (EXP-09); model-input governance (EXP-10 / EXP-11); persistence |
| J | P17 Hash Chains and Merkle Trees (IN-05), with P22 / P23 for anchoring and recovery | durable outbox; Registry write admission (M12 Registry Gateway); measured cost and confirmation distributions (PD-08, EXP-04 / EXP-12); writer capacity |
| K | P24 Independent Verification Toolkit, with P22 | package format, CLI and exit codes; live reader under policy; trusted-reference distribution |

## 3. Security limitations

- **Trust anchors are inputs.** Keys, Merkle and chain checkpoints, and external references come from caller-supplied statements with a recorded basis. In the demonstration they are SYNTHETIC; that is labelled, and they are never genuine anchors. Nothing in Package C distributes, rotates or revokes keys (PD-04).
- **Signed checkpoint encoding** is unspecified (C01-07). A checkpoint is "trusted" only because the caller says so.
- **Registry:** no checksum representation is approved, and `registry_contract` is INDETERMINATE for all 17 P04.01 commitments. The preserved observations and representation results are:
  - stored text: 17/17;
  - original bytes: 16/17;
  - RFC 8785: 2/17.

  No live read was made.
- **Authentication:** no actor is authenticated or authorised. Engines record `actor` and tenant but enforce only the partitioning they are given.
- **Dependency audit** (C01-17) is PARTIAL:
  - OSV could not be reached through the environment proxy.
  - PyPI returned no advisories for the 13 pinned packages. That is not evidence that none exist.
  - The bundled OpenSSL 4.1.1 in `cryptography` 51.0.1 is unassessed and is an explicit integration obligation.
- **Ed25519 key policy** (OD-ED-1): small-order and mixed-order key acceptance follows OpenSSL until PD-04 decides.

## 4. Performance limitations

These are single-machine prototype measurements (CPython 3.12 and 3.13, Xeon 2.30 GHz). Nothing is extrapolated.

| Engine | Measured behaviour |
|---|---|
| A–F | Pure-Python wrappers over OpenSSL / `hashlib`. The Merkle tree is materialised in memory (O(n) nodes). Non-aligned consistency proofs recompute subtrees. |
| G | In-memory graph. Cycle checks are quadratic in adversarial order unless bounded (`cycle_check_max_nodes`). About 450–550 bytes per node plus edge. |
| H | About 445–500 bytes per accepted observation; 85k–126k observations/s. |
| I | Linear in reliability history (23.5 ms at 10k records, 295 ms at 100k). About 65 % of the time is the full-input snapshot digest. |
| J | About 450 bytes per pending item (447 MB at 1 M); 73k–92k items/s end to end. Simulation shows a single serial writer saturating under 16 independent scopes for every policy. |
| K | Linear in package size (388 ms and 61.7 MB peak at a 2,048-record synthetic world); the whole package is held in memory. |

Simulated batching results are model outputs over synthetic traces and service times, with cost in arbitrary units. No policy wins every scenario. PD-08 remains open.

## 5. Production adapters required (requires development)

| Area | Requirement |
|---|---|
| Formats | P16 manifest schema and envelope; P24 package format, CLI and exit codes; adapters from those formats into the prototype input models (OD-K-2, OD-K-3) |
| Persistence | append-only stores for provenance (G), gaps, epochs and observations (H), trust assessments (I), batch history and a durable outbox (J), and verification reports (K) |
| External | Registry gateway (M12) write admission; live Registry and chain readers under an approved policy; confirmation-time and cost telemetry (PD-08) |
| Trust | a key distribution and trusted-time source (PD-04); a signed checkpoint verifier (C01-07) |
| Platform | tenant context, row-level security, role checks and separation of duties for authorized actions; an audit logging service; intake authentication, replay protection and rate limiting |

## 6. Unresolved design decisions (all open; none approved as architecture)

- **C01:** OD-JCS-1, OD-MERKLE-1, OD-MERKLE-2, OD-ED-1, OD-CHAIN-1.
- **C02:** 16 decisions and 3 source disagreements: OD-G-1..6, OD-H-1..9, OD-X-1, SD-C02-1..3.
- **C03:** 24 decisions: OD-I-1..8, OD-J-1..7, OD-K-1..9 (`C03_INTEGRATION_HANDOFF.md` §6).
- **Cross-cutting:** PD-04, PD-08, C01-07 (checkpoint encoding), C01-17 (dependency audit), and the Registry checksum representation.

## 7. Deferred functionality (requires development)

- Weighted or Bayesian trust aggregation (deferred by the canonical model).
- Calibrated reliability and risk scales.
- ML, NLP and LLM evaluation (EXP-10 / EXP-11). Package C only records labelled synthetic model inputs.
- Custody attestation encoding.
- A streaming or out-of-core Merkle builder.
- Parallel guarded writers or admission control for multi-scope batching.
- A live external verifier.
- All EXP experiments and BB scenarios.

## 8. Integration prerequisites

1. Decisions on PD-04, PD-08, C01-07 and the Registry checksum representation, with the evidence each OD names.
2. A complete dependency audit (OSV / pip-audit, and the bundled OpenSSL) before relying on the cryptographic stack.
3. Approved P16 and P24 formats, so the adapters in §5 can be written.
4. Measured Compellio confirmation-time and cost distributions before any batching policy or parameter is selected.
5. Re-validation of each adopted engine against the Package C oracles and test suites, run unchanged.

## 9. Test evidence

Each package is counted separately; runs on different interpreters are not summed.

| Package | Unique tests | Coverage (statements / branches) | Mutation | Final regression |
|---|---|---|---|---|
| C01 | 589 | per C01 report | per C01 report | `C03_PUBLICATION_RECORD.md` |
| C02 | 245 | 99.33 % / 98.38 % | 24/24 | `C03_PUBLICATION_RECORD.md` |
| C03 | 359 | 100 % / 99.86 % (715/716) | 37/37 | `C03_PUBLICATION_RECORD.md` |

Total unique tests: 1,193.

C03 acceptance at review was 29 PASS and 1 PARTIAL. The PARTIAL was C03-26, for the C02 git-state regression measured in the uncommitted working tree. Its final classification is recorded in `C03_PUBLICATION_RECORD.md`.

## 10. What no package claims

Package C claims none of the following:

- formal completion of P16, P17, P20, P22, P24, P26 or P32;
- any EXP experiment result or BB scenario;
- live blockchain or Registry verification;
- production performance;
- dependency security;
- production security approval, which private prototype publication does not confer.
