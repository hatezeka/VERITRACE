# CLAUDE.C03 Integration Handoff — Engines I, J, K

Status: research prototypes on `research/veritrace-mathematics`, uncommitted (no commit, push, merge or PR
was authorized). Code: `prototypes/mathematical-engines/c03/`. Baselines: original `28968c9`, C01
`ad03e4b`, C02 `f33b4de`.

This handoff defines **no** production API route, database schema, authentication contract, package
format, CLI or exit code. Everything below is a reference interface for the integrating engineer to map
onto contracts owned by P17, P22, P24 and P32. Nothing here completes P17, P22, P24, P32, any EXP
experiment or any BB scenario.

## 1. Interfaces (Python reference types)

| Engine | Entry point | Input | Output |
|---|---|---|---|
| I | `trust.evaluate_trust(TrustInput, TrustPolicy)` | immutable snapshot: per-check `Check` results, signature and signer-trust `Check`, `CompletenessEvidence`, `ReliabilityEvidence`, `QualityEvidence`, labelled `ModelAssessment`s, event interval | `TrustAssessment`: one `DimensionRecord` per dimension of T(e,p) = (I, A, C, R, Q, U), uncertainty components, proof gate, interpretation, unresolved required dimensions, model inputs (no authority), ignored assertions, rule-built explanation, input digest |
| I | `risk.assess_risk(RiskInput, RiskPolicy)` | threat, asset, ordinal likelihood **or** probability, severity, optional opaque trust reference | `RiskAssessment` (`RISK` label): ASSESSED / COMPONENTS_ONLY / UNKNOWN; never reads or writes trust |
| I | `trust.completeness_from_detector(detector, scope, profile, checkpoint)` | C02 Engine H state | `CompletenessEvidence` |
| J | `batching.BatchScheduler(policy, limits, service_bound, writer_estimate, simulated)` | `BatchItem` (tenant, evidence ref, H_M, arrival, relative deadline, scope fields) | `AdmissionResult`; `SealedBatch` (ordered members, root, proofs, SM-03 state and history); `ConservationReport` |
| J | `batching.validate_batch`, `verify_trusted_binding`, `deadline_report`, `assert_no_mixed_scope` | a sealed batch (+ trusted checkpoint) | `Check` results / reports |
| J | `simulator.simulate(trace, policy, limits, service, ...)` | synthetic trace and service model | metrics dict labelled SIMULATED |
| K | `verifier.verify_package(VerificationPackage, VerificationPolicy, TrustConfiguration)` | **prototype** package model, independently selected policy, independently obtained trust configuration | `VerificationReport`: every check with outcome, reason, detail and observations; SM-02 run state and history; disposition; trust assumptions; ignored producer assertions |
| K | `trustconfig.KeyTrustStore.resolve(key_ref, tenant, purpose, signing_time)` | caller-supplied trust statements with mandatory `basis` | `KeyResolution` (VALID / UNTRUSTED / INDETERMINATE, conflict flag) |

C01 (Engines A–F) and C02 (Engines G–H) are called unchanged.

## 2. Mathematical contracts implemented

- **I**: noncompensatory proof gate (any supplied INVALID integrity check → FAILED; FAILED or UNTRUSTED in I or
  A blocks); no scalar or weighted aggregate; Wilson score interval over dependency-deduplicated adjudicated
  groups within one source and cohort; disagreement, lack of data, sampling and measurement scope kept as
  separate uncertainty components; model outputs recorded and never used by a rule.
- **J**: canonical constraint t_B + s_B − a_i ≤ D_i evaluated with an explicit guard; serial writer
  (non-overlapping dispatch); RFC 9162 roots and inclusion proofs from C01 with the VERITRACE leaf
  (0x00 ‖ H_M); immutable members and root after seal; conservation (accepted = sealed v1 + pending + held,
  no loss, no duplicate); one tenant and one partition scope per batch.
- **K**: canonical outcome vocabulary (VALID, INVALID, UNTRUSTED, MISSING, UNAVAILABLE, INDETERMINATE,
  NOT_APPLICABLE); composition — any required INVALID → failure; any required UNTRUSTED → failure; all
  required inapplicable → indeterminate; any required non-VALID → unresolved; else verified for the declared
  scope only.

## 3. Failure semantics

| Situation | Engine K check outcome | Engine I effect |
|---|---|---|
| Content, manifest, proof, chain or signature mismatch | INVALID | I or A FAILED → PROOF_FAILED |
| Valid only against a package-supplied root, head or observation | UNTRUSTED | UNTRUSTED → PROOF_UNTRUSTED |
| Key not bound for tenant, purpose or time; revoked | UNTRUSTED | A UNTRUSTED |
| Required input absent | MISSING | I MISSING / A MISSING → unresolved |
| External read outage | UNAVAILABLE (never tampering) | I UNAVAILABLE → unresolved |
| Unsupported format or representation; contract unresolved; trust statements conflict | INDETERMINATE | unresolved / CONFLICTING |
| Unreadable or wrongly typed component | run FAILED, disposition FAILED_INPUT | — |

## 4. Trusted inputs the integration must supply

Each is an explicit input with a mandatory `basis`; the prototype creates none of them except labelled
SYNTHETIC fixtures:

- key bindings (key ref → public key, tenant, purposes, validity window, revocation) — PD-04;
- trusted Merkle checkpoints (tenant, batch ref → tree size, root) from **verified anchoring** — PD-08 / P17 / P22;
- trusted hash-chain checkpoints (tenant, stream, epoch → length, head) — signed encoding is C01-07 (unspecified);
- trusted external reference (chain ID, genesis hash, contract address) and the observation source class;
- sequence profile, authenticated epoch record and trusted sequence boundary (C02 Engine H);
- the approved Registry checksum representation (unresolved; none selected);
- trust policy p (required checks and dimensions, experimental reliability and quality parameters) and risk policy.

## 5. Adapters and persistence (not implemented)

Adapters are needed for: P24 package parsing into the prototype model; P16 manifest schema (which member
binds the raw digest); the durable outbox and Registry write admission (M12) for Engine J; live Registry
and chain readers (only comparison of supplied or trusted-recorded observations exists here); persistence
of trust assessments, batch history and verification reports. The prototype keeps all state in memory and
reads no clock.

## 6. Open design decisions (C03)

ID · canonical source · question · prototype assumption · impact · owner · evidence required to close.

| ID | Source | Question | Prototype assumption | Impact | Owner | Required evidence |
|---|---|---|---|---|---|---|
| OD-I-1 | TRUST_ENGINE_PRODUCT_SPECIFICATION state vocabulary | Which state labels a scoped reliability / quality / uncertainty assessment? | `ASSESSED` | state enum of the trust API | P32 | approved state vocabulary |
| OD-I-2 | TRUST_INTELLIGENCE_MATHEMATICAL_MODEL noncompensatory rules | Precedence among non-success integrity outcomes | INVALID > UNTRUSTED > CONFLICTING > INDETERMINATE > UNAVAILABLE > MISSING; every check stays visible | headline integrity state when several fail | P32 | approved precedence table |
| OD-I-3 | same, reliability section; EXP-09 | Estimator, minimum sample, confidence level, history window | Wilson interval; `min_sample`, `z`, `max_age` are required experimental inputs with no default | whether R is ever reported; interval width | P32 / EXP-09 | labelled adjudication data and calibration study |
| OD-I-4 | TRUST_ENGINE quality row | Quality factors and how they combine | schema, freshness, provenance support, independent corroboration (deduplicated by dependency group); producer confidence preserved, never used | Q state | P32 / EXP-09 | approved quality rules |
| OD-I-5 | TRUST_ENGINE completeness row; C02 Engine H | Completeness without a trusted end boundary | INDETERMINATE (tail cannot be excluded) | C state | P32 / P26 | approved boundary policy |
| OD-I-6 | IN-01 contract | Names of proof gate and interpretation values | `PROOF_*`, `BLOCKED_*`, `UNRESOLVED`, `VERIFIED_IN_DECLARED_SCOPE` | API enum | P32 | approved names |
| OD-I-7 | CAP-21-02 | Risk scales, matrix and probability calibration | caller-supplied; probability combined with ordinal severity only under calibrated bins | RISK record | P32 | calibrated joint scale |
| OD-I-8 | EXP-10, EXP-11 | How labelled ML / NLP / LLM outputs may inform analysts | recorded with no authority over I, A, C or R; LLM numeric confidence refused | model governance | P32 / EXP-10 / EXP-11 | approved model-input contract |
| OD-J-1 | ADAPTIVE_MERKLE_BATCHING_MODEL objective; PD-08 | Online rule for the anchor-cost / latency trade-off | rent-or-buy rule λ·Σ(now − a_i) ≥ anchor cost, deadline trigger with guard, accumulate while the writer is busy; **not proven optimal** | batch count and latency | P17 / PD-08 | measured Compellio cost and service distributions; EXP-04 / EXP-12 |
| OD-J-2 | same (ordered leaf policy) | Leaf order inside a batch | admission order | proof indices | P17 | approved ordering policy |
| OD-J-3 | SM-03 single tenant; IN-05 | Partition key beyond tenant | (stream, epoch) by default; configurable | batch scope | P17 | approved partition policy |
| OD-J-4 | IN-05 | Items with unresolved scope | HELD (SM-03); correction is atomic and authorized | admission flow | P17 | approved hold / correction rule |
| OD-J-5 | CAP-07-04 | Behaviour at the backlog cap | refuse admission; the caller keeps the evidence | durability | P17 / P22 / P23 | durable outbox design |
| OD-J-6 | IN-05 | Final partial batch | explicit `SEAL_PARTIAL` or `HOLD_PARTIAL` | shutdown and epoch close | P17 | approved policy |
| OD-J-7 | PD-08 | Service bound s_B | empirical nearest-rank quantile of a synthetic calibration sample (simulation only) | deadline feasibility | P17 / PD-08 | measured confirmation-time distribution |
| OD-K-1 | INDEPENDENT_VERIFIER_SPECIFICATION composition | Disposition names | `FAILED_INVALID`, `FAILED_UNTRUSTED`, `INDETERMINATE_NO_APPLICABLE_REQUIRED_CHECK`, `UNRESOLVED`, `VERIFIED_IN_DECLARED_SCOPE`, `FAILED_INPUT` | CLI / report contract | P24 | approved names and exit codes |
| OD-K-2 | P24 | Package format | labelled in-memory prototype model only | all adapters | P24 | approved package format |
| OD-K-3 | P16 manifest schema | Which manifest member binds the raw digest | policy input `manifest_raw_digest_field`; absent → INDETERMINATE / CONTRACT_UNRESOLVED | raw check | P16 | approved manifest schema |
| OD-K-4 | P04.01 evidence | Source of the expected Registry version index | expected = RESULTS `tx.eventIndex`; observed = index in the preserved `eth_call` data | contract binding check | P22 / P24 | approved version-mapping rule |
| OD-K-5 | P04.01 evidence | Basis for the trusted external reference | developer-recorded P04.01 checkpoint and contract record, single source, not re-read live | external checks | P22 | independent second source or live read under policy |
| OD-K-6 | CRYPTOGRAPHIC_VERIFICATION_SPECIFICATION; C01 Engine C | Approved Registry checksum representation | none selected; `registry_contract` INDETERMINATE for all 17 | external verification | P22 / developer | authoritative resolution |
| OD-K-7 | verifier specification | Consistency proof with only one trusted endpoint | UNTRUSTED | checkpoint rollover | P24 | approved rule |
| OD-K-8 | SM-02 | Malformed or wrongly typed component | run FAILED / `FAILED_INPUT` (no completion fabricated) | error reporting | P24 | approved error taxonomy |
| OD-K-9 | TRUST_ENGINE A row ("trusted signing time/revocation"); PD-04 | Revoked key with an untrusted claimed signing time | INDETERMINATE (back-dating cannot be excluded) | signer trust | P24 / PD-04 | approved trusted-time source |

The 16 C02 ODs and 3 SDs, C01-07 (checkpoint encoding) and C01-17 (audit) remain open and unchanged.

## 7. Performance limits

See `C03_BENCHMARK_RESULTS.json` and §8 of the engineering report. Figures are single-machine prototype
measurements (CPython 3.13.18, Xeon 2.30 GHz); simulated batching figures are model outputs. Nothing is
extrapolated. Known limits the integration must plan for:

- Engine I time is linear in reliability history (p50 23.5 ms at 10k records, 295 ms at 100k); about 65 %
  is the full-input snapshot digest. Production needs bounded windows or incremental digests under an
  approved method.
- Engine J keeps pending admission state in memory (about 450 bytes per pending item, 447 MB at 1 M);
  end-to-end throughput 73k–92k items/s on one core. A durable outbox is required (OD-J-5).
- Engine J simulation shows that a single serial guarded writer saturates under 16 independent scopes for
  every policy. Writer capacity and admission control are PD-08 / P17 decisions, not batching-policy
  choices.
- Engine K is linear in package size (p50 388 ms, 61.7 MB peak at a 2,048-record synthetic world); the
  prototype holds the whole package in memory.
- No figure was measured against Compellio, a blockchain, a database or a network.

## 8. Security obligations for integration

- Never accept a key, root, head, checkpoint or external observation from the package as trusted; only
  independently configured statements with a recorded basis.
- Keep tenant as a partition key of every batch, trust store lookup and checkpoint lookup.
- Never mark a batch ANCHORED without an independently verified, exact (tenant, size, root) observation;
  never report a simulated batch as registered.
- Treat external outages as UNAVAILABLE, never as tampering; never claim a live read that did not happen.
- Do not let model outputs, producer assertions or embedded verdicts change any proof-bearing state.
- Bound input sizes (prototype: 64 MiB evidence, 1 MiB manifest) and traversal budgets.
- Complete the dependency audit (OSV / pip-audit and the bundled OpenSSL) before relying on the
  cryptographic stack (C01-17 remains PARTIAL).
