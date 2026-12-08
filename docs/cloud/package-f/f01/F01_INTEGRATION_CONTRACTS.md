# F01 product integration contracts: Engines C, G, H, I, J and K

- **Status:** contracts prepared by F01, the owner of the mathematical engines. They are proposed for Master Engineering. They do not approve PD-04, PD-08, OD-I-8, OD-G-1..6 or OD-ED-1, and they claim no canonical phase.
- **Code:** `feature/veritrace-f01-mathematical-engine` @ `beb67c0fba42d1381fa6d4e60a8e7ef99a14a423`. Paths below are relative to `prototypes/mathematical-engines/`.
- **Evidence:** `F01_TEST_RESULTS.json`, `F01_QUALIFICATION_MATRIX.json` and `F01_DISCREPANCY_REGISTER.json`.

These rules hold for every contract below:

- Every check returns one of the canonical outcomes: VALID, INVALID, UNTRUSTED, MISSING, UNAVAILABLE, INDETERMINATE or NOT_APPLICABLE.
- No contract produces an aggregate score.
- No model output, risk measurement or AI confidence can turn a failed, untrusted or unresolved mandatory check into success.
- Unsigned or unavailable evidence stays MISSING, UNAVAILABLE or INDETERMINATE. It is never VALID.

---

## C. Registry representation (Engine C)

**Product position.** An alternative implementation is already integrated: P04.03L admission, the MEC04.02 raw routes and exact-byte comparison. Engine C stays the reference comparator.

| Item | Contract |
|---|---|
| Inputs | The exact submitted payload bytes (UTF-8 JSON, admitted under P04.03L); the on-chain checksum word (`0x` followed by 64 hex digits) from a trusted read; optionally the Registry raw-route body. |
| Ratified representation (O6) | `REGISTRY_STORED_TEXT` = SHA-256 of the Registry lexical root text. **Lemma (tested):** if `p` has no insignificant JSON whitespace outside the root value and is well-formed, then `root_slice(p) = p`, so `REGISTRY_STORED_TEXT(p) = ORIGINAL_BYTES(p)`. It holds for 16 of 16 admitted genuine payloads; `configuration-change`, which admission refuses, is the only exception among the 17. `RFC8785_CANONICAL` is **not** the Registry's representation (2 of 17). |
| Outputs | `registry_contract` VALID only when the approved representation's digest equals the checksum. MISMATCH is INVALID. A missing word is MISSING. An unsupported HTTP representation is UNAVAILABLE (MEC04.02 A1.4) and the result is INCONCLUSIVE. |
| Trust assumptions | The checksum is read from the chain identity, genesis and code identity the verifier trusts. A package-asserted checksum is never more than UNTRUSTED. |
| Persistence | The exact payload bytes, the raw-route observation (route, `Accept`, status, Content-Type, SHA-256, length) and the receipt. These are already in the product (MEC04.02). |
| Five representations | The following must never be substituted for one another: raw evidence bytes, the RFC 8785 payload, the Registry lexical root text, the HTTP representation and the on-chain SHA-256. |
| Acceptance blockers | Genuine requalification by Codex Local (MEC04.02 NOT_VERIFIED). The documentary discrepancy in the Compellio Guide v1.1 is external and stays recorded. |

---

## G. Provenance graph (Engine G)

**Product position.** Integrated by MEC05: a byte-identical copy of `c02/src/veritrace_c02/{__init__,common,graph}.py` at `abc5b7a`, plus hydration. F01 made no change to Engine G, so MEC05 does not need to re-vendor.

| Item | Contract |
|---|---|
| Inputs | Tenant-qualified nodes `(tenant, type, key, version)` with digest, interval, origin, declared parents and subject. Edges `(edge_id, version, tenant, type, source, target, actor, basis, receipt_time, interval, evidence_ref)`. A traversal `Budget`. |
| Outputs | `MutationResult` with disposition APPENDED, APPENDED_DISPUTED, DUPLICATE, CONFLICT or REJECTED, plus the reason and witness. A traversal is labelled COMPLETE, PARTIAL or NOT_VISIBLE. `support_status` never upgrades an asserted basis. |
| Hydration equivalence (qualified) | MEC05's selection rules H1 to H4 give **exactly** the full-graph decision for all 7,200 of 7,200 random proposals at the product budget, over derived_from, custody_successor, generated_by, performed_by and correlates_with, with identity reuse. |
| Budget semantics (F01-G-01/02) | Under budget pressure the product and the engine count the budget differently. The product refuses before the engine runs: 186 over-refusals and 116 refused idempotent retries out of 9,600 proposals. In 67 cases the product appends where the engine's own budget would refuse; an unbounded oracle confirms these 67 are sound. **No divergence closes a cycle.** **Recommendation to the MEC05 owner (not applied by F01):** run Engine G's O(1) test first. If the source has no incoming edge of that type, there can be no cycle, so the region query is not needed. Also detect a DUPLICATE binding before the region query, so that idempotent retries succeed. |
| Trust assumptions | Edges are attributed assertions, not facts. A node's availability is observed when the projection is built. Tenant isolation is enforced in storage: FORCE RLS and composite foreign keys. |
| Persistence | Append-only node, edge, conflict and review tables. The per-tenant advisory lock serializes acyclic-type writes. This already exists in MEC05. |
| Acceptance blockers | OD-G-1 to OD-G-6 stay **OPEN**: endpoint-type sets, the ACTIVITY node type, self-loops, dispute versus reject, the bounded fail-closed cycle check and support-status precedence. F01 leaves them as they are. |

---

## H. Missing-evidence detection (Engine H): SOC intake

**Product position.** Not integrated. F01 adapter: `f01/src/veritrace_f01/h_soc.py` (`veritrace-f01-h-soc-adapter/1`).

| Item | Contract |
|---|---|
| Inputs: envelope `veritrace.soc-event/v0-f01-proposal` | `tenant, source, stream, epoch, sequence` (a non-negative integer or null), `evidence_id`, `evidence_sha256` (the Engine A H_E of the exact stored bytes, 64 hex digits), `received_at_ms` (a non-negative integer) and an optional `event_time_ms` interval. |
| Identity and replay | The tenant comes from the **authenticated** intake principal; a mismatch is refused, never re-scoped. `observation_id = SHA-256(JCS(identity fields))`. A replayed envelope is therefore a DUPLICATE, and a changed digest is CONFLICT_SEQUENCE, which pauses open gaps to UNKNOWN (an Engine H rule). |
| Required deployment inputs | `max_open_gaps_per_epoch` (no default), the stream profile and version, and the epoch record with its authentication evidence reference. |
| Outputs | Engine H `ObservationResult`, the SM-06 gap states, `missing_intervals` and conflict records. Completeness for Engine I comes from the unchanged `trust.completeness_from_detector`. |
| PD-08 boundary | Grace windows, heartbeat cadence, slack and clock qualification are **explicit EXPERIMENTAL inputs** (`GraceInput`, labelled `EXPERIMENTAL_PD08_UNRESOLVED`). With no grace input Engine H's `evaluate` is never invoked, and nothing becomes CONFIRMED_OBSERVABLE or alertable. A test and a killed mutant enforce this. |
| Trust assumptions | Gaps are inferred only inside authenticated epochs. Tail loss and records the source never generated are not detectable. Heartbeats only signal health. |
| Persistence (to build) | ENT-OBSERVATION, ENT-GAP with its transition history, ENT-EPOCH and conflicts: append-only, tenant-scoped and under FORCE RLS. The gap transition log must be immutable. |
| Acceptance blockers | PD-08; the persistence above; an authenticated epoch evidence source; SOC connector authentication and rate limiting (F04 scope). |

---

## I. Multidimensional trust (Engine I)

**Product position.** Not integrated. F02 loads the unchanged reference `trust.py` (SHA-256 `f66480274eaf…`, unchanged by F01).

| Item | Contract |
|---|---|
| Inputs | `TrustInput`, composed as follows: integrity checks from Engine K or the product verifier (`integrity_checks_for_trust`); signature and signer-trust checks; completeness from Engine H; reliability adjudications; quality evidence; and model inputs, which are **synthetic only** until OD-I-8 is decided. `TrustPolicy`: required checks, required dimensions and EXPERIMENTAL numeric parameters. |
| Outputs | `T(e,p) = (I, A, C, R, Q, U)`, each with state, rules and explanation, plus the proof gate `PROOF_*`, the interpretation and `unresolved_required`. **No scalar or aggregate score.** Risk is a separate record (`risk.py`). |
| Noncompensation (tested) | The proof gate depends only on I and A. A failed or untrusted mandatory integrity or authenticity check yields PROOF_FAILED or PROOF_UNTRUSTED whatever the model inputs are (1,500 random snapshots for each OD-I-8 option, all four gates). **F01-I-01:** the U factors, the uncertainty components and `input_digest` do depend on model inputs. This dependence is monotone: inputs can only add uncertainty. |
| Unsigned or unavailable evidence | Stays VERIFIED-ineligible. A missing signature is MISSING, an unavailable external read is UNAVAILABLE, and either way the gate is PROOF_UNRESOLVED. |
| Trust assumptions | The checks are produced by an independent verifier, not by the producer. Reliability statistics require dependency-deduplicated adjudications (Wilson interval). |
| Persistence (to build) | ENT-TRUST snapshots: input digest, policy projection, dimension records and the model-input or observation binding (per OD-I-8). Immutable, tenant-scoped and under RLS. |
| Acceptance blockers | **OD-I-8** (see `F01_OD_I_8_RECOMMENDATION.md`); OD-I-1 to OD-I-7; EXP-09, EXP-10 and EXP-11 calibration; P32-INT-1 to P32-INT-4 (F02). |

---

## J. Adaptive batching (Engine J): dry run only

**Product position.** Not integrated. Genuine batch anchoring is disabled (`VERITRACE_BATCH_ANCHORING=false` for genuine runs, per MEC04.02). F01 adapter: `f01/src/veritrace_f01/j_dryrun.py`.

| Item | Contract |
|---|---|
| Inputs | `BatchItem(tenant, evidence_ref, H_M, arrival a_i, relative deadline D_i, source, stream, epoch)`; `Limits(max_batch, max_backlog, partition_by)`; one policy (FixedSize, FixedTime or AdaptiveDeadline); `service_bound s_B`. |
| Outputs | `AdmissionResult` (ACCEPTED, DEADLINE_INFEASIBLE, HELD, DUPLICATE, CONFLICT, BACKPRESSURE or REJECTED); a `SealedBatch` with root, proofs and SM-03 state; a `ConservationReport`; `write_plan()` intents labelled `DRY_RUN_NOT_SUBMITTED`. |
| Invariants (tested, 450 random runs) | One tenant and one scope per batch. Every member proof verifies under the root (Engine E). `t_B + s_B ≤ a_i + D_i` for every feasible member. Conservation holds. DUPLICATE is returned only when the admitted digest is equal (corrected oracle, F01-HT-01). |
| Write prohibition | `simulated=False` cannot be constructed. A MATCHED anchor observation is refused by the wrapper before Engine J sees it. There is no transport in the module. ANCHORED requires a genuine, independently verified, exact observation of (tenant, size, root), which this adapter can never supply. |
| Persistence (to build) | A durable outbox, batch history with SM-03 transitions, and member proofs. |
| Acceptance blockers | PD-08 (policy and parameter selection); measured Compellio confirmation-time and cost distributions; capacity of the guarded writer; and **explicit authorization for any additional genuine write**. |

---

## K. Independent verification (Engine K)

**Product position.** An alternative implementation is integrated: `veritrace_verify` (MEC04 and MEC04.02). Engine K is an **offline comparator** (O3).

| Item | Contract |
|---|---|
| Inputs | A labelled prototype `VerificationPackage`, an independently selected `VerificationPolicy`, and an independent `TrustConfiguration` (keys, checkpoints and the external reference). For product comparison use `k_obligations.product_comparator_policy()`: O1 pointer `/original/sha256`, O2 canonical bytes, O6 `REGISTRY_STORED_TEXT`, and F01-K-01 trusted index 0. |
| Outputs | Every check reported independently, plus the SM-02 history and a disposition: VERIFIED_IN_DECLARED_SCOPE, FAILED_INVALID, FAILED_UNTRUSTED, UNRESOLVED, INDETERMINATE_NO_APPLICABLE_REQUIRED_CHECK or FAILED_INPUT. Producer assertions are recorded and never used as proof. |
| Vocabulary (O4) | Rules O4-1 to O4-3 align Engine K with the product. With a configured key store, an absent key is UNTRUSTED. An untrusted network is UNTRUSTED; INVALID is kept for contradictions. Alignment never crosses the failure / non-failure boundary. |
| Trust model (O5) | Anchor = (chain id, genesis, runtime and creation code identity). The address is derived from the authenticated TAR. The version index is **observed**; a declared index is never trusted (F01-K-01). Key validity binding: **PD-04, open**. |
| Not modelled (O3) | Receipt, transaction, event, genesis-at-read and confirmations. `external_live_read` is always UNAVAILABLE, so the product verifier is the sole implementation. |
| Persistence | None. The verifier is stateless; reports are written by the caller. |
| Acceptance blockers | PD-04; the P24 package format (F03 BR-F03-14); and genuine verification evidence (Codex Local). |
