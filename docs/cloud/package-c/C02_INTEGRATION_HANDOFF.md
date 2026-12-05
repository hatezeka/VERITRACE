# CLAUDE.C02 integration handoff — Engines G (IN-02) and H (IN-03)

**Status:** prototype handoff for the Codex development track.

- Nothing here is a final API contract, database schema or operational policy.
- P20 and P26 remain PLANNED.
- EXP-05 and EXP-07 remain NOT_EXECUTED.
- Source: `prototypes/mathematical-engines/c02/` (uncommitted until publication is authorized).

## 1. Interfaces (prototype, in-process Python)

| Purpose | Entry point | Returns |
|---|---|---|
| Append node | `ProvenanceGraph.add_node(Node, expected_revision=)` | `MutationResult`: APPENDED / DUPLICATE / CONFLICT (original kept) / REJECTED |
| Append availability event | `record_availability(tenant, id, Availability, actor, reason)` | `MutationResult` |
| Append typed edge or version | `add_edge(Edge, expected_revision=)` | `MutationResult` with reason, witness path and conflict ids |
| Dispute an edge | `dispute_edge(tenant, edge_id, actor, reason)` | `MutationResult` |
| Lineage | `ancestors`, `descendants`, `dependencies`, `reverse_dependencies`, `custody_history`, `origins` | `Traversal` / `OriginReport`, labelled COMPLETE / PARTIAL / NOT_VISIBLE |
| Paths and impact | `provenance_paths`, `verify_derivation_path`, `impact_of`, `conflicting_ancestry` | Reports with completeness and truncation reasons |
| Support status | `support_status(tenant, edge_id)` | UNRESOLVED / CONFLICTED / EXTERNAL_PENDING / DECLARED / MISSING_SUPPORT / INDEPENDENTLY_VERIFIED / EVIDENCE_SUPPORTED |
| Missing references and projection | `missing_references`, `snapshot`, `projection`, `projection_digest` (SHA-256 of C01 JCS) | Deterministic output |
| Untrusted snapshot | `verify_snapshot(nodes, edges, tenant)` | `ConsistencyReport` (violations, SCC cycles) |
| Stream setup | `MissingEvidenceDetector.register_profile`, `register_epoch`, `register_heartbeat_policy` | — |
| Intake | `observe(Observation)` | `ObservationResult` (arrival class, opened gaps, SM-06 transitions, epoch event) |
| Boundary input | `apply_checkpoint(TrustedCheckpoint)`, `record_heartbeat(Heartbeat)` | Result or `HeartbeatOutcome` |
| Time-driven SM-06 | `evaluate(now, grace={key: GraceDecision}, clock_qualified={key: bool})` | List of transitions |
| Authorized actions | `close_scope(gap_id, actor, reason, at)`, `revise_basis(gap_id, actor, basis_ref, at)` | `Transition` or `InvalidTransition` |
| Queries | `gaps`, `history_records`, `missing_intervals`, `high_water_mark`, `stats`, `held`, `stream_health` | Immutable views |
| Cross-engine checks | `consistency.verify_node_content`, `verify_manifest_digest`, `verify_lineage_digests`, `verify_observation_binding`, `verify_sequence_chain`, `assess_lineage` | C01 `CheckResult` / `LineageAssessment` |

All outcomes use the C01 canonical verifier vocabulary: VALID, INVALID, UNTRUSTED, MISSING, UNAVAILABLE, INDETERMINATE and NOT_APPLICABLE. The C01 `Reason` codes are local prototype codes, not product contracts.

## 2. Assumptions to carry or replace

- Identifiers are tenant-qualified and immutable: `NodeId(tenant, type, key, version)` and `Scope(tenant, source, stream, epoch)`.
- A foreign reference and a missing reference return the same `NOT_VISIBLE` (BS-M10-001-D).
- Edge endpoint-type sets are prototype interpretation **OD-G-1**. They are not a canonical table.
- Only `derived_from` and `custody_successor` are acyclic. `reports` and `correlates_with` may cycle.
- An edge is an assertion. A disputed or timeline-incompatible edge is appended as *disputed* with a conflict record; it is never silently dropped or overwritten.
- Engine H treats an epoch as continuous only when it is authenticated. An unauthenticated or unregistered epoch is held (`UNKNOWN_EPOCH`) and pauses the active epoch's gaps.
- Engine H treats a checkpoint as an *already-trusted* boundary input. Trust is decided outside the engine.

## 3. Unresolved policies (explicit inputs, never frozen)

| Policy | Prototype input | Canonical owner |
|---|---|---|
| Grace window: W_min, W_max, quantile q, clock margin; fixed comparator W | `AdaptiveGracePolicy`, `FixedGracePolicy` | PD-08; EXP-05 preregistration |
| Heartbeat interval, slack and clock uncertainty | `HeartbeatPolicy` | PD-03 |
| Clock qualification per stream | `clock_qualified` mapping | PD-03 / PD-08 |
| Source sequence semantics and epoch start | `StreamProfile`, `EpochRecord` | PD-03 |
| Traversal depth, node, fan-out and path limits | `Budget` | Product decision (no canonical default) |
| Cycle-check bound | `ProvenanceGraph(cycle_check_max_nodes=)` | Product decision |
| Gap capacity per epoch | `max_open_gaps_per_epoch` | Product decision |
| Checkpoint encoding and signature | Not implemented | C01-07 (still PARTIAL) |
| Chain order equal to sequence order | `chain_order_equals_sequence` flag | Source profile decision |
| Temporal, volume and cross-source signals (CAP-14-03 mechanisms B–D) | Not implemented | PD-08 cohort distributions |

## 4. Production adapters required (not built in C02)

1. **Persistence.** An append-only store for ENT-PROV_NODE / ENT-PROV_EDGE (with versions) / ENT-CONFLICT, and for ENT-GAP / ENT-EPOCH / ENT-STREAM / ENT-OBSERVATION. It needs optimistic concurrency equivalent to `expected_revision`. Persistence is not defined here.
2. **Tenant context and access control.** Authenticated tenant scope (SC-04), database row-level security (SC-05), role checks (SC-03) and separation of duties (SC-19) for `close_scope`, `revise_basis`, `dispute_edge` and `record_availability`. The engines record the `actor` but do not authenticate or authorize it.
3. **Intake.** Source and epoch authentication (restart evidence) and an authenticated heartbeat channel. Replay protection beyond duplicate detection (SC-12) and rate limiting (SC-10) belong to the intake service.
4. **Checkpoint trust.** A verifier for the signed checkpoint encoding once C01-07 is resolved. It produces `TrustedCheckpoint(trusted=True)` only after successful verification.
5. **External anchoring.** `anchored_to` targets remain EXTERNAL_PENDING until a genuine Registry or anchoring integration confirms them. No Compellio or blockchain call exists in C02.
6. **Audit.** Engine histories (gap transitions, edge versions, rejection log) are append-only data. Security audit logging (SC-11) is a separate service.

## 5. Integration risks

- **Unbounded cycle check.** Its cost is quadratic in the adversarial case (see the benchmark results). Production must set `cycle_check_max_nodes` or keep insertion in natural append order.
- **In-memory reference structures.** Measured bytes per element are in `C02_BENCHMARK_RESULTS.json`. They describe CPython objects and do not predict database storage.
- **Directive state names.** PENDING / RESOLVED / CONFIRMED map to the SM-06 states PENDING / DELAYED_RESOLVED / CONFIRMED_OBSERVABLE (`DIRECTIVE_STATE_MAP`). UIs should use the canonical names.

## 6. Decision handoff (open, not approved as production contracts)

Each item is a **prototype interpretation** made where the canonical text is silent or ambiguous, or a recorded source disagreement. The prototype keeps the assumption isolated and testable, and none of it is approved for production. Owner abbreviations:

- **AO**: architecture owner (Master Architecture V3.0 / IN models);
- **PO**: product owner (P07 contracts, PD decisions);
- **SO**: security owner;
- **RO**: research owner (EXP catalog).

| Id | Exact description | Affected canonical requirement | Prototype assumption | Integration impact | Required owner decision |
|---|---|---|---|---|---|
| OD-G-1 | Allowed endpoint node types per edge type | IN-02 edge table (`EVIDENCE_PROVENANCE_GRAPH_MODEL.md`); CAP-10-01; US-M10-001; IF-12 | `derived_from`: DERIVED→EVIDENCE/DERIVED; `generated_by`: EVIDENCE/DERIVED→ACTIVITY; `performed_by`: ACTIVITY→AGENT; `verified_by`/`anchored_to`: EVIDENCE/DERIVED→result/commitment; `reports`: EVENT/INCIDENT/EVIDENCE/DERIVED→any; `correlates_with`: any→any | Valid production edges could be refused, or invalid ones accepted, if the sets differ | AO: approve or replace the endpoint-type matrix |
| OD-G-2 | ACTIVITY node type added | IN-02 node list; PROV-DM typing note | ACTIVITY exists so that `generated_by` / `performed_by` have a canonical target | Schema needs a node type the canonical list lacks | AO: add ACTIVITY or map these edges to existing types (see SD-C02-3) |
| OD-G-3 | Self-loops rejected for every edge type | IN-02 cycle rules | `source == target` → SELF_REFERENCE, including the cyclic-allowed types | A legitimate self-correlation would be refused | AO: confirm or allow self-loops on `reports` / `correlates_with` |
| OD-G-4 | Dispute vs reject per semantic failure | IN-02 "conflict record preserving both paths"; CAP-10-02; BB-09 | Timeline incompatibility, lineage digest mismatch, verification/commitment digest mismatch and parallel custody claims → appended as *disputed* with a conflict record. Subject mismatch → rejected | Determines what persists and what reviewers see | AO + SO: confirm the per-case disposition |
| OD-G-5 | Cycle check bounded and fail-closed | IN-02 DAG invariant; NFR resource bounds | Optional `cycle_check_max_nodes`; when exhausted the edge is refused (`CYCLE_CHECK_BUDGET_EXCEEDED`), never accepted unchecked. Unbounded checking is quadratic in the adversarial case (measured) | Production must choose a bound, or a maintained reachability index | PO: bound value and overflow handling (retry, review queue) |
| OD-G-6 | Support-status labels and precedence | IN-02 "an edge is not truth"; US-M10-002 | UNRESOLVED > CONFLICTED > EXTERNAL_PENDING > DECLARED > MISSING_SUPPORT > INDEPENDENTLY_VERIFIED > EVIDENCE_SUPPORTED; the asserted basis never upgrades | UI wording and audit meaning of support levels | AO + PO: approve labels and order |
| OD-H-1 | Conflict pauses the whole epoch scope | SM-06 "new conflict … changes confidence"; CAP-14-02 | Any sequence or identity conflict moves every open gap of the epoch to UNKNOWN (CONFLICT_OBSERVED) | Coarse: one conflict suspends all confirmations in that epoch | AO: confirm scope-wide pause or define per-interval narrowing |
| OD-H-2 | Effect of an authenticated reset | SM-06 "only an authenticated new epoch can reset continuity" | Old-epoch gaps → UNKNOWN (EPOCH_RESET); late arrivals into the ended epoch are still accepted | Old gaps never confirm after a reset | AO: keep UNKNOWN, or close by policy (CLOSED_SCOPE with reason) |
| OD-H-3 | Automatic return to PENDING | SM-06 "UNKNOWN/REOPENED → PENDING: authorized same-epoch evidence supplies revised basis" | Health- or clock-caused UNKNOWN, and REOPENED, return to PENDING automatically when epoch, clock and current collector health hold; the grace window restarts. Other causes need `revise_basis` by an actor | Treats authenticated heartbeats as "authorized evidence"; affects SC-19 separation of duties | AO + SO: accept auto-return, or require an actor for every revised basis |
| OD-H-4 | Health condition for confirmation | SM-06 "health still substantiate"; mechanism E | Authenticated heartbeats must cover every instant of [basis, now] within interval + slack + clock uncertainty; no monitor → HEALTH_UNKNOWN | Streams without heartbeats can never confirm | PO (PD-03): heartbeat requirement per source profile |
| OD-H-5 | Quantile estimator | IN-03 W = min(W_max, max(W_min, Q_q + margin)); EXP-05 | Nearest rank ⌈q·n⌉; censored delays = +∞ (→ W_max); no history → no window (never confirms) | Changes W at small n; EXP-05 comparability | RO + PO (PD-08): preregister the estimator |
| OD-H-6 | Reopen granularity | SM-06 late-arrival row | Reopen only the split record that contains the late arrival and its sibling pieces | Unrelated confirmed records stay confirmed | AO: confirm granularity |
| OD-H-7 | Checkpoint boundary semantics | PD-03; C01-07 (encoding PARTIAL) | Trusted boundary input only; at or behind the observed range → no effect; an epoch that is neither active nor ended → refused; an idle authenticated epoch is started | Defines how signed checkpoints will drive gap opening | AO + SO: approve once the C01-07 encoding is resolved |
| OD-H-8 | Capacity overflow | NFR resource bounds | Beyond `max_open_gaps_per_epoch`, one coarse UNKNOWN record absorbs the overflow; it cannot be re-based and is excluded from exact `missing_intervals` | Loss of per-interval precision under attack or misconfiguration | PO: cap value and alerting |
| OD-H-9 | Late arrival after CLOSED_SCOPE | SM-06 terminal states "subject to appended reconsideration" | The record stays terminal; the arrival is annotated and carved out of `missing_intervals` | Reporting after a closure | AO: confirm, or require a reconsideration record |
| OD-X-1 | Chain-head check precondition | Hash-chain lifecycle (C01 Engine D); IF-19 | `verify_sequence_chain` only runs under a declared profile where chain order equals sequence order, with a known start and no gaps; otherwise NOT_APPLICABLE / INDETERMINATE / MISSING | No chain verification for sources whose orders differ | AO + PO (PD-03): profile field and its owner |
| SD-C02-1 | Directive state names PENDING / RESOLVED / CONFIRMED vs SM-06 PENDING / DELAYED_RESOLVED / CONFIRMED_OBSERVABLE (+ UNKNOWN, REOPENED, CLOSED_SCOPE) | SM-06 (`STATE_MACHINE_SPECIFICATION.md` lines 107–116) | Canonical names used; `DIRECTIVE_STATE_MAP` is an alias only | UI and report vocabulary | AO: confirm that the canonical names prevail |
| SD-C02-2 | SM-06 row permits PENDING → REOPENED, which the IN-03 narrative never needs | SM-06 transition table vs `MISSING_EVIDENCE_DETECTION_MODEL.md` | Transcribed literally; the engine never produces it | An unused transition stays legal | AO: keep or remove the transition |
| SD-C02-3 | `generated_by` / `performed_by` need an activity endpoint that the IN-02 node list lacks | `EVIDENCE_PROVENANCE_GRAPH_MODEL.md` node list vs edge table | ACTIVITY added (OD-G-2) | Schema divergence | AO: amend the node list or the edge rules |

**Deferred items (unchanged):**
- CAP-14-03 mechanisms B–D until PD-08;
- checkpoint signature encoding (C01-07 PARTIAL);
- C01-17 PARTIAL;
- the external Registry checksum contract, which stays unresolved (C01 record);
- persistence, API, authentication, RLS, rate limiting and audit adapters;
- Registry and anchoring integration.
