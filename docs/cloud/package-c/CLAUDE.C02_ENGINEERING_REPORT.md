# CLAUDE.C02 engineering report — Engines G (IN-02) and H (IN-03)

| Item | Value |
|---|---|
| Directive | CLAUDE.C02: isolated mathematical reference prototype for IN-02 (P20) and IN-03 (P26) |
| Branch | `research/veritrace-mathematics` (local = remote = C01 baseline `ad03e4bc3a21b31c25f17c7a37f9e277b575bc22` at start) |
| Location | `prototypes/mathematical-engines/c02/` (new); reports in `docs/cloud/package-c/` (new `C02*` files only) |
| Git state | All C02 files are **uncommitted and unpushed**. No commit, push, merge or PR is made until separately authorized. |
| Status | Prototype implementation and engineering review complete. P20 and P26 stay PLANNED; EXP-05 and EXP-07 stay NOT_EXECUTED; no BB scenario was executed. |

The report separates three levels:

- **Design:** what the canonical documents specify.
- **Implementation:** what the prototype code does.
- **Verified runtime behaviour:** what was observed in tests and measurements in this cloud session.

Nothing here describes the integrated VERITRACE system.

## 1. Canonical sources used (hash-verified at read time)

| Source | SHA-256 | Used for |
|---|---|---|
| `docs/research/EVIDENCE_PROVENANCE_GRAPH_MODEL.md` | `3d5bd019…a04b530c` | G=(V,E), edge tuple, edge-type rules, conflict preservation, truncation labelling |
| `docs/research/MISSING_EVIDENCE_DETECTION_MODEL.md` | `78ec720a…97bd6d0b` | Scope, high-water mark, duplicate/conflict, epoch reset, grace-window formula, censoring, heartbeat mechanism E |
| `docs/product/STATE_MACHINE_SPECIFICATION.md` (SM-06, lines 103–120) | `678e80f5…eb81624` | Gap states, transitions, invalid transitions |
| `docs/product/INNOVATION_FUNCTIONAL_CONTRACTS.md` | `c0edf747…3ce774` | IN-02 / IN-03 contracts, CAP mapping |
| Product, story, scenario, control and experiment registers | as in repository at `28968c9` | CAP, US, BB, SC and EXP mapping (§6) |

C01 modules reused **unchanged, read-only**: `raw` (Engine A), `jcs` (Engine B), `hashchain` (Engine D), `digest` and `outcomes`.

## 2. What was implemented (implementation level)

**Engine G (`graph.py`) — typed, append-only, tenant-scoped provenance graph**

- *Model.*
  - Nodes: 11 node types with immutable `NodeId(tenant, type, key, version)`.
  - Edges: 8 canonical edge types, each with the full canonical edge tuple.
  - Edge identity is versioned with immutable endpoints and sequential versions.
  - A logical-binding duplicate is detected.
- *Mutation safety.*
  - Optimistic revision check (`expected_revision`).
  - An identical node is a DUPLICATE. Same identity with different content is a CONFLICT: the original is kept and the competing claim is recorded. There is no silent overwrite.
- *Validation and visibility.*
  - Malformed inputs are rejected.
  - Missing **and** foreign endpoints or evidence references give the same `NOT_VISIBLE`, so there is no existence oracle (BS-M10-001-D).
- *Cycles.*
  - Self-references are rejected.
  - Endpoint-type rules are enforced (OD-G-1).
  - Forbidden cycles are rejected only for `derived_from` and `custody_successor`, with a witness path. `reports` and `correlates_with` may cycle.
  - The cycle check is iterative and can be bounded to fail closed.
- *Semantic disputes.* Edges with any of these problems are appended as disputed and preserved, never dropped:
  - incompatible timelines (never inferred from overlapping intervals);
  - lineage digest mismatch;
  - parallel custody claims;
  - verification or commitment digest mismatch.
  - A subject mismatch is rejected instead.
- *Analysis.*
  - Bounded iterative traversals: ancestors, descendants, dependencies, reverse dependencies, custody history.
  - `origins`, plus path enumeration and path verification.
  - `impact_of`: FULLY_DEPENDENT / HAS_INDEPENDENT_LINEAGE / UNDETERMINED.
  - `conflicting_ancestry`, `support_status` and `missing_references`.
  - A deterministic projection with a SHA-256 digest of its C01 JCS form.
  - `verify_snapshot` checks untrusted snapshots, using iterative Tarjan SCC.
- *Labelling.* Every truncated result is labelled PARTIAL with its reasons.

**Engine H (`gaps.py`) — missing-evidence detection**

- *Scoreboard.* One sparse scoreboard per (tenant, source, stream, epoch), holding:
  - accepted sequences;
  - sorted open interval records, with O(log g) lookup;
  - closed-scope records;
  - archived split history.
- *Arrival classification.* First, in order, gap opened, below first observed, out of order, late after deadline, late reopened, late unknown, late into closed scope, coarse range, unsequenced, duplicate, sequence conflict, identity conflict, before epoch start, unknown epoch, unknown stream, rejected.
- *SM-06 state machine.* Transcribed literally (`ALLOWED_TRANSITIONS`); `transition()` is the only state changer.
- *Epochs.*
  - An authenticated reset moves the old epoch's gaps to UNKNOWN (EPOCH_RESET).
  - An unauthenticated change is held and pauses the active epoch.
- *Conflicts.* A sequence or identity conflict pauses the scope's gaps (CONFLICT_OBSERVED).
- *Late arrivals.* A late arrival into a confirmed gap goes REOPENED → DELAYED_RESOLVED, counts a premature confirmation, and reopens the sibling pieces.
- *Grace windows.*
  - Adaptive: W = min(W_max, max(W_min, Q_q + margin)) with nearest rank. A censored sample is treated as +∞, giving W_max. No history gives no window.
  - Fixed: the comparator window used by EXP-05.
- *Health.* A heartbeat monitor (mechanism E) gives collector health only.
- *Checkpoints.* A trusted checkpoint boundary input opens the tail interval.
- *Capacity.* Overflow is absorbed into a coarse UNKNOWN record, never dropped.
- *Authorized actions.* `close_scope` and `revise_basis`.

**Cross-engine checks (`consistency.py`)**

- Node content against its recorded digest (C01 A).
- Manifest digest via RFC 8785 (C01 B).
- Lineage digests.
- Observation ↔ evidence binding: identity, origin scope, digest.
- Sequence chain head (C01 D), only under a declared chain-order profile, with a known start and no gaps.
- `assess_lineage` conclusions: LINEAGE_INTEGRITY_VERIFIED / INVALID_LINEAGE / ORIGINAL_UNAVAILABLE / CONFLICTED_LINEAGE / INCOMPLETE_PROVENANCE, with a scope note stating what VALID does **not** establish.

**Demonstration (`scenarios.py`).** An interpreter for combined scenarios A–J. The fixture holds inputs only, and every outcome is computed.

## 3. Deferred components

| Component | Reason |
|---|---|
| CAP-14-03 mechanisms B–D (temporal, volume, cross-source signals; US-M14-004) | Need the PD-08 cohort distributions and preregistered EXP-05 thresholds. Implementing them would freeze unresolved policy. |
| Checkpoint signature or encoding verification | The C01-07 checkpoint encoding is unresolved (PARTIAL). C02 accepts only an already-trusted boundary input and invents no unsigned semantics. |
| Persistence, API, authN/authZ, RLS, rate limiting, audit service | Outside the directive (no PostgreSQL, FastAPI or auth). See the handoff §4. |
| Registry / BCBCTI / Compellio / anchoring integration | `anchored_to` stays EXTERNAL_PENDING. No external call is made. |
| ML / NLP / LLM | None used; IN-02 and IN-03 are deterministic here. |

## 4. Open design decisions (prototype interpretations, not canonical)

| Id | Decision taken in the prototype | Why it is open |
|---|---|---|
| OD-G-1 | Endpoint-type sets per edge type (e.g. `derived_from`: DERIVED → EVIDENCE or DERIVED; `generated_by`: EVIDENCE or DERIVED → ACTIVITY) | The canonical table gives direction, not type sets |
| OD-G-2 | ACTIVITY is a node type (PROV-DM activity), alongside the canonical node list | Needed for `generated_by` / `performed_by`; not in the canonical node list |
| OD-G-3 | Self-loops are rejected for all edge types, including the cyclic-allowed ones | The canonical text is silent |
| OD-G-4 | Timeline incompatibility, lineage digest mismatch and verification digest mismatch are appended as *disputed*; subject mismatch is rejected | "Conflict record preserving both paths" vs rejection is not specified per case |
| OD-G-5 | The cycle check fails closed when bounded | No canonical bound |
| OD-G-6 | Support-status precedence (UNRESOLVED > CONFLICTED > EXTERNAL_PENDING > DECLARED > MISSING_SUPPORT > INDEPENDENTLY_VERIFIED > EVIDENCE_SUPPORTED) | The labels are not canonically ordered |
| OD-H-1 | A conflict moves every open gap of the epoch scope to UNKNOWN | SM-06 text is scope-literal; per-interval narrowing is possible |
| OD-H-2 | An authenticated reset moves old-epoch gaps to UNKNOWN; late arrivals into an ended epoch are still accepted | Alternative: CLOSED_SCOPE by policy |
| OD-H-3 | UNKNOWN caused by health or clock, and REOPENED, return to PENDING automatically when the epoch is current, the clock is qualified and the collector is healthy at `now`. The grace window restarts at `now`. Other causes need `revise_basis` by an actor. | SM-06 says "authorized same-epoch evidence supplies revised basis"; treating authenticated heartbeats as that evidence is an interpretation |
| OD-H-4 | Confirmation requires authenticated heartbeat coverage of every instant of [basis, now]; no monitor gives HEALTH_UNKNOWN | "Health still substantiate" is not quantified |
| OD-H-5 | Nearest-rank quantile; censored samples count as +∞ | The quantile estimator is not specified |
| OD-H-6 | Reopening applies to the split record containing the late arrival and its sibling pieces, not to unrelated records | Granularity is not specified |
| OD-H-7 | A checkpoint at or behind the observed range has no effect; a checkpoint for a non-active, non-ended epoch is refused | Checkpoint semantics are pending C01-07 / PD-03 |
| OD-H-8 | Capacity overflow goes to a coarse UNKNOWN record; coarse records cannot be re-based | No canonical capacity rule |
| OD-H-9 | A CLOSED_SCOPE record stays terminal; later arrivals are annotated on it and carved out of `missing_intervals` | Terminality vs later evidence |
| OD-X-1 | The chain-head check requires a declared profile where chain order equals sequence order | The canonical lifecycle allows the two orders to differ |

## 5. Source disagreement log

| # | Sources and location | Disagreement | Impact | Interpretation and escalation |
|---|---|---|---|---|
| SD-C02-1 | C02 directive §§ on gap states vs `STATE_MACHINE_SPECIFICATION.md` SM-06 (lines 107–116, sha `678e80f5…`) | The directive names gap states PENDING / RESOLVED / CONFIRMED; SM-06 names PENDING / DELAYED_RESOLVED / CONFIRMED_OBSERVABLE (plus UNKNOWN, REOPENED, CLOSED_SCOPE) | UI and report vocabulary | The canonical SM-06 names are used, with `DIRECTIVE_STATE_MAP` as an alias table. Escalate to the architecture owner to confirm that the directive wording is informal. |
| SD-C02-2 | SM-06 transition row "PENDING/CONFIRMED_OBSERVABLE → UNKNOWN/REOPENED" vs the IN-03 model narrative (late arrival reopens a *confirmed* gap) | The row literally allows PENDING → REOPENED, which the narrative never needs | The state table permits one unused transition | Transcribed literally (the engine never produces PENDING → REOPENED). Escalate for clarification; no code depends on it. |
| SD-C02-3 | `EVIDENCE_PROVENANCE_GRAPH_MODEL.md` node list vs `generated_by` / `performed_by` edge rules | The edges need an *activity* endpoint that is not in the node list | Endpoint typing | OD-G-2: ACTIVITY was added as a prototype node type. Escalate as a model gap. |

## 6. Canonical mapping (prototype evidence only, no status change)

| Identifier | Title (canonical) | C02 relationship |
|---|---|---|
| IN-02 / P20 / M10 / IF-12 | Evidence Provenance Graph | Engine G reference behaviour. P20 stays PLANNED. |
| IN-03 / P26 / M14 / IF-19 | Missing Evidence Detection | Engine H (mechanism A sequencing plus E heartbeat). P26 stays PLANNED. |
| CAP-10-01 / CAP-10-02 | Append typed tenant-scoped provenance / Reconstruct graph paths with explicit conflict boundaries | `add_node`, `add_edge`, versions, disputes / bounded traversals, paths, impact, conflicts |
| CAP-14-02 | Detect and resolve confirmed observable sequence gaps | Scoreboard, SM-06, grace, heartbeat, checkpoint |
| CAP-14-03 | Evaluate timing, volume and cross-source anomalies | Heartbeat health (mechanism E) only; B–D DEFERRED (PD-08) |
| US-M10-001 | Append authorized typed graph edges with causal guards | Prototype covers typing, causal and cycle guards and visibility; authorization is not covered (NOT_IMPLEMENTED_IN_P08 unchanged) |
| US-M10-002 | Traverse permitted provenance with conflict and truncation | Covered at engine level |
| US-M14-002 | Track known pending sequence holes and exact late arrival | Covered at engine level |
| US-M14-003 | Confirm and reopen only observable gaps | Covered at engine level |
| US-M14-004 | Surface timing, unusual access, volume and cross-source signals | Heartbeat health only; the rest DEFERRED |
| SC-04 Multi-Tenant Isolation | — | Tenant scoping and NOT_VISIBLE in both engines (engine level only) |
| SC-09 Input Validation | — | Strict validation of ids, ints (bool refused), digests, sequences (0..2^64−1) and intervals |
| SC-12 Replay Protection | — | Duplicate and conflict classification only; transport replay control is out of scope |
| SC-11 Security Audit Logging | — | Append-only histories and rejection log as data; the audit service is not implemented |
| SC-03 RBAC, SC-19 Separation of Duties | — | Actor recorded; no enforcement (adapter) |
| SC-05 PostgreSQL RLS, SC-10 Rate Limiting | — | Not applicable to a standalone prototype (adapter) |
| EXP-05 Missing Evidence Detection | NOT_EXECUTED | `FixedGracePolicy` vs `AdaptiveGracePolicy` are the comparator inputs EXP-05 needs. No dataset, no preregistered thresholds, no execution. Status unchanged. |
| EXP-07 Evidence Provenance and Chain of Custody | NOT_EXECUTED | The typed graph and projection can serve as the typed-graph arm; no flat-ledger arm and no execution. Status unchanged. |
| BB-06 / BB-07 / BB-08 | Gaps; out of order; duplicates and replay | Scenarios C, D, E, F, G exercise prototype behaviour. **Not a BB execution.** Prototype authorship is separate from independent black-box evaluation. |
| BB-09 | Identity, provenance and custody conflicts | Scenarios F, H, I. Not a BB execution. |
| BB-12 | Unauthorized cross-tenant access | Scenario G (NOT_VISIBLE). Not a BB execution. |

No experiment threshold was changed and no validation is claimed.

## 7. Verification results (verified runtime behaviour in this session)

### 7.1 Tests (C01 and C02 reported separately, never combined)

| Suite | Python 3.13.18 | Python 3.12.3 | Notes |
|---|---|---|---|
| **C02** (`c02/tests`) | 245 passed, 0 failed, 0 skipped | 245 passed, 0 failed, 0 skipped | Also 245 passed in a *fresh* 3.12 venv installed with `--require-hashes` |
| **C01** regression (`tests`, unchanged) | 589 passed, 0 failed | 589 passed, 0 failed | Same count as the C01 baseline |

C02 tests per module:

| Module | Tests |
|---|---|
| `test_graph.py` | 86 |
| `test_gaps.py` | 54 |
| `test_state_machine.py` | 39 |
| `test_scenarios.py` | 22 |
| `test_consistency.py` | 15 |
| `test_edge_cases.py` | 11 |
| `test_c01_isolation.py` | 8 |
| `test_graph_oracle.py` | 7 |
| `test_sequence_oracle.py` | 3 |
| **Total** | **245** |

**Coverage** (coverage.py with branch measurement, Python 3.13):

| Suite | Statements | Branches |
|---|---|---|
| C02 | 1,926 / 1,939 = **99.33 %** | 667 / 678 = **98.38 %** |
| C01 (rerun, unchanged) | 708 / 720 = **98.33 %** | 203 / 208 = **97.60 %** (equal to the baseline) |

What the 13 uncovered C02 statements are:
- defensive guards: a cross-scope hop that edge validation already prevents, and an on-path guard that is unreachable in a DAG;
- two `size` convenience properties;
- `status_at` before any heartbeat;
- a high-water-mark branch for an epoch with a known start but no observations and no gaps;
- `history_records` for an unknown scope;
- one type-error message for a non-`Origin` value;
- four scenario-interpreter lines: the CLI `__main__` stub, an unknown-kind error, and a query kind that the fixtures do not use.

**Property-based tests.** There are 10 Hypothesis tests, derandomized, with no example database:
- 6 compare graphs against the oracle;
- 2 compare sequences against the oracle;
- 1 compares heartbeat coverage against brute force;
- 1 is the SM-06 rule-based state machine.

Each property test runs 300 examples; the state machine runs 150 cases of up to 40 steps. All pass. Seeded random tests add a 60-node / 400-proposal DAG and a 3,000-event / 600-sequence timeline.

**Independent oracles.** They share no code with the engines.

| Oracle | Agreement checked |
|---|---|
| Warshall transitive closure | Cycle acceptance, ancestors, descendants, origins |
| Brute-force simple paths | `provenance_paths`, `impact_of` |
| SCC by mutual reachability | Iterative Tarjan and `verify_snapshot` |
| Per-sequence set replay | Accepted set, duplicates, conflicts, missing set, resolved set, high-water mark, per-sequence state, premature-confirmation and out-of-order counts |
| Instant-by-instant heartbeat coverage | `health_over` |
| Hand-transcribed SM-06 table | All 36 state pairs |

The scenario expectations for A–J were written by hand from the scenario descriptions. The engines did not generate them.

**Mutation analysis** (`tools/mutation_check.py`, temporary copy). 24 / 24 hand-specified semantic mutants were killed:
- 14 in Engine H;
- 8 in Engine G;
- 2 in the cross-engine checks.

Two mutants initially survived: the nearest-rank quantile boundary, and VALID verification without a bound digest. Tests for both were added before the final run.

### 7.2 Defects found by C02 verification and fixed before the final run

| # | Found by | Defect | Fix |
|---|---|---|---|
| 1 | Unit test | Health restoration used the original first-seen window, which included the old silence | Restoration uses health at `now`; the grace window restarts (OD-H-3) |
| 2 | Unit test | An observation for an unregistered stream was rejected as invalid instead of held as `UNKNOWN_STREAM` | Profile check ordering |
| 3 | SM-06 stateful test | A coarse capacity record was "extended" downwards to a range below it (hi < lo) | Extend upwards or downwards explicitly, otherwise create a new coarse record |
| 4 | SM-06 stateful test | A trusted checkpoint did not start an idle authenticated epoch, so a later epoch was not treated as a reset | Checkpoint activates an idle epoch; refuses one that is neither active nor ended |
| 5 | SM-06 stateful test | A late arrival into a CLOSED_SCOPE record was still reported as missing | Carved out of `missing_intervals`; the record stays terminal (OD-H-9) |
| 6 | SM-06 stateful test | `revise_basis` on a coarse record left it permanently PENDING | Refused for coarse records |
| 7 | Benchmark design review | `provenance_paths` was O(L²) on an L-long chain (tuple copy plus linear membership per step) | Backtracking DFS with an on-path set |
| 8 | Benchmark (1M sparse gaps) plus a new oracle | `health_over` scanned every heartbeat in the window (`evaluate` was O(gaps × heartbeats)). A point query inside a silence was reported HEALTHY (43 disagreements with the oracle on a small grid). | Lazily rebuilt silent-period index, O(log H + k); verified against the brute-force oracle |

### 7.3 Combined scenarios A–J (computed; inputs only in the fixture)

| Scenario | Computed outcome |
|---|---|
| A | `LINEAGE_INTEGRITY_VERIFIED` (VALID); edge a6 INDEPENDENTLY_VERIFIED, a7 DECLARED; observation binding VALID; snapshot consistent |
| B | `ORIGINAL_UNAVAILABLE`; impact: parsed-B FULLY_DEPENDENT, merged-B HAS_INDEPENDENT_LINEAGE |
| C | Gap [2,3] PENDING; two OUT_OF_ORDER arrivals → DELAYED_RESOLVED; never confirmed |
| D | Untrusted checkpoint ignored; trusted tail [3,5] → CONFIRMED_OBSERVABLE; silent collector stream → UNKNOWN (COLLECTOR_SILENT); chain head MISSING |
| E | DUPLICATE observation, node, edge and logical assertion; one accepted record |
| F | CONFLICT_SEQUENCE (gap → UNKNOWN), CONFLICT_IDENTITY, node IDENTITY_CONFLICT, PARALLEL_CUSTODY_CLAIM disputed; support CONFLICTED |
| G | Overlapping sequences isolated per stream and tenant; authenticated reset; unauthenticated epoch held (UNKNOWN_EPOCH); cross-tenant and missing endpoints both NOT_VISIBLE |
| H | INVALID_ENDPOINT_TYPE ×2, FORBIDDEN_CYCLE (with witness), SELF_REFERENCE, STALE_REVISION; correlation cycle accepted |
| I | Altered digest → INVALID_LINEAGE downstream (lineage and content mismatch); impact FULLY_DEPENDENT |
| J | INCOMPLETE_PROVENANCE (missing parent, orphan, DEPTH truncation); support MISSING_SUPPORT |

Runs are deterministic: identical results on repeated execution, and a projection digest that does not depend on insertion order (property test).

## 8. Measured performance and memory (standalone; Python 3.13; 4 vCPU Xeon 2.30 GHz; 16 GiB)

All figures come from `C02_BENCHMARK_RESULTS.json`. They are medians over 5 repetitions (n ≤ 10k) or 3 repetitions (larger), each in an isolated child process with fixed seeds. **These are not predictions for the integrated system and are not extrapolated.**

| Graph | Nodes | Edges | Build s (median) | Edges/s | ancestors p50/p95 ms | descendants p50/p95 ms | impact_of p50 ms | paths≤100 p50 ms | verify_snapshot s | projection digest s | Retained MiB (tracemalloc) | B per node+edge | Child max RSS MiB |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| dense/100 | 100 | 720 | 0.006 | 117,693 | 0.30 / 0.63 | 0.51 / 0.66 | 1.44 | 0.21 | 0.003 | 0.011 | 0.4 | 517 | 29 |
| dense/1000 | 1,000 | 7,200 | 0.073 | 99,204 | 2.44 / 4.91 | 5.50 / 6.82 | 13.19 | 0.21 | 0.034 | 0.110 | 3.9 | 501 | 40 |
| dense/10000 | 10,000 | 72,000 | 0.815 | 88,317 | 18.58 / 42.84 | 82.86 / 111.22 | 244.51 | 0.26 | 0.399 | 1.220 | 38.4 | 491 | 136 |
| dense/100000 | 100,000 | 720,000 | 10.630 | 67,734 | 230.86 / 383.72 | 903.81 / 1329.64 | 3638.35 | 0.16 | 6.749 | 12.376 | 428.5 | 548 | 1144 |
| disconnected/100 | 100 | 90 | 0.001 | 78,980 | 0.01 / 0.02 | 0.02 / 0.03 | 0.04 | 0.01 | 0.001 | 0.003 | 0.1 | 524 | 29 |
| disconnected/1000 | 1,000 | 900 | 0.011 | 82,277 | 0.02 / 0.03 | 0.02 / 0.03 | 0.04 | 0.01 | 0.008 | 0.024 | 0.9 | 487 | 31 |
| disconnected/10000 | 10,000 | 9,000 | 0.109 | 82,404 | 0.02 / 0.03 | 0.02 / 0.03 | 0.04 | 0.01 | 0.083 | 0.240 | 8.5 | 468 | 54 |
| disconnected/100000 | 100,000 | 90,000 | 1.297 | 69,396 | 0.02 / 0.09 | 0.03 / 0.04 | 0.05 | 0.02 | 1.232 | 2.751 | 97.0 | 535 | 304 |
| long_chain/100 | 100 | 99 | 0.001 | 82,320 | 0.09 / 0.17 | 0.20 / 0.20 | 0.32 | 0.08 | 0.001 | 0.003 | 0.1 | 524 | 29 |
| long_chain/1000 | 1,000 | 999 | 0.011 | 90,322 | 0.87 / 1.76 | 1.85 / 1.85 | 2.95 | 0.58 | 0.008 | 0.025 | 0.9 | 491 | 31 |
| long_chain/10000 | 10,000 | 9,999 | 0.119 | 84,169 | 10.62 / 19.54 | 21.55 / 21.55 | 36.67 | 5.79 | 0.088 | 0.258 | 9.0 | 473 | 57 |
| long_chain/100000 | 100,000 | 99,999 | 1.548 | 64,596 | 167.10 / 329.04 | 382.17 / 382.17 | 544.81 | 92.87 | 1.271 | 2.686 | 102.5 | 537 | 319 |
| sparse/100 | 100 | 136 | 0.001 | 91,156 | 0.01 / 0.04 | 0.04 / 0.08 | 0.16 | 0.01 | 0.001 | 0.003 | 0.1 | 467 | 28 |
| sparse/1000 | 1,000 | 1,335 | 0.014 | 95,482 | 0.02 / 0.05 | 0.05 / 0.18 | 0.27 | 0.01 | 0.010 | 0.029 | 1.0 | 451 | 31 |
| sparse/10000 | 10,000 | 13,501 | 0.155 | 86,989 | 0.02 / 0.06 | 0.08 / 0.26 | 0.35 | 0.02 | 0.108 | 0.302 | 10.6 | 474 | 60 |
| sparse/100000 | 100,000 | 135,016 | 2.085 | 64,753 | 0.02 / 0.19 | 0.11 / 0.34 | 0.23 | 0.02 | 1.675 | 3.281 | 109.1 | 487 | 346 |

| Adversarial cycle check | Checked edges | Total s | Per edge ms | Outcomes |
|---|---|---|---|---|
| chain 2000/cap=None | 1,999 | 2.357 | 1.179 | {'OK': 1999} |
| chain 500/cap=None | 499 | 0.142 | 0.284 | {'OK': 499} |
| chain 5000/cap=None | 4,999 | 15.828 | 3.166 | {'OK': 4999} |
| chain 50000/cap=1000 | 49,999 | 34.079 | 0.682 | {'CYCLE_CHECK_BUDGET_EXCEEDED': 49999} |

| Sequence | Observations | Observations/s | evaluate (first) s | transitions | open gaps | missing_intervals s | Retained MiB | B per accepted | Child max RSS MiB |
|---|---|---|---|---|---|---|---|---|---|
| conflicts_0_1pct/1000 | 1,000 | 119,370 | 0.0000 | 0 | 0 | 0.0000 | 0.4 | 455 | 29 |
| conflicts_0_1pct/10000 | 10,007 | 126,121 | 0.0000 | 0 | 0 | 0.0000 | 4.2 | 445 | 37 |
| conflicts_0_1pct/100000 | 100,086 | 101,067 | 0.0000 | 0 | 0 | 0.0000 | 47.0 | 493 | 116 |
| conflicts_0_1pct/1000000 | 1,000,949 | 90,877 | 0.0000 | 0 | 0 | 0.0000 | 452.1 | 474 | 905 |
| drops_1pct/1000 | 994 | 124,963 | 0.0001 | 6 | 6 | 0.0000 | 0.4 | 461 | 29 |
| drops_1pct/10000 | 9,898 | 123,604 | 0.0007 | 102 | 102 | 0.0000 | 4.3 | 453 | 37 |
| drops_1pct/100000 | 99,010 | 107,886 | 0.0074 | 980 | 980 | 0.0001 | 47.3 | 501 | 117 |
| drops_1pct/1000000 | 990,084 | 84,329 | 0.0907 | 9,817 | 9,817 | 0.0022 | 454.4 | 481 | 915 |
| duplicates_1pct/1000 | 1,006 | 130,643 | 0.0000 | 0 | 0 | 0.0000 | 0.4 | 455 | 29 |
| duplicates_1pct/10000 | 10,102 | 107,257 | 0.0000 | 0 | 0 | 0.0000 | 4.2 | 445 | 37 |
| duplicates_1pct/100000 | 100,990 | 113,879 | 0.0000 | 0 | 0 | 0.0000 | 47.0 | 493 | 117 |
| duplicates_1pct/1000000 | 1,009,916 | 95,044 | 0.0000 | 0 | 0 | 0.0000 | 451.7 | 474 | 910 |
| in_order/1000 | 1,000 | 87,606 | 0.0000 | 0 | 0 | 0.0000 | 0.4 | 455 | 29 |
| in_order/10000 | 10,000 | 107,135 | 0.0000 | 0 | 0 | 0.0000 | 4.2 | 444 | 37 |
| in_order/100000 | 100,000 | 106,339 | 0.0000 | 0 | 0 | 0.0000 | 47.0 | 493 | 117 |
| in_order/1000000 | 1,000,000 | 93,246 | 0.0000 | 0 | 0 | 0.0000 | 451.7 | 474 | 905 |
| sparse_1e9_stride/1000 | 1,000 | 57,900 | 0.0120 | 999 | 999 | 0.0002 | 1.1 | 1172 | 31 |
| sparse_1e9_stride/10000 | 10,000 | 78,513 | 0.0722 | 9,999 | 9,999 | 0.0173 | 11.0 | 1154 | 53 |
| sparse_1e9_stride/100000 | 100,000 | 66,098 | 1.1088 | 99,999 | 99,999 | 0.0200 | 117.1 | 1228 | 282 |
| sparse_1e9_stride/1000000 | 1,000,000 | 51,780 | 13.1735 | 999,999 | 999,999 | 2.7418 | 1146.1 | 1202 | 2546 |
| windowed_reorder_64/1000 | 1,000 | 46,929 | 0.0000 | 0 | 0 | 0.0000 | 1.9 | 1951 | 31 |
| windowed_reorder_64/10000 | 10,000 | 53,957 | 0.0000 | 0 | 0 | 0.0000 | 18.6 | 1947 | 53 |
| windowed_reorder_64/100000 | 100,000 | 29,933 | 0.0000 | 0 | 0 | 0.0000 | 191.2 | 2005 | 281 |
| windowed_reorder_64/1000000 | 1,000,000 | 32,758 | 0.0000 | 0 | 0 | 0.0000 | 1898.4 | 1991 | 2545 |

Observations:

- **Graph insertion** runs at about 65k–118k edges/s in natural append order, where the cycle check is O(1). An adversarial unbounded cycle check is quadratic: 0.28 → 1.18 → 3.17 ms per edge for chains of 500 / 2,000 / 5,000. With `cycle_check_max_nodes=1000`, a 50,000-chain adversary costs 0.68 ms per edge and every edge is refused fail-closed (`CYCLE_CHECK_BUDGET_EXCEEDED`). Sizes above 5,000 were not run unbounded.
- **Retained memory** is about 450–550 bytes per (node + edge) of CPython objects across all graph shapes, up to 428.5 MiB for 100k nodes and 720k edges.
- **Engine H on in-order-based patterns** (in order, 1 % drops, 1 % duplicates, 0.1 % conflicts) runs at about 84k–131k observations/s, retaining about 445–500 bytes per accepted observation; 1M observations retain 452 MiB.
- **Engine H out of order (windowed reorder)** runs at about 30k–54k observations/s and about 2 KB per accepted observation. This is because the versioned split history (archived parent and resolved pieces with copied transition lists) is retained by design. Compacting that history is an integration option, not a correctness change.
- **Sparse 10⁹-stride sequences.** 1M observations create 999,999 separate exact gap records; a 10¹⁸-wide range stays one record (unit test). The first `evaluate` over 999,999 gaps took 13.2 s and peak RSS was 2.5 GiB. This is the measured upper end on this machine, not a capacity claim.

## 9. Dependency, security and reproducibility

- **Dependencies.** No new third-party package. `requirements.txt` only includes the C01 hash-pinned sets, and the fresh install was verified with `--require-hashes --only-binary :all:`.
- **Vulnerability audit.** Not re-run in C02. The C01 obligation applies unchanged: the OSV / `pip-audit` run, part of C01-17 (PARTIAL), remains open.
- **External services.** No network or external AI service is used by the engines, the tests or the benchmarks. All data is synthetic.
- **Security limits.** Engine-level tenant scoping and input validation only. Authentication, authorization, RLS, rate limiting and audit are adapters (handoff §4).
- **Reproducibility.**
  - Derandomized Hypothesis profile and fixed seeds.
  - Deterministic iteration order and sorted outputs.
  - Benchmark records environment and source hashes.
  - Benchmarked source hashes equal the final sources.
  - Commands are in `c02/README.md`.

## 10. Limitations

- **Mechanisms B–D** (CAP-14-03) and **checkpoint signature verification** are not implemented.
- **Uninstrumented events cannot be detected.** Engine H can only report the absence of positions that an authenticated sequence or a trusted checkpoint makes expected. Losses before the first observation of an epoch with an unknown start are not inferred.
- **Health is not presence.** A HEALTHY collector does not prove that the stream emitted every record; it only allows confirmation under SM-06.
- **Single process.** Everything is in-memory and single-threaded, with no persistence or concurrency control beyond the revision check.
- **Not formally verified.** The algorithms are tested against oracles, properties and mutants. They have not been formally verified.
- **Interpretations are open.** Prototype interpretations OD-G-* and OD-H-* (§4) need architecture decisions before integration.

## 11. Acceptance criteria

| Id | Result | Evidence |
|---|---|---|
| C02-01 Approved C01 baseline verified | PASS | HEAD = origin/research/veritrace-mathematics = `ad03e4b` at start and at end; `test_baseline_commit_is_an_ancestor_of_head` |
| C02-02 Branch and file ownership preserved | PASS | Only new untracked files under `c02/` and `docs/cloud/package-c/C02*` / `CLAUDE.C02*`; main and origin/feature still at `28968c9`; isolation tests |
| C02-03 Canonical mathematical definitions mapped | PASS | §1 (hashed sources), §2, §6 |
| C02-04 Evidence graph model implemented | PASS | `graph.py`; 86 + 7 tests |
| C02-05 Typed relationship validation implemented | PASS | Endpoint, self-reference, version, binding and subject checks; scenario H |
| C02-06 Provenance traversal implemented | PASS | Bounded traversals and paths vs closure and brute-force oracles |
| C02-07 Dependency analysis implemented | PASS | `dependencies`, `reverse_dependencies`, `impact_of` vs oracle; scenarios B, I |
| C02-08 Missing graph references detected | PASS | `missing_references`, `verify_snapshot`, `origins`; scenario J |
| C02-09 Applicable forbidden cycles detected | PASS | DAG types only, witness, fail-closed bound; SCC oracle |
| C02-10 Conflicting graph identities handled safely | PASS | Original retained, conflict recorded; mutant G-overwrite-node killed; scenario F |
| C02-11 Sequence gap detection implemented | PASS | Engine H vs per-sequence oracle; scenarios C, D |
| C02-12 Duplicate and conflict detection implemented | PASS | Oracle counts; scenarios E, F |
| C02-13 Out-of-order and late-arriving evidence handled | PASS | Arrival classes, reopen and premature metric; oracle; scenario C |
| C02-14 Canonical gap state transitions implemented | PASS | Table equals hand transcription; 36 pair tests; stateful model |
| C02-15 Stream, source and epoch boundaries preserved | PASS | Scope isolation, reset and unauthenticated tests; scenario G |
| C02-16 Heartbeat and checkpoint limitations preserved | PASS | Heartbeat gives health only (silence → UNKNOWN); checkpoint is a trusted input only; no encoding invented |
| C02-17 Large sparse ranges handled efficiently | PASS | 10¹⁸ range = one record (memory-bounded test); 1M sparse gaps measured (§8) |
| C02-18 Combined engine scenarios executed | PASS | A–J computed, 22 scenario tests |
| C02-19 Independent test oracles included | PASS | §7.1 |
| C02-20 Property-based tests executed | PASS | 10 Hypothesis tests passing |
| C02-21 Actual performance measurements collected | PASS | `C02_BENCHMARK_RESULTS.json` |
| C02-22 Python compatibility assessed | PASS | 3.12.3 and 3.13.18: 245/245 (C02) and 589/589 (C01). Benchmarks on 3.13 only. |
| C02-23 Dependency and security limitations documented | PASS | §9; the vulnerability audit itself was not re-run (stated) |
| C02-24 Original C01 regression suite preserved | PASS | 589 passed on both versions; coverage 98.33 % / 97.60 % unchanged; no C01 file diff |
| C02-25 Reproducible setup established | PASS | Fresh hash-pinned venv install and test run; README commands |
| C02-26 Codex integration handoff prepared | PASS | `C02_INTEGRATION_HANDOFF.md` |
| C02-27 Canonical architecture and open decisions preserved | PASS | No canonical file touched; OD and SD logs (§4, §5) |
| C02-28 No unauthorized phase or release gate completion claimed | PASS | P20 and P26 PLANNED; EXP-05 and EXP-07 NOT_EXECUTED; no BB execution claimed |

PASS here means the prototype criterion is met with the evidence shown. It does not mean P20, P26, EXP-05, EXP-07 or any BB scenario is complete or validated.

## 12. Files and git state

- **New, uncommitted:** 31 files, 11,506 lines in total, including this report and the JSON results.
  - `prototypes/mathematical-engines/c02/`: sources, tests, oracles, fixture, tools, benchmarks, README and configuration.
  - `docs/cloud/package-c/`: `CLAUDE.C02_ENGINEERING_REPORT.md`, `C02_RESULTS.json`, `C02_BENCHMARK_RESULTS.json`, `C02_INTEGRATION_HANDOFF.md`.
- **Unchanged:** every tracked file (`git diff ad03e4b` is empty), every C01 file and report, main and the feature branch.
- **Not done:** commit, push, merge, PR or CLAUDE.C03 work. Publication awaits developer authorization.

