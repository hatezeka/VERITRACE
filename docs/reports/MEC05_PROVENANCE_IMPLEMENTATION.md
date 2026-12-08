# MEC05 evidence provenance graph implementation (P20, M10)

**Scope.** US-M10-001 (CAP-10-01) and US-M10-002 (CAP-10-02) through IF-12, with the IN-02 model
(`docs/research/EVIDENCE_PROVENANCE_GRAPH_MODEL.md`).

- **Code:** `product/src/veritrace/provenance.py`
- **Engine:** `product/src/veritrace_c02/`
- **Tests:** `tests/test_mec05_provenance.py` (12), `tests/engines/c02/test_graph_upstream.py` (86, vendored upstream), mutation tests G1–G4

## Engine G reuse

Engine G is vendored **byte-identical** from `research/veritrace-mathematics@abc5b7a`
(`prototypes/mathematical-engines/c02/src/veritrace_c02/`). No competing engine was written.

| File | SHA-256 |
|---|---|
| `__init__.py` | `923ddd4d…abefe6b` |
| `common.py` | `1a786bd2…e11336` |
| `graph.py` | `034ee73e…8be8bd9` |

- Its dependencies (`veritrace_math.jcs`, `outcomes`, `digest`) are already in the product.
- `digest.py` and `outcomes.py` are byte-identical to C01. `jcs.py` was adapted in MEC03 and keeps `canonicalize_value`.
- The upstream Engine G suite (`test_graph.py`, 86 tests) passes against the vendored copy.
- The upstream helper module imports Engine H, so only its function `h` is reproduced verbatim.
- The independent upstream oracle (`graph_oracle.py`, Warshall closure, no shared code) is vendored byte-identical
  and used to check the **persisted** integration.
- No F01 correction to `graph.py` exists on any published branch: the other Cloud branches carry no `c02` sources.

Engine G owns every graph rule:

- the endpoint-type table;
- `derived_from` and `custody_successor` as the only acyclic types (correlation may cycle);
- duplicate assertions and identity conflicts;
- disputes (`TIMELINE_INCOMPATIBLE`, `LINEAGE_DIGEST_MISMATCH`, `PARALLEL_CUSTODY_CLAIM`, `DIGEST_MISMATCH`) and
  rejection of `SUBJECT_MISMATCH`;
- bounded deterministic traversal with labelled truncation;
- the support-status precedence;
- snapshot verification.

Its open decisions **OD-G-1 to OD-G-6** stay open and are listed in every projection.

## Persistence and the atomic guard

PostgreSQL stores the graph in `vt.prov_node`, `vt.prov_edge`, `vt.prov_conflict` and `vt.prov_conflict_review`:

- FORCE RLS;
- composite `(tenant_id, id)` foreign keys, so an edge can never join two tenants;
- append-only triggers;
- a binding unique index ("one logical assertion per immutable binding");
- adjacency indexes on `(tenant, source, type)` and `(tenant, target, type)`.

Each mutation:

1. Takes a per-tenant transaction-scoped advisory lock. Every provenance write of a tenant is serialized, so two
   concurrent edges can never jointly close a forbidden cycle.
2. **Hydrates** an Engine G instance with exactly what its rules need:
   - the endpoints and the evidence reference;
   - for acyclic types, the region reachable from the target over that type (recursive CTE, at most 10,001 nodes;
     beyond that the edge is refused `CYCLE_CHECK_BUDGET_EXCEEDED`, failing closed under OD-G-5);
   - rival `custody_successor` claims on the target;
   - same-binding assertions and prior assertion versions.
3. Calls `ProvenanceGraph.add_edge` and persists the result:
   - `APPENDED` or `APPENDED_DISPUTED` persists the edge and its conflict records;
   - `DUPLICATE` returns the existing edge;
   - `CONFLICT` keeps the competing claim;
   - a refusal raises `422` with the engine reason and the cycle witness. The refusal is audited `DENIED`.

**Projection** (`veritrace.provenance-projection/v1`) hydrates the bounded region (depth + 1, at most 20,000 nodes)
and runs `ProvenanceGraph.traverse`. It then:

- checks, at projection time, that each EVIDENCE and DERIVED node's content still exists in the vault, and marks it
  `UNAVAILABLE` (support `UNRESOLVED`) if not;
- overlays persisted unresolved conflicts as `CONFLICTED`, in the engine's precedence;
- reports `PARTIAL` with explicit reasons, and never treats unexplored links as absent.

The projection digest is deterministic for the same graph and request.

**Product writers.** The following product services append provenance:

- **Examinations:** EVIDENCE nodes, the run's ACTIVITY and the examiner's AGENT.
- **Derived artifacts:** `derived_from`, `generated_by`, `performed_by`.
- **Custody:** one CUSTODY_ACTION node (subject = the evidence version) per recorded action, with `custody_successor`
  to its predecessor and the evidence as reference.

Humans can assert the other types through the API. `custody_successor` is reserved to M11, which owns custody authority.

**Consistency check.** `GET /provenance/consistency` reloads the tenant graph (bounded) into Engine G's
`verify_snapshot`. Structural violations (cycles, foreign references, endpoint types) make it `INVALID`.
`DERIVED_WITHOUT_INPUT` is reported as incomplete provenance, not as corruption. An owner-side injected cycle is
detected (test).

## Correctness evidence

| Property | Evidence |
|---|---|
| DAG acceptance equals the independent oracle | 3 seeded sequences of 40 random `derived_from` proposals over 9 nodes: the persisted accept/refuse vector equals `graph_oracle.accept_dag_edges`, and the accepted set has no cycle members |
| Concurrent cycle prevention | 5 rounds of simultaneous `a→b` / `b→a`: exactly one `APPENDED`, one `FORBIDDEN_CYCLE` |
| Correlation cycles permitted, traversal bounded | `correlates_with` a⇄b accepted and traversed `COMPLETE` |
| Self-loops | refused for every type (OD-G-3, open) |
| Endpoint types, duplicates, versions | `INVALID_ENDPOINT_TYPE`, `DUPLICATE_ASSERTION`, appended version 2, `ENDPOINT_IMMUTABLE` |
| Tenant consistency | foreign and missing endpoints refused identically; FK `23503` below the service |
| Truncation | `DEPTH` and `FANOUT` reported with the node; budgets validated |
| Missing content | deleted vault object → `UNAVAILABLE` node, `UNRESOLVED` edge |
| Disputes | dispute → `CONFLICTED`; review lifecycle `OPEN → UNDER_REVIEW → RESOLVED`; the raiser cannot resolve their own dispute |
| Parallel custody claims | second successor of one action appended `APPENDED_DISPUTED` `PARALLEL_CUSTODY_CLAIM`; the reverse edge is `FORBIDDEN_CYCLE` |
| Mutation tests | G1 (acyclic region not hydrated), G2 (rival claims not hydrated), G3 (persisted conflicts ignored), G4 (Engine G rule made cyclic): all killed |

**Measured** (2 vCPU lab):

| Operation | Result |
|---|---|
| Insertion | p50 7.8 ms |
| Cycle refusal over a 300-edge region | p50 151 ms |
| Depth-64 projection | p50 89 ms |

See `MEC05_PERFORMANCE_RESULTS.json`.

## Open and deferred

- OD-G-1 to OD-G-6.
- Per-tenant write serialization and the bounds above (OD-MEC05-06/07).
- A maintained reachability index.
- `verified_by` and `anchored_to` population from ENT-VERIFY and ENT-EXT_BIND. Intentionally not automated: an
  application-internal re-hash is not independent verification.
- A verifier-side disclosed graph slice (ACT-VERIFIER).
- EXP-07 hand-labelled path precision and recall.
