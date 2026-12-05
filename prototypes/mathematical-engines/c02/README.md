# VERITRACE CLAUDE.C02 — Engines G and H (isolated mathematical reference prototype)

| Engine | Innovation / roadmap phase | Module | What it is |
|---|---|---|---|
| G | IN-02 Evidence Provenance Graph (P20) | `veritrace_c02.graph` | Typed, append-only, tenant-scoped provenance graph |
| H | IN-03 Missing Evidence Detection (P26) | `veritrace_c02.gaps` | Sparse per-scope sequence scoreboard with the SM-06 gap state machine |
| — | Cross-engine checks | `veritrace_c02.consistency` | Engine G/H results checked with C01 Engines A, B and D (called, not changed) |

This is a **prototype**. It is not P20 or P26 and it is not a production service. It has no database, API, authentication, network, AI or GPU dependency. Its results are not EXP-05 or EXP-07 results, and its scenarios are not BB executions.

## Setup

Requirements: Python 3.12 or 3.13. C02 adds **no** third-party package. It reuses the C01 hash-pinned sets.

```bash
python3.13 -m venv .venv
```

```bash
.venv/bin/python -m pip install --require-hashes --only-binary :all: -r requirements.txt
```

The commands below run from this directory (`prototypes/mathematical-engines/c02`). `pyproject.toml` puts `src` and the C01 `../src` on the test path.

```bash
.venv/bin/python -m pytest
```

```bash
.venv/bin/python -m coverage run -m pytest && .venv/bin/python -m coverage report
```

```bash
PYTHONPATH=src:../src .venv/bin/python -m veritrace_c02.scenarios
```

```bash
.venv/bin/python tools/mutation_check.py
```

```bash
.venv/bin/python benchmarks/run_benchmarks.py --out results.json
```

- `pytest` runs the C02 suite only. The C01 suite stays separate: run `pytest` from the parent directory.
- `veritrace_c02.scenarios` runs combined scenarios A–J. The fixture holds inputs only; the outcomes are computed.
- `tools/mutation_check.py` runs 22 semantic mutants on a temporary copy.
- `run_benchmarks.py` runs the full benchmarks. Use `--quick` for a smoke run.

Property tests use a derandomized Hypothesis profile (`tests/conftest.py`). Seeded tests use fixed `random.Random` seeds.

## Layout

```
src/veritrace_c02/   common.py graph.py gaps.py consistency.py scenarios.py
fixtures/            combined_scenarios.json   (synthetic inputs A–J, no expected outcomes)
tests/               unit, boundary, negative, adversarial, SM-06 stateful, property, scenario, C01-isolation
tests/oracles/       graph_oracle.py (Warshall closure, brute-force paths, SCC by mutual reachability)
                     sequence_oracle.py (explicit per-sequence sets)  — share no code with the engines
tools/               mutation_check.py
benchmarks/          run_benchmarks.py
```

## Algorithms and measured-design complexity

V_r and E_r are the nodes and edges reached; g is the number of open gap records in one scope.

- **Edge insertion** checks, in this order: visibility (missing and foreign references give an identical `NOT_VISIBLE`), self-reference, endpoint types, edge identity and version, logical-binding duplicate, cycle check for DAG types (`derived_from`, `custody_successor`), then semantic disputes.
- **Cycle check:** O(1) when the new edge's source has no incoming edge of that type; otherwise an iterative BFS, O(V_r + E_r). An optional `cycle_check_max_nodes` makes it fail closed (`CYCLE_CHECK_BUDGET_EXCEEDED`).
- **Traversals** (ancestors, descendants, dependencies, origins, impact): iterative BFS in deterministic order, O(V_r + E_r). They are bounded by `Budget(max_depth, max_nodes, max_fanout, max_paths)`. When a bound applies, the result is labelled `PARTIAL` with the reasons: DEPTH, FANOUT, NODE_BUDGET, WITHHELD, CROSS_SCOPE_HOP or MAX_PATHS.
- **Path enumeration:** backtracking DFS with an on-path set, O(fan-out) per step plus the size of the output.
- **Snapshot verification** for untrusted snapshots: O(V + E), using iterative Tarjan SCC per DAG edge type.
- **Gap lookup:** O(log g) by bisection. Opening or splitting a record costs O(g) for the sorted-list insert. A missing range of any width, up to 2^64−1, is one record.
- **Heartbeat coverage query** `health_over(t0, t1)`: O(log H + k) over an index of silent periods that is rebuilt lazily after insertions; H is the number of heartbeats and k the number of silent periods reported. `evaluate` is therefore O(g log H) for g open gaps.
- **Memory:** O(accepted observations + gap records). When gap records exceed `max_open_gaps_per_epoch`, one coarse `UNKNOWN` record absorbs the overflow; it is never dropped silently.

## What the engines deliberately do not do

- **Edges and hashes are not truth.** A stored edge is an assertion. A matching hash shows integrity relative to a recorded commitment only, not authenticity, completeness or truth. The support statuses (DECLARED / EVIDENCE_SUPPORTED / INDEPENDENTLY_VERIFIED / …) are never raised by an edge's own asserted basis.
- **Absence needs a sequence contract.** Only expected positions of an authenticated, contiguous sequence (or a trusted checkpoint boundary) can become missing. Unsequenced streams report `ACCEPTED_UNSEQUENCED`, meaning completeness is not observable. Events that were never instrumented cannot be counted.
- **Heartbeats signal collector health only.** Silence or unknown health moves a gap to `UNKNOWN`, never to `CONFIRMED_OBSERVABLE`.
- **No frozen thresholds.** Grace windows (`AdaptiveGracePolicy` / `FixedGracePolicy`), heartbeat policies, budgets and capacity caps are all inputs.
- **Checkpoints are inputs, not formats.** `TrustedCheckpoint` is a boundary input whose trust is decided outside the engine. No checkpoint signature encoding is defined here; the C01-07 encoding question stays open.
- **Deferred:** mechanisms B–D of CAP-14-03 (temporal, volume and cross-source signals) are not implemented. They depend on the PD-08 cohort distributions.

See `docs/cloud/package-c/CLAUDE.C02_ENGINEERING_REPORT.md` and `docs/cloud/package-c/C02_INTEGRATION_HANDOFF.md`.
