# CLAUDE.C03 — Engines I, J, K (offline reference prototypes)

Research workspace only. This is **not** an integrated VERITRACE system: there is no database, API,
authentication, Docker service, Compellio registration, live blockchain or RPC read, AI model or GPU.
Every trusted key, checkpoint and model output used in tests and the demonstration is **synthetic** and is
labelled so. The single exception is the Registry-boundary stage, which reads the genuine P04.01
evidence already preserved under `docs/evidence/P04.01` (it is not re-read live).

| Engine | Innovation / roadmap | Module | What it implements |
|---|---|---|---|
| I — Multidimensional Trust Intelligence | IN-01, P32 | `trust.py`, `risk.py` | Typed vector T(e,p) = (I, A, C, R, Q, U); noncompensatory proof gate; distinct UNKNOWN / MISSING / CONFLICTING / INDETERMINATE / UNAVAILABLE states; Wilson reliability by cohort over dependency-deduplicated adjudications; rule-based explanations; ML / NLP / LLM accepted only as labelled synthetic inputs with no authority; RISK as a separate record |
| J — Adaptive Merkle Batching | IN-05, P17 | `batching.py`, `simulator.py` | Admission (duplicate, conflict, backpressure, held scope); fixed-size, fixed-time and adaptive EDF-bounded policies; C01 RFC 9162 roots and proofs; SM-03 lifecycle; conservation and scope checks; trusted root/size binding; offline simulator |
| K — Independent Verification Toolkit | IN-04, P24 / P22 | `verifier.py`, `trustconfig.py` | Offline orchestration of C01 engines A–F and C02 engines G–H over a **labelled prototype input model**; independently configured trust; SM-02 run states; canonical outcome vocabulary and composition; external commitment comparison against supplied and trusted references |
| Combined | — | `workflow.py` | All eleven engines over one synthetic world plus the P04.01 boundary |

C01 (`../src`) and C02 (`../c02/src`) are imported unchanged.

## What is deliberately NOT decided here

- PD-04 (signature envelope, key distribution, trust anchors, rotation, revocation): trust statements are
  caller-supplied inputs with a mandatory `basis`.
- PD-08 (batch timing, volume, cost and urgency thresholds): every numeric batching parameter is an
  EXPERIMENTAL input; nothing is frozen.
- The P24 package format, archive layout, CLI and exit codes; the signed checkpoint encoding (C01-07); the
  custody attestation encoding. `custody_attestation` reports INDETERMINATE / CONTRACT_UNRESOLVED.
- The approved Registry checksum representation. With no approved representation, `registry_contract`
  is INDETERMINATE / CONTRACT_UNRESOLVED for all 17 P04.01 commitments; the three representation
  comparisons (original 16/17, RFC 8785 2/17, stored text 17/17) are reported separately as information.
- Weighted trust aggregation (deferred by the canonical model); no scalar trust score exists.
- No live retrieval: `external_live_read` is never VALID.

Prototype interpretations are listed as OD-I-*, OD-J-* and OD-K-* in
`docs/cloud/package-c/C03_INTEGRATION_HANDOFF.md`.

## Run

From this directory, using the pinned environment of `../requirements*.txt` (no new dependency):

```bash
python -m pytest
```

```bash
python tools/mutation_check.py --json mutation.json
```

```bash
python benchmarks/run_benchmarks.py --out bench.json
```

`--quick` runs small sizes only; `--simulation-only` re-runs the simulated policy comparison and merges
it into an existing `--out` file. Simulation output is labelled SIMULATED (synthetic traces, synthetic
service times, arbitrary cost units).

```bash
PYTHONPATH=src:../c02/src:../src python -m veritrace_c03.workflow
```

`tests/test_c01_c02_isolation.py` needs a git checkout; its git-dependent tests are skipped otherwise.
The mutation tool runs 37 hand-specified semantic mutants against a temporary copy and never modifies
the repository.
