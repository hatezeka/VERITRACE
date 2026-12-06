# VERITRACE D01: scientific experiment harness (EXP-01 to EXP-12)

This is a research prototype for P36 preparation. It is not a product component, and it does not complete P36 or any release gate.

It provides an executable harness for the twelve canonical experiments in `docs/research/SCIENTIFIC_EXPERIMENT_CATALOG.json`.

## What a result means

| Status | Meaning |
|---|---|
| **Harness PASS** | The oracle passed its known answers, the harness's own reference implementation scored correct against sealed expectations, and **every** deliberately wrong implementation was detected. Nothing more. |
| **Formal status** | Always `BLOCKED` or `NOT_EXECUTED`. No integrated VERITRACE application, approved backend, genuine Registry/BCBCTI access, qualified dataset or independent evaluator is available here. |
| **Evidence levels** | `SYNTHETIC_HARNESS_VALIDATION` for harness runs. `NEWLY_EXECUTED_REFERENCE_ENGINE_CHECK` for runs of published Package C engines at a pinned commit. `HISTORICAL_PUBLISHED_PROTOTYPE_EVIDENCE` for published results that are re-checked for consistency but not re-measured. |

Synthetic fixtures are not a representative sample. Metric values computed on them validate the measurement pipeline. They do not measure product quality.

## Layout

| Path | Content |
|---|---|
| `src/veritrace_d01/runner.py` | Pipeline: generate, digest, seal, oracle self-check, isolated runs, score, classify, manifest |
| `src/veritrace_d01/config.py`, `schemas/` | Configuration validation and JSON schemas for configurations and results |
| `src/veritrace_d01/experiments/exp01.py` … `exp12.py` | The twelve experiment definitions: fixtures, reference system under test (SUT), deliberate faults, metrics |
| `src/veritrace_d01/oracles/` | Independent reference oracles: SHA-256, RFC 8785 JCS, RFC 9162 Merkle, Ed25519 + trust, SM-06 gaps, provenance graph |
| `src/veritrace_d01/metrics.py`, `stats.py` | Metric definitions, undefined-value handling, Wilson and cluster bootstrap intervals |
| `src/veritrace_d01/adapters.py`, `worker.py` | Isolated, bounded subprocess execution; Package C engine adapter; unavailable product targets |
| `src/veritrace_d01/sealing.py` | Commitments to expected answers, answer-leak guard, register of opened holdouts |
| `src/veritrace_d01/reporting.py`, `cli.py` | Result validation and JSON/CSV/Markdown reports; command-line interface |
| `src/veritrace_d01/qualification.py` | Qualification of published prototype evidence and registered datasets |
| `src/veritrace_d01/benchmark.py`, `workloads.py` | Warm/cold repetitions, robust summaries, timeout and resource-limit validation |
| `configs/EXP-NN.json` | Harness-validation configurations (explicit seed and limits; no thresholds) |
| `configs/examples/EXP-05.formal-request.json` | A formal request; validation returns `BLOCKED` with reasons |
| `tests/`, `tools/mutation_check.py` | Automated tests (including Hypothesis property tests); targeted mutation testing |
| `runs/` | Retained run outputs (`runs/scratch/` is gitignored) |

## Reproduce

Run these commands from this directory on Linux with Python 3.12 or 3.13. The lock files pin hashes, and only binary wheels are installed.

```bash
python3.12 -m venv .venv
```

```bash
.venv/bin/pip install --require-hashes --only-binary :all: -r requirements.lock -r requirements-dev.lock
```

```bash
PYTHONPATH=src .venv/bin/python -m veritrace_d01 list
```

```bash
PYTHONPATH=src .venv/bin/python -m veritrace_d01 validate-config configs/*.json configs/examples/*.json
```

```bash
PYTHONPATH=src .venv/bin/python -m veritrace_d01 run EXP-04 --config configs/EXP-04.json --out runs/local
```

```bash
PYTHONPATH=src .venv/bin/python -m veritrace_d01 run-all --configs configs --out runs/local
```

```bash
PYTHONPATH=src .venv/bin/python -m veritrace_d01 verify-manifest runs/local/EXP-*.result.json
```

```bash
PYTHONPATH=src .venv/bin/python -m veritrace_d01 report --runs runs/local
```

```bash
PYTHONPATH=src .venv/bin/python -m veritrace_d01 qualify-published --out runs/local/qualification.json
```

```bash
.venv/bin/python -m pytest
```

```bash
.venv/bin/python -m coverage run -m pytest && .venv/bin/python -m coverage report
```

```bash
.venv/bin/python tools/mutation_check.py --out runs/local/mutation.json
```

### Prerequisites

- **Package C engine checks.** These need the published commit `abc5b7a4b4e5594502e04742524b4d075ae79ffb` in the local object store. Fetch the remote-tracking ref only (`git fetch origin research/veritrace-mathematics`), without checking it out or merging it. The commit is extracted read-only with `git archive` into `runs/scratch/`. Without it, engine checks report `BLOCKED` and the vector-based oracle self-checks are skipped by the tests.
- **Historical consistency checks** read the Package A, B01, B02 and B03 branches the same way.

### Reproducibility

- **Result digest.** Two runs with the same configuration, source and dependencies produce the same `resultDigest` on Python 3.12 and 3.13. The digest covers inputs, expected-answer digests, per-case outputs and verdicts.
- **Excluded from the digest:**
  - timings and RSS
  - the per-run random seal salt and commitment (both are published in the result after reveal and verified by `verify-manifest`)
  - the `measurements` block of the EXP-12 benchmark check

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | A harness did not PASS, or a check failed |
| 2 | Invalid configuration or usage |
| 3 | Result or manifest validation found discrepancies |

## Boundaries

- **Outside contact.** The harness never contacts the genuine Registry, BCBCTI, the developer laboratory or any network service.
- **CTI fixtures.** These use only documentation-reserved addresses and example domains. A test runs the CTI harness with sockets disabled.
- **Models and data.** No model is trained, loaded or run. No external dataset is acquired. Previously opened holdouts are rejected by digest.
- **Thresholds.** No acceptance threshold is invented: configurations that cite thresholds must name an approved source, and no approved source exists yet.
- **Mocks.** EXP-06 uses a labelled mock Registry (`MOCK_REGISTRY_HARNESS_ONLY_NOT_COMPELLIO_BEHAVIOUR`).
