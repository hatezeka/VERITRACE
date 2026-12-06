# VERITRACE D03 — security, performance, recovery and release-gate validation framework

Package D03 is an executable validation framework for P35 (security hardening) and P37 (performance and
recovery) **preparation**. It runs real checks against controlled synthetic fixture targets and local
reference computations, and it detects deliberately incorrect targets.

It does **not** test the integrated VERITRACE product, because that product does not exist yet (P34 has
not been reached). A harness `PASS` is not a production security-control `PASS`. Every control's
`formalStatus` is `BLOCKED`, and every release gate is assessed as not passed.

## Layout

| Path | Content |
|---|---|
| `src/veritrace_d03/controls/sc01.py` … `sc20.py` | One harness per canonical control SC-01..SC-20: definition taken from `SECURITY_CONTROL_CATALOG.json`, cases, independent oracle, oracle self-checks, faulty variants, formal prerequisites |
| `src/veritrace_d03/targets/` | Controlled synthetic targets (label `D03_CONTROLLED_SYNTHETIC_FIXTURE_NOT_PRODUCT_BEHAVIOUR`), each with a `reference` variant and deliberately faulty variants. Targets never import evaluator code; a test enforces this. |
| `framework.py`, `bounded.py`, `worker.py` | Harness engine. Every target variant runs in its own subprocess with rlimits (AS, CPU, FSIZE, NOFILE, core), a wall timeout with process-group kill, an output cap and a cooperative network guard. **These are resource bounds, not a hostile-code sandbox.** |
| `bench.py`, `benchwork.py` | Bounded benchmark runner: warm-up, repetitions, cold first operation, nearest-rank p50/p95/p99, success/failure/timeout counts, peak RSS. Also the 16 future workload definitions. |
| `recovery.py`, `targets/recoveryworker.py`, `backup_fixture.py` | Stateful outbox fixture with SIGKILL crash points, restart, reconciliation against a **mock** external ledger, and backup/restore. Includes independent invariants I1–I6. |
| `gates.py` | Release-gate evidence checker covering the seven canonical gates GATE-01..07. |
| `depaudit.py`, `secrets_scan.py`, `container_static.py`, `rls_static.py`, `regression.py` | Assessors for SC-13, SC-08, SC-14, SC-05 and SC-20. |
| `manifest.py`, `report.py`, `runner.py`, `cli.py`, `schema.py` | Evidence manifest, Markdown report, orchestration, CLI, and a JSON-schema-subset validator. |
| `configs/` | `default.json`, plus `source-pins.json` (SHA-256 pins of the canonical sources at baseline `28968c9e`). |
| `schemas/` | Schemas for config, control result, benchmark result and evidence inventory. |
| `tests/` | 132 pytest tests, including hypothesis property tests. |
| `tools/mutation_check.py` | 36 targeted mutants of the evaluator logic. |
| `tools/clean_install_check.py` | Fresh-venv, hash-verified install, followed by `pip check` and the test suite. |
| `runs/d03-evidence/` | Preserved evidence runs (manifests, outputs, mutation, coverage and clean-install records). |

## Reproduce

All commands are run from this directory. They need Linux and Python 3.12; Python 3.13 is also verified.

Create a virtual environment:

```bash
python3.12 -m venv .venv
```

Install the hash-pinned dependencies (binary wheels only):

```bash
.venv/bin/pip install --require-hashes --only-binary :all: --no-deps -r requirements.lock -r requirements-dev.lock
```

Run the test suite:

```bash
PYTHONPATH=src .venv/bin/python -m pytest -q tests
```

Run the full validation offline:

```bash
PYTHONPATH=src .venv/bin/python -m veritrace_d03 run-all --out runs/my-run
```

Verify the run's manifest:

```bash
PYTHONPATH=src .venv/bin/python -m veritrace_d03 verify-manifest runs/my-run
```

Run the mutation check:

```bash
.venv/bin/python tools/mutation_check.py
```

Run the clean-install check:

```bash
python3 tools/clean_install_check.py --python python3.13 --venv /tmp/d03-clean-313
```

Other commands:
- `list`: list the controls.
- `verify-pins`: check the canonical-source pins.
- `run-control SC-07`: run one control.
- `validate-config FILE`: validate a configuration file.
- `report DIR`: render a report.
- `product-target`: exits with code 3 (`BLOCKED`), because no integrated product adapter exists.

Exit codes are 0 (success), 1 (harness or verification failure), 2 (usage or configuration error) and
3 (blocked).

### Advisory queries

`run-all --advisory-network` sends targeted queries to the PyPI JSON `vulnerabilities` route. Each query
contains only a public package name and version. Without the flag, the dependency assessment runs
offline and reports itself as `INCOMPLETE`.

## Determinism

The manifest separates two kinds of output:

- **Deterministic outputs.** These are combined into `deterministicOutputsDigest`.
- **Non-deterministic outputs:**
  - Timing measurements: `performance.json` and `report.md`.
  - Per-run salted secret-scan fingerprints.

Correct behaviour that is randomised, such as AES-GCM nonces, is projected through
`ControlHarness.digest_view` so that the digest stays stable. Conformity is still judged on the full
observation.

Re-running in the same workspace is not independent-machine reproduction.

## Boundaries

The framework never:

- contacts external systems (except the optional PyPI advisory query);
- uses Docker, databases, the Registry, BCBCTI or B03-EVAL-3 artifacts;
- installs vulnerable software;
- prints secret values.

All keys, tokens, tenants and records are synthetic and generated per run.
