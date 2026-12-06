# VERITRACE D02 — independent black-box evaluation harness (prototype)

> **Status: harness prototype.** This framework is *validated against controlled synthetic targets only*.
> It is not a product component and approves no production interface. **Harness PASS ≠ formal scenario PASS.**
> Every canonical scenario BB-01…BB-18 stays formally **BLOCKED** until its P38 prerequisites exist:
> an integrated product deployment, genuine Compellio Registry and BCBCTI integrations, and an independent evaluator.
> This work does not complete P38 or any release gate.

## What it does

For each of the 18 canonical scenarios in `docs/testing/BLACK_BOX_SCENARIO_CATALOG.json` (pinned by SHA-256), the harness:

1. **generates** previously unseen inputs from a seed. Generation is keyed with HMAC and versioned as `d02-gen-1`. Case tokens are opaque.
2. **guards** every outgoing request. Answer-bearing keys, private sentinels, non-contract top-level keys and oversize inputs are rejected.
3. **seals** the expected references. They are kept only in evaluator memory, with a salted commitment, until *all* target executions have finished.
4. **executes** targets in separate processes. Each process has a scrubbed environment, a temporary working directory, rlimits, its own session, no network, a per-request timeout and a response-size cap. Dependencies such as the Registry, a model store or enrichment are answered only by **labelled test doubles** that live in the evaluator.
5. **reveals** the references and scores each case with **independent oracles**: RFC 8785 via `rfc8785`, Ed25519 via OpenSSL, recursive RFC 9162 Merkle, and evaluator-side rule restatements.
6. **checks** metamorphic relations, oracle self-checks (with known answers), **negative controls** (100 deliberate faults across 18 scenarios) and the published Package C reference engines, where comparable.
7. **records** everything. That covers every case of every target, timeouts, errors, diagnostics, unavailable product targets, mocks and preserved historical findings.

| Path | Contents |
|---|---|
| `src/veritrace_d02/` | Evaluator: `runner`, `protocol`, `sealing`, `generation`, `adapters`, `worker`, `doubles`, `oracles/`, `scenarios/bb01..bb18`, `evidence`, `holdout`, `selftest`, `qualification`, `catalog`, `schema`, `cli` |
| `src/veritrace_d02/targets/` | Controlled correct and deliberately faulty fixture targets. These never import evaluator code, which is enforced by `tests/test_separation.py`. |
| `configs/`, `schemas/` | Default configuration, configuration schema and result schema (prototype-only) |
| `tests/` | Unit, property-based (Hypothesis), harness-negative, separation, safety, holdout and CLI tests |
| `tools/mutation_check.py` | Evaluator mutation check (34 mutants) |
| `tools/clean_install_check.py` | Clean-venv installation of the framework itself |

## Install (hash-pinned)

```bash
python3.12 -m venv .venv
```

```bash
.venv/bin/pip install --require-hashes --only-binary :all: --no-deps -r requirements.lock -r requirements-dev.lock
```

The runtime dependencies are `cryptography==51.0.1` and `rfc8785==0.1.4`. Python 3.12 and 3.13 are supported.

## Use

```bash
PYTHONPATH=src .venv/bin/python -m veritrace_d02 list
```

```bash
PYTHONPATH=src .venv/bin/python -m veritrace_d02 run-all --out runs/my-run
```

```bash
PYTHONPATH=src .venv/bin/python -m veritrace_d02 verify-manifest runs/my-run
```

```bash
PYTHONPATH=src .venv/bin/python -m veritrace_d02 replay --seed-from runs/my-run/results/BB-15.json
```

```bash
PYTHONPATH=src .venv/bin/python -m veritrace_d02 selftest
```

```bash
PYTHONPATH=src .venv/bin/python -m pytest -q
```

Other commands: `run --scenario BB-xx`, `report DIR`, `validate-config`, `verify-pins`, `qualify-published` and `holdout {prepare,run,open,status}`.

Exit codes: 0 = success, 1 = harness or verification failure, 2 = usage or configuration error, 3 = refused or blocked.

Each run directory holds:
- `results/BB-xx.json`;
- `summary.csv`;
- `failures.jsonl`, with a reproduction command per failing case;
- `report.md`;
- `harness-selftest.json`, `published-qualification.json` and `source-pins.json`;
- `manifest.json` plus `manifest.json.sha256`.

## Trust assumptions and limits

- **A local process, rlimits and a digest guard are not a sandbox.** They do not isolate a malicious executable. The harness only runs code from this repository, plus the read-only `git archive` extraction of Package C at a pinned commit. `ExternalCommandAdapter` refuses to run unless it is explicitly authorized. Evaluating an untrusted target needs an OS-level sandbox, such as a VM or container with no network, which is outside D02.
- The worker's network guard is an in-process monkeypatch. It stops accidental network use by cooperative fixtures, not hostile code.
- Test doubles are labelled `MOCK_TEST_DOUBLE_HARNESS_ONLY_NOT_GENUINE_SERVICE_BEHAVIOUR`. They say nothing about genuine Compellio, blockchain, BCBCTI, model or enrichment services.
- BB-13 and BB-15 fixtures are toy or extractive programs, **not ML models or LLMs**. Predictive correctness is not evaluated.
- BB-18 uses small sleeps only and makes no throughput or capacity claim. Latency is measured but not judged, because no preregistered envelope exists.
- CTI inputs use only documentation addresses (RFC 5737/3849) and example names (RFC 2606/6761). Nothing is resolved or visited.
- The public development seed is published. A real holdout requires an evaluator-held private seed outside the repository; see `docs/cloud/package-d/d02/D02_INDEPENDENT_EVALUATOR_GUIDE.md`.

The full documentation set is in `docs/cloud/package-d/d02/`.
