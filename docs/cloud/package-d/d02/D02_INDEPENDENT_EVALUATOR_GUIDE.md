# D02 Independent Evaluator Guide

This guide is for an evaluator who is **distinct from the implementation owner**, as BB actor preconditions require.
D02 provides the machinery only. Formal BB evidence needs the P38 prerequisites listed in each result's
`formalPrerequisites`.

## 1. Prepare a clean environment

Use a host you control, inside an OS-level sandbox (VM or container) with no network except explicitly authorized
services. Then run each of the following:

```bash
git clone <repository> && cd VERITRACE/prototypes/validation/black-box
```

```bash
python3.12 -m venv /tmp/d02-venv
```

```bash
/tmp/d02-venv/bin/pip install --require-hashes --only-binary :all: --no-deps -r requirements.lock -r requirements-dev.lock
```

```bash
PYTHONPATH=src /tmp/d02-venv/bin/python -m veritrace_d02 verify-pins
```

```bash
PYTHONPATH=src /tmp/d02-venv/bin/python -m veritrace_d02 qualify-published
```

```bash
PYTHONPATH=src /tmp/d02-venv/bin/python -m veritrace_d02 selftest
```

```bash
PYTHONPATH=src /tmp/d02-venv/bin/python -m pytest -q
```

```bash
/tmp/d02-venv/bin/python tools/clean_install_check.py
```

These steps:
- check that the canonical documents match the pinned SHA-256 values;
- confirm that the published reference commits are present, descend from the baseline, and stay in their own paths;
- exercise the timeout, memory, crash, network, leak and sealing guards;
- install the framework itself in a clean venv.

## 2. Reproduce the published development run

```bash
PYTHONPATH=src /tmp/d02-venv/bin/python -m veritrace_d02 verify-manifest ../../../runs/d02-evidence/py3.12
```

```bash
PYTHONPATH=src /tmp/d02-venv/bin/python -m veritrace_d02 replay --seed-from <run>/results/BB-04.json
```

The evidence for the D02 run is written under `prototypes/validation/black-box/runs/d02-evidence/`.

## 3. Run a holdout (when a candidate exists)

1. Create the seed **outside** the repository, for example with `python -c "import secrets;print(secrets.token_hex(32))" > ~/d02-seed`.
   Never commit it and never share it with the implementation owner.
2. Compute the candidate digest of the exact artifact under test, for example the image digest or package SHA-256.
3. Prepare:

```bash
python -m veritrace_d02 holdout prepare --ledger ~/d02-ledger --seed-file ~/d02-seed --candidate-digest <sha256>
```

4. Run once:

```bash
python -m veritrace_d02 holdout run --ledger ~/d02-ledger --seed-file ~/d02-seed --candidate-digest <sha256>
```

   A second run is refused, as is a different candidate, a changed generator version, or a changed evaluator
   implementation (the ledger binds the evaluator version and the SHA-256 of its source tree at preparation).
5. Controlled opening, after the results are frozen and with a recorded decision:

```bash
python -m veritrace_d02 holdout open --ledger ~/d02-ledger --seed-file ~/d02-seed --authorized-by <party> --decision-ref <ref>
```

6. Publish the ledger, the results and the revealed seed **together**. Anyone can then verify the commitments and
   replay the run.

Today the holdout drives the D02 controlled targets. Pointing it at a product requires an approved adapter (see the
adapter contract) and genuine-service authorizations. Until then, a holdout run yields no formal evidence.

## 4. Reading results

- `harnessStatus` reports whether the machinery worked: correct fixture passes, faults detected, guards clean,
  oracles self-checked, metamorphic relations hold.
- `formalStatus` is always **BLOCKED** in D02.
- `targets[*].counts` holds exact denominators. Diagnostic cases are unscored.
- `referenceEngineChecks` gives Package C agreement (`agree/compared`).
- `productTargets` are always TARGET_UNAVAILABLE in D02.
- `failures.jsonl` holds per-case reproduction commands. Negative-control failures are expected
  (`expectedForNegativeControl: true`).

## 5. What the evaluator must not do

- Use the public development seed as a holdout.
- Reopen historical holdouts: B01, or the B03-EVAL-2 and B03-EVAL-3 sets.
- Treat test doubles as genuine services.
- Treat a harness PASS as a scenario PASS.
- Run unauthorized load or contact real Registry, blockchain or BCBCTI services without explicit authorization.

## 6. Target configuration

- A target is declared as a `TargetSpec`: an identity, a kind and either an in-process fixture class or an
  `ExternalCommandAdapter` argv. External commands are refused unless the evaluator explicitly authorizes them.
- Limits come from the configuration file (`configs/default.json`, validated by `schemas/config.schema.json`):
  request timeout, startup timeout, response cap, address space, CPU seconds, file size, open files, the
  scenario duration bound (`scenarioTimeoutS`) and the case-inventory bound (`maxCasesPerScenario`). A larger
  inventory is refused as INVALID_EVALUATION (exit code 2). Cases that would start after the duration bound are
  recorded as NOT_EXECUTED with a reason and stay in the denominator.
- Dependencies such as the Registry, model store, enrichment or resolver are evaluator-side. In D02 they are
  labelled test doubles (`MOCK_TEST_DOUBLE_HARNESS_ONLY_NOT_GENUINE_SERVICE_BEHAVIOUR`). Formal runs need
  genuine or evaluator-controlled sandbox services, authorized separately.

## 7. Candidate freezing

1. The implementation owner hands over one immutable artefact (package file, image digest or commit) and its
   configuration. The evaluator computes the SHA-256 itself; it does not accept a digest from the developer.
2. The evaluator records that digest at `holdout prepare`. The run refuses any other candidate digest.
3. The private seed and the evaluation inputs are created **after** freezing, so the candidate cannot have been
   tuned to them.

## 8. Failure preservation, independent scoring and report verification

- Every case outcome, including TIMEOUT, TARGET_ERROR, RESOURCE_LIMIT, NOT_EXECUTED and INVALID_EVALUATION,
  is kept in the result files and in `failures.jsonl`. Nothing is dropped from a denominator.
- Scoring uses only the sealed references and the evaluator-side oracles. The target never sees a reference,
  a category name or a sentinel; the leakage guard refuses any request that would carry one.
- `verify-manifest <run>` recomputes every file digest and every `resultDigest`. `report <run>` regenerates the
  Markdown summary from the result files, so a report that disagrees with the results is detectable.

## 9. Reproduction on a second machine

Reproduction inside the D02 cloud workspace (Python 3.12 and 3.13, identical `resultDigest` values) is **not**
independent-machine reproduction. To establish it:

1. On a separate machine, clone the repository at the recorded commit and verify the source-tree digest
   reported in `manifest.json`.
2. Install from `requirements.lock` with `--require-hashes --only-binary :all:`.
3. Run `run-all` with the same public development seed and compare every `resultDigest` with the published run.
   Timings and resource samples are excluded from the digest and are expected to differ.

## 10. What the developer provides and what the evaluator establishes

| Developer provides | Evaluator establishes independently |
|---|---|
| The frozen candidate artefact and its documented configuration | The candidate digest, computed by the evaluator |
| An adapter mapping onto an *approved* interface | That the adapter sends only public inputs (leakage guard) |
| Access to sandbox or genuine dependencies, when authorized | The private seed, the generated inputs and the sealed references |
| Declared limitations and open decisions | Execution, scoring, denominators and outcome classification |
| Nothing else; the developer never sees the seed or the references before opening | The controlled opening, the published ledger and the replay check |
