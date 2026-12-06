# D02 Black-box Evaluation Protocol

**Package:** CLAUDE.D02 · **Status:** prototype protocol, executed against controlled synthetic targets only.
**Canonical inputs:** `docs/testing/BLACK_BOX_SCENARIO_CATALOG.json` (SHA-256 pinned in `catalog.PINS`), plus the
roadmap, security controls, state machines, interface and verifier specifications, all of which are also pinned.

> A harness PASS means the evaluation *machinery* works on fixtures. It is never a formal scenario PASS. All
> BB-01…BB-18 formal statuses remain **BLOCKED** until P38. P38 depends on P35, P36 and P37, plus a genuine product,
> genuine Registry and BCBCTI integrations, and an independent evaluator.

## 1. Roles and separation

| Role | Holds | Never holds |
|---|---|---|
| Evaluator (runner, oracles, scenarios, sealing, doubles) | Seed, references, oracle code, test doubles | Target source as an import dependency |
| Target (fixture, reference engine or future product) | Its own code, a per-case state directory and the public request | References, categories, seeds, other cases, oracle output |

The separation is enforced in five ways:

1. **Statically.** `tests/test_separation.py` parses every module with the AST. Targets may import only
   `common`, `jcs_impl`, `merkle_impl` and `bb04`. Evaluator modules never import `targets`.
2. **By process isolation.** Each target runs in its own `python -I` worker with:
   - a scrubbed environment and a temporary working directory;
   - `setsid` and rlimits (AS 1 GiB, CPU 120 s, FSIZE 32 MiB, NOFILE 64, CORE 0);
   - an in-process network refusal;
   - a 5 s per-request timeout and a 1 MiB response cap.
   BB-16 and BB-18 drive their own fixture processes with the same `_preexec` limits.
   Section 33 run bounds: request size 4 MiB; scenario duration `scenarioTimeoutS` (900 s default; later cases
   become NOT_EXECUTED with a reason); inventory `maxCasesPerScenario` (2000 default; a larger inventory is
   INVALID_EVALUATION, exit code 2); output size is bounded by the response cap times the number of steps.
   These are ordinary subprocess limits, not a hostile-code sandbox.
3. **By the leakage guard**, run on every outgoing request. It rejects:
   - non-contract top-level keys;
   - forbidden answer-bearing keys at any depth, either exactly (`expected`, `label`, `seed`, `salt`, …) or by
     stem (`expected*`, `*answer*`, `*oracle*`, `*hidden*`, `*holdout*`, …);
   - evaluator-private sentinels;
   - requests over 4 MiB.
4. **By sealing.** References live only in evaluator memory with a salted commitment (`SealedReferences`).
   `get()` raises until `open(executions_complete=True)`, which the runner calls only after every target has
   finished. The salt is published afterwards, so anyone can verify the commitment.
5. **Through opaque tokens.** Case tokens are HMAC values. Categories never appear in payloads (tested).

## 2. Execution pipeline (per scenario)

The pipeline is generate → guard → seal → oracle self-check → execute → reveal → score → metamorphic → classify → record.

1. **Generate** public cases and separate reference records from the seed (`d02-gen-1`).
2. **Guard** every request step before anything runs. A guard failure is a harness problem.
3. **Seal** the references. Record `referenceDigest`, `referenceCommitment` and `inputDigest`.
4. **Self-check the oracles.** Each scenario's oracles run known-answer and consistency checks. An empty or failing
   self-check is a harness problem.
5. **Execute** the controlled correct target, each deliberately faulty target, the published Package C reference
   engines (where comparable), and the four product targets. The product targets are the integrated deployment,
   the approved local API, the genuine Registry and genuine BCBCTI. They always report `TARGET_UNAVAILABLE`, execute
   0 cases, and keep their full inventory.
6. **Reveal** the references, then score every case of every target.
7. **Evaluate metamorphic relations** on the correct target's observations.
8. **Classify** the outcome. Harness PASS requires all of the following:
   - the self-check passes;
   - the correct target passes;
   - no fault survives;
   - at least one negative control exists;
   - no guard failure occurred;
   - every metamorphic relation holds.
   A partial replay (`--target` or `--case`) always yields NOT_VERIFIED.

## 3. Outcome vocabularies

**Directive outcomes**, used for targets, scenarios, harness and formal status: PASS, FAIL, PARTIAL, BLOCKED,
NOT_EXECUTED, NOT_VERIFIED, INVALID_EVALUATION, TARGET_UNAVAILABLE.

**Prototype-only case verdicts** (`vocab.CaseVerdict`), with the target classification each one produces:

| Case verdict | Target classification effect |
|---|---|
| CASE_PASS | counts toward PASS |
| CASE_FAIL, CASE_TIMEOUT, CASE_TARGET_ERROR, CASE_RESOURCE_LIMIT, CASE_UNSUPPORTED | target FAIL |
| CASE_EVALUATOR_ERROR | target INVALID_EVALUATION (an evaluator defect is never blamed on the target) |
| CASE_DIAGNOSTIC | unscored (unresolved contract, e.g. OD-JCS-1, OD-ED-1, PKG-0016, PKG-0013) |
| CASE_NOT_EXECUTED | target PARTIAL, or NOT_EXECUTED if nothing scored |

Other labels are prototype-only too. These include the evidence levels (HARNESS_SELF_TEST,
CONTROLLED_FIXTURE_VALIDATION, REFERENCE_IMPLEMENTATION_EXECUTION, …), the dispositions VERIFIED, FAILED_INVALID,
FAILED_UNTRUSTED and UNRESOLVED, and the BB-14 assessment names. They are listed in `vocab.PROTOTYPE_ONLY`.

## 4. Denominators

Every target carries the full case inventory. For each target:
- `scored + CASE_DIAGNOSTIC + CASE_NOT_EXECUTED = total`;
- `scored` equals the scenario's `scoredCases` (tested).

Fault detection is reported as `detected faults / total faults`, per scenario and overall. Reference-engine
agreement is reported as `agree / compared`, with non-comparable cases counted separately.

## 5. Evidence and reproducibility

Each run writes the following:
- `results/BB-xx.json`, schema `veritrace-d02-scenario-result/1`, with a `resultDigest` over reproducible fields only;
- per case: input, reference and output digests, verdict, reasons, execution duration and per-step exit statuses
  (duration and statuses are outside `resultDigest`);
- `summary.csv`;
- `failures.jsonl`, with a replay command per failing case;
- `report.md`;
- the self-test, qualification and pin records;
- `manifest.json`, holding the environment, git HEAD, source tree digest, lock digests and the SHA-256 of every file;
- `manifest.json.sha256`.

`verify-manifest` checks:
- the manifest's own digest and every listed file;
- that there are no unlisted files;
- that each result body reproduces its own `resultDigest`.

`replay` re-executes from the published seed. It compares either the full `resultDigest` or per-case verdicts and output digests.

## 6. Holdout protocol

A holdout goes through prepare → run → controlled opening (`holdout.py`, `veritrace_d02 holdout …`).

The protections are:
- The private seed must be 256 bits or more and must lie outside the repository.
- The ledger and results must also be outside the repository.
- Only the seed commitment is recorded before opening.
- The candidate digest is bound at preparation.
- The generator version is pinned.
- The evaluator identity (version and source-tree SHA-256) is bound at preparation; a changed evaluator is refused.
- A preparation allows a single run.
- Opening requires a completed run, an authorizing party and a decision reference.
- The ledger is append-only and hash-chained. Tampering blocks further use.

**D02 executed no real holdout.** Synthetic seeds in temporary directories exercise the protocol in tests only.

## 7. What is not claimed

- No formal BB scenario result, no P38 completion and no release-gate completion.
- No independent jury or evaluator evaluation.
- No genuine Registry, blockchain or BCBCTI behaviour. Test doubles are labelled as such.
- No ML/NLP/LLM quality: BB-13 and BB-15 targets are toy or extractive fixtures.
- No performance envelope: BB-18 latency is recorded, not judged.
- No security isolation from malicious executables (see the threats document).
