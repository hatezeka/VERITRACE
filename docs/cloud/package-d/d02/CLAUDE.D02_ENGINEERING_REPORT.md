# CLAUDE.D02 Engineering Report — Independent Black-box Evaluation Framework and Unknown-Input Validation

**D02 status: NOT_VERIFIED.** The prototype harness is implemented and was verified at runtime against controlled synthetic targets. No formal black-box scenario has been executed against the integrated product: all eighteen formal statuses are **BLOCKED**. This is **not** an independent evaluation, a jury evaluation, P38 completion or release-gate completion.

- Branch: `claude/kind-franklin-cn3oby` (environment-mandated; the preferred `research/veritrace-black-box` was not used). HEAD = baseline `28968c9e35f5a7b7231825e94e3bf8bea0950558`. Nothing committed or pushed.
- Writable scope used: `prototypes/validation/black-box/` and `docs/cloud/package-d/d02/` only.

## 1. Design, implementation and verified runtime behaviour

| Layer | What exists | Verified how |
|---|---|---|
| **Design** | Protocol, adapter contract, unknown-input generation, holdout protocol, evaluator guide, threats, handoff (this directory). | Review against directive sections 10–37 and canonical catalogues. |
| **Implementation** | `veritrace_d02` package: generators, sealed references, leakage guard, subprocess worker with limits, 18 scenario modules with oracles, 18 correct fixture targets, 106 deliberate-fault targets, holdout ledger, evidence writer and manifest verifier, CLI. | Automated tests, mutation testing, clean installation. |
| **Verified runtime** | Runs on Python 3.12.3 and 3.13 in this cloud workspace against **controlled synthetic targets** and read-only Package C reference engines. | Run-all evidence with manifests; replay; identical `resultDigest` across interpreters. |
| **Not verified** | Any VERITRACE product behaviour; genuine Registry, blockchain or BCBCTI behaviour; any model, NLP or LLM quality; independent-machine reproduction; an independent evaluator; a real holdout. | — |

## 2. Results (controlled synthetic harness only)

See `D02_RESULTS.json` for every section 40 field and `D02_NEGATIVE_CONTROL_RESULTS.json` / `D02_SCENARIO_COVERAGE_MATRIX.json` for per-scenario detail. Summary figures are given in section 2 of `D02_RESULTS.json`; the headline numbers are repeated in the final result of the session.

## 3. Defects found and fixed during D02 (evaluator side)

1. **JCS oracle boundary (found by Hypothesis).** rfc8785 raised on 2^53; the oracle now bounds at ±(2^53−1), classifies outside values as OD_JCS_1 and never raises.
2. **Leakage guard gap.** Composite keys such as `Hidden_Answer` passed. Added stem matching (`FORBIDDEN_STEMS`).
3. **Evidence writer mislabelling.** Target kinds were compared with short names, mislabelling negative-control failures. Fixed to the enum values.
4. **BB-14 generator flakiness.** A random malicious enrichment opinion let `EnrichmentOutageEscalates` survive. Enrichment cases are now pinned.
5. **BB-16 reference defect** surfaced correctly as INVALID_EVALUATION (missing `instanceId`) and was fixed.
6. **BB-18 fault exhausted the address space** (64 threads → TARGET_UNAVAILABLE); reduced to 16 threads so the fault is detected as a behavioural FAIL.
7. **Mutation round 1: 10 of 30 evaluator mutants survived** (masked checks). Each was killed by isolating a negative control or adding a known answer (see `runs/d02-evidence/mutation-round1.json`). Round 2: 30/30 killed. Round 3 (34 mutants, including the new bound, halting and evaluator-binding checks) killed 34/34 (`mutation-round3.json`).
8. **Gaps found on re-reading the directive and closed:** section 33 scenario-duration and case-inventory bounds; section 32 per-case duration and per-step exit status; section 30 evaluator identity bound in the holdout ledger; section 34 explicit multi-step halting and invalid-input tests; section 36 guide topics; section 37 per-scenario requirement view; section 28 shared-code statement (threat T15); section 24 B02/B03 limitations cited in BB-15.

## 4. Published reference qualification and historical evidence

Packages A, B01, B02, B03 (verified), B03.01, C and D01 were qualified structurally (present, descending from the baseline, no changes outside their owned paths, equal to the locally fetched remote-tracking tips). Findings are preserved with `rerunHere: false`; no historical holdout was reopened, B03-EVAL-2 was not rerun and B03-EVAL-3 was not accessed.

**Observation at the end of D02:** a read-only `git ls-remote` shows `research/veritrace-llm` now at `8f69be1a5da6…`, ahead of the qualified B03.01 commit `caf6a234d919…`. That commit was **not fetched or inspected**, because it may contain B03 evaluation material outside D02's authorization. BB-15 historical references remain pinned to `caf6a234d919`. Requalification is required before relying on the later commit.

**Publication addendum (CLAUDE.D02.PUBLICATION).** `8f69be1a5da6fe73ef46114d6f62912f1ac5cae9` was then fetched as Git metadata only. It is a direct child of `caf6a234d919…`, descends from the baseline, and changes only `docs/cloud/package-b/b03/` and `prototypes/artificial-intelligence/b03-llm-rag/` (including `data/eval3/e3dev`). Its content was not opened, so its corrective effect is unassessed. BB-15 historical findings stay pinned to `caf6a234d919`. The hard-coded notes saying no later correction exists (`qualification.py`, BB-15 `HISTORICAL`) are now stale. They were left unchanged so that the published source matches the recorded `sourceTreeSha256`, and are a follow-up item.

## 5. Threats and limitations

See `D02_THREATS_TO_VALIDITY.md` (T01–T18). The most important are:
- same-author fixtures and rule-restatement oracles;
- fixture contracts that are not product contracts;
- subprocess limits that are not a hostile-code sandbox;
- test doubles in place of genuine services;
- shared Ed25519 code between oracle and target;
- reproduction confined to one workspace.

## 6. Open design decisions (not decided by D02)

OD-JCS-1, OD-ED-1, OD-MERKLE-1, PKG-0016, PKG-0013, PD-04 (signature envelope and key management), PD-06/PD-07 (model approval and hosting), PD-08 (grace policy), OD-G-1 and OD-G-6 (provenance-graph endpoint types and support precedence, Package C02), OD-CHAIN-1 (chain formula binding, Package C01). IR-01..IR-52 remain proposed. IF-28..IF-32, including IF-31, remain logical contracts without approved wire schemas.

## 7. Next required action

1. Independent review of this harness by a party other than its author, followed by separate publication authorization.
2. Satisfy the P38 prerequisites (P35, P36, P37 are PLANNED), Codex review of IR-01..IR-52, and approval of wire schemas for the interfaces each scenario exercises.
3. Product adapters onto approved interfaces, genuine or sandbox Registry/blockchain/BCBCTI services with authorization, and an OS-level sandbox for product execution.
4. An independent evaluator then freezes the candidate, generates private inputs, runs the holdout and reproduces it on a second machine.

D03 and Package E were not begun.
