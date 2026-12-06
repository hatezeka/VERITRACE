# CLAUDE.D03 engineering report

**Security validation, performance engineering, reliability, recovery and release-gate assessment (P35 and P37 preparation)**

| Item | Value |
|---|---|
| Status | Framework validated, ready for engineering review. **Formal P35, P37, SC-01..SC-20 and GATE-01..07 are not complete.** |
| Branch | `claude/peaceful-ptolemy-gzlkhz`. The cloud environment mandates this session branch. The preferred `research/veritrace-security-validation` was not created. |
| Baseline | `28968c9e35f5a7b7231825e94e3bf8bea0950558`. HEAD equals the baseline, and the baseline is an ancestor of HEAD. |
| Changed paths | `prototypes/validation/security-performance/` and `docs/cloud/package-d/d03/`, both untracked. **Nothing has been committed or pushed.** |
| Evidence | `prototypes/validation/security-performance/runs/d03-evidence/`: three runs, the mutation record, the coverage record and two clean-install records. |
| Acceptance | **44 PASS, 2 PARTIAL** (D03-09, D03-41), 0 FAIL, 0 BLOCKED, 0 NOT_VERIFIED. See `D03_RESULTS.json`. |

A D03 harness PASS means the following:

1. A controlled synthetic target behaved as an independent oracle expected.
2. The oracle passed its own known-answer checks.
3. Every deliberately faulty variant was detected.

It is **not** a production security-control PASS. No integrated VERITRACE product exists yet; P34 has not been reached.

## 1. What was built

The framework is an executable Python package, `veritrace_d03`. It has no production backend and does not compete with one.

**Canonical inputs.** 11 canonical sources are SHA-256-pinned in `configs/source-pins.json`. The framework refuses to map any source whose digest differs from its pin. The 20 control definitions are read from `SECURITY_CONTROL_CATALOG.json`.

**Per-control harness.** Each control has a harness (`controls/scNN.py`) containing:
- cases;
- an independent oracle that lives in the evaluator, never in the target;
- oracle self-checks against hand-calculated or published known answers (RFC 8032 test 1, FIPS-197 C.3, the 350-grant matrix);
- extra checks;
- faulty variants;
- formal prerequisites;
- a future-adapter status.

**Targets.** Targets in `targets/*.py` carry the label `D03_CONTROLLED_SYNTHETIC_FIXTURE_NOT_PRODUCT_BEHAVIOUR`. A test enforces that targets import no evaluator code.

**Bounded execution.** Every variant runs in a separate subprocess with these limits:
- RLIMIT_AS 1024 MiB;
- CPU 30 s;
- wall clock 60 s, enforced with a process-group SIGKILL;
- FSIZE 64 MiB;
- NOFILE 256;
- no core dumps;
- output and input capped at 32 MiB;
- a scrubbed environment and `python -I`;
- a cooperative network guard. Only SC-01 is allowed loopback.

These are resource bounds, not a hostile-code sandbox.

**Execution statuses.** COMPLETED, TIMEOUT, RESOURCE_LIMIT, CRASHED, OUTPUT_LIMIT and PROTOCOL_ERROR. A faulty variant that does not complete is reported as **ERROR**, never DETECTED.

**Evidence classes.** Every result carries one of seven classes:
- FRAMEWORK_SELF_TEST;
- CONTROLLED_SYNTHETIC_TARGET;
- LOCAL_REFERENCE_COMPUTATION;
- HISTORICAL_PUBLISHED_EVIDENCE;
- GENUINE_INTEGRATED_PRODUCT;
- INDEPENDENT_EVALUATOR;
- BLOCKED_OR_UNEXECUTED.

Only the GENUINE_INTEGRATED_PRODUCT and INDEPENDENT_EVALUATOR classes are eligible for formal gate items.

**Other components:**
- the benchmark runner;
- the recovery fixture;
- the backup fixture;
- the release-gate checker;
- dependency, secrets, container, RLS and regression assessors;
- the manifest, report, CLI and schema validator;
- 132 tests;
- the mutation and clean-install tools.

See the README for commands.

## 2. Results

### Security controls

All results below are from `runs/d03-evidence/py3.12`, which is identical in deterministic outcome to the other two runs.

| Control | Harness | Reference cases | Faulty detected | Formal |
|---|---|---|---|---|
| SC-01 TLS (loopback test PKI) | PASS | 7/7 | 3/3 | BLOCKED |
| SC-02 Authentication | PASS | 17/17 | 6/6 | BLOCKED |
| SC-03 RBAC (full canonical matrix) | PASS | 2 batch cases (complete actor×capability×operation product plus invalid roles) | 4/4 | BLOCKED |
| SC-04 Tenancy (canaries) | PASS | 11/11 | 6/6 | BLOCKED |
| SC-05 RLS (static DDL and evidence-claim assessment) | PASS | 1 policy case plus claim checks | 6/6 | BLOCKED (no PostgreSQL) |
| SC-06 Encryption | PASS | 9/9 | 6/6 | BLOCKED |
| SC-07 Key management | PASS | 11/11 | 4/4 | BLOCKED |
| SC-08 Secrets | PASS | 4/4 | 4/4 | BLOCKED |
| SC-09 Input validation | PASS | 31/31 | 7/7 | BLOCKED |
| SC-10 Rate limiting (fixture thresholds) | PASS | 8/8 | 4/4 | BLOCKED |
| SC-11 Audit | PASS | 14/14 | 5/5 | BLOCKED |
| SC-12 Replay | PASS | 10/10 | 5/5 | BLOCKED |
| SC-13 Dependencies | PASS | 6/6 | 5/5 | BLOCKED |
| SC-14 Containers (static) | PASS | 1 reference plus 9 unsafe configurations | 9/9 | BLOCKED |
| SC-15 AI grounding (no inference) | PASS | 15/15 | 9/9 | BLOCKED |
| SC-16 Backup and restore | PASS | 9/9 | 5/5 | BLOCKED |
| SC-17 Key rotation | PASS | 8/8 | 5/5 | BLOCKED |
| SC-18 Retention (fixture periods) | PASS | 9/9 | 6/6 | BLOCKED |
| SC-19 Separation of duties | PASS | 6/6 | 5/5 | BLOCKED |
| SC-20 Regression | PASS | 5/5 | 4/4 | BLOCKED |
| **Total** | **20/20** | **184 cases** | **108/108** | **20 BLOCKED** |

### Performance, recovery and gates

**Performance.** Eight bounded local reference benchmarks were run: SHA-256, Ed25519 verification, RFC 9162 Merkle proofs, JCS canonicalization, manifest processing, audit-chain verification, and failure/timeout accounting. Each ran 3 times with 5 repetitions per run. Full numbers are in `D03_PERFORMANCE_RESULTS.json`.

The fault-injection run counted 385 attempted, 300 succeeded, 55 failed and 30 timed out. These match the hand calculation exactly.

**Resource limits.** All 6 probes produced the expected classification.

**Recovery.** The recovery harness passed (`D03_RECOVERY_RESULTS.json`):
- In 5 scenarios, all invariants I1–I6 hold after SIGKILL, restart and reconciliation.
- The 3 faulty recovery variants were all DETECTED.
- The recovered state was backed up and restored into a separate location with an identical logical dump.

**Release gates.**
- The checker was validated against 7 synthetic inventories (`D03_RELEASE_GATE_EVIDENCE_MATRIX.json`).
- The actual repository assessment is **BLOCKED for all 7 gates**, even when every D03 harness PASS is offered as evidence. Harness evidence is NOT_ELIGIBLE for formal gate items.
- The canonical status of all 7 gates is NOT_PASSED.

### Tests and coverage

**Tests.** 132 tests (pytest plus hypothesis) pass on CPython 3.12.3 and on 3.13.18. Both ran from fresh virtual environments with hash-verified installs and a clean `pip check`.

**Coverage.** Statements 93.91% (2,823/3,006); branches 87.74% (730/832). The scope is the evaluator package; targets are excluded by configuration.

**Mutation.** The final round killed 36/36 mutants. Round 1 had 33 mutants: 29 killed, 3 survived and 1 was an invalid pattern. Their dispositions are in §4.

### Reproducibility

The three runs are py3.12, py3.13 and py3.12-rerun, executed sequentially. All three share the same `deterministicOutputsDigest`, `943ce2b7516886d02c10ef2cbd885b61c54ddb3a796538b5ab403347ee19a090`, and every manifest verifies.

Only `performance.json`, `report.md` and the salted-fingerprint repository scan differ between runs. These are declared non-deterministic in the manifest.

This is same-workspace reproduction, not independent-machine reproduction.

### Published reference qualification

7/7 published references were qualified by:
- commit object presence;
- baseline ancestry;
- remote branch head match;
- publication-record SHA-256.

The references are C, B01, B02, B03, A, D01 and D02. Their published figures are restated with caveats in §5. They are separate inventories, were not re-executed, and are not summed.

## 3. Dependency findings (summary)

The full report is `D03_DEPENDENCY_SECURITY_REPORT.md`. Coverage is 12 locks and 282 package identities.

**PyPI JSON route.**
- Checked: 85 identities.
- Not checked: 197 npm identities, which the route does not support; npm audit evidence from Package A is preserved.
- Positive controls:
  - live: cryptography 3.3.1 returned 22 advisories (the package was queried, not installed);
  - offline: the synthetic advisory was matched.

**OSV** was unreachable (egress proxy 403).

**Not assessed:**
- the bundled OpenSSL 4.1.1 inside the cryptography 51.0.1 wheel;
- the llama.cpp copy vendored by B03.

**New finding.** `diskcache==5.6.3` in the B03 runtime lock (`8f69be1a`, `runtime-llm.lock`) is affected by **CVE-2025-69872** (GHSA-w8v5-vhqr-4h9v, PYSEC-2026-2447). These are one vulnerability under three identifiers. The issue is pickle deserialization from a cache directory that an attacker can write to. No fixed version is listed. The finding is absent from B03's published audit record. B03 is read-only to D03, so it is **escalated, not remediated**.

## 4. Defects found during engineering, and their dispositions

**Harness and fixture defects.** None of these fixes weakened an assertion.
- **SC-04:** a canary false positive on tenant B's own read. The scan is now limited to responses addressed to org-alpha.
- **SC-09 and SC-10:** fixtures were missing, so the reference crashed. Fixture hooks were added.
- **SC-10 and SC-17:** state leaked between cases. State is now reset per case.
- **SC-09:** the deep-array case also violated the size limit, so it now isolates the depth limit only.
- **SC-14:** a false positive on `*_FILE=/run/secrets/…`. Fixed narrowly, with a self-check that literal secrets are still flagged.
- **SC-18:** a wrong hand calculation; the evaluation moved to day 35.
- **Bounded classifier:** a breach of RLIMIT_FSIZE was classified CRASHED, because Python ignores SIGXFSZ. It is now RESOURCE_LIMIT.
- **Gate generator:** a duplicated PHASE:P02 item. Identical duplicates are now tolerated, and differing duplicates are INVALID.

**Framework defect.** A faulty variant that crashed was counted as DETECTED. It is now ERROR.

**Initial survivors of the negative controls (all DETECTED after the fix):**
- **SC-06 `shared_key`:** added a key-separation case for a second tenant.
- **SC-08 `redact_password_only`:** added a random credential that does not look like a canary, plus a known-value leak check.
- **SC-16 `ignore_missing_files`:** added the audit log to backups, plus a restore-incomplete-audit case.

**Mutation round 1:**
- **BE-3** (timeouts counted as failures) survived because the test had equal failure and timeout counts. The test now uses distinct counts.
- **RG-2** (a later re-run erases an earlier failure) survived for lack of a FAIL-then-PASS case. The case was added.
- **OR-18** (retention `>=` changed to `>`) survived because there was no exact-boundary case. SC-18 gained `boundary-ages` and `delete-at-minimum`, and 3 boundary mutants were added.
- **FW-1** had an ambiguous pattern, which was disambiguated.

**Reproducibility defect.** The SC-06 outcome digest changed on every run, because the vault correctly uses random AES-GCM nonces. A `digest_view` hook now records the blob header and length; conformity is still judged on the full observation.

## 5. Preserved boundaries and published caveats

### Access boundaries

The following were not accessed:
- B03-EVAL-3 private seed, answers, target package, ledger or unpublished results;
- evaluation-data directories;
- holdouts;
- Docker;
- databases;
- the Registry, BCBCTI or the Windows lab;
- production credentials.

### Scope boundaries

- No real attacks were run and no external system was scanned.
- No load testing was done beyond the bounded local runs.
- No vulnerable software was installed.
- No secret values were printed.

### Preserved decisions

- PD-04 and OD-JCS-1 remain open.
- IR-01..IR-52 remain proposed.
- IF-28..IF-32 remain unapproved.
- IF-26 and IF-27 are canonical logical contracts whose wire schemas are not yet refined (P09/P10).

### Published caveats restated

- **C** reached 76/2 after publication (75/3 at review).
- **B03:** 23/7 is the B03.01 tally, and 47/47 mutants came from a pre-commit working-tree run.
- **A:** 960 executions = 499 Vitest + 461 Playwright.
- **D01:** 33/1 (32/2 at engineering).
- **D02:** 34/34 mutants is round 3.

## 6. Engineering review notes

1. **Hidden-oracle risk.** For most controls the oracle and the target were written by the same author in this session. The following mitigations narrow this risk but do not remove it; independent review remains necessary:
   - targets cannot import oracles;
   - oracles self-check against external known answers where they exist;
   - faulty variants are required to fail;
   - oracle mutants are killed.
2. **The fixture formats are D03-only:** D03-TOK-1, D03-BLOB-1, D03-REC-1, D03-AUDIT-1, D03-REPLAY-1 and D03-GG-1. They must not be read as product contracts.
3. **Repository secrets scan.** It produced 2,953 CANDIDATE_UNVERIFIED `HEX_256BIT_LITERAL` hits, all in `docs/` apart from one in `infrastructure/`. Most look like published SHA-256 digests. None were verified as secrets, and no other rule fired. The rule is noisy, and a digest-context allow-list would need approval.
4. **Lab compose files.** The static assessment of `infrastructure/compellio/*-lab/compose.yaml` reports:
   - development mode;
   - running as root or with no user set;
   - no resource limits;
   - binding on all interfaces;
   - secrets passed through environment variables;
   - and other findings.

   These are lab files, not a product deployment. They are reported, not changed.
5. **Scan of D03's own deliverables.** The D03 scanner was also run over D03's own deliverables (221 files). The 20 CANDIDATE_UNVERIFIED hits were all reviewed manually. Each one is a deliberately planted synthetic fixture value or template in the SC-08 and SC-14 harnesses, their targets, and tests, such as `${DB_PASSWORD}`, a fake PEM body, or `literal-value`. No real credential is present, and a scan for the user's personal data found none.
6. **Coverage.** In-process coverage does not instrument the bounded subprocesses. The worker and benchmark code is additionally exercised in-process by dedicated tests.

## 7. Next required action

1. The developer reviews this package and decides on publication. **Commit and push require separate authorization.**
2. Triage CVE-2025-69872 (diskcache) with the B03 owner.
3. Provide PostgreSQL for SC-05, together with approved P11 schema and role decisions.
4. Approve the advisory sources (OSV or equivalent).
5. Reach P34, the integrated product, and run the adapters in `D03_INTEGRATION_HANDOFF.md`. Formal SC and gate evidence then requires the GENUINE_INTEGRATED_PRODUCT or INDEPENDENT_EVALUATOR class.

Package E has not been started.
