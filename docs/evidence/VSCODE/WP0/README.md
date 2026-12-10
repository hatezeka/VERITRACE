# WP0: Baseline of `integration/veritrace-total-remediation`

**Commit:** `89182dd264ca0de735746c98a05c89a930bd5db1` (product tree `cb3e857e5b84812fd27676d4dffe741d04f407ed`,
migration head `0017_nlp_job_admission.sql`). WP0 changes no product file. It only records the baseline that every
later work package is measured against.

**Result:** every result matches the expectation in the assignment. The work packages therefore proceed.

## Backend, F04 and README end-to-end

All runs are in the private synthetic fixture: PostgreSQL 16.16, Python 3.12.3, unshared network namespace,
loopback only, Registry labelled TEST DOUBLE, no genuine or external operation (`genuineOperations: 0`,
`externalOperations: 0` in each record).

| Record | Suite | Profile | Expected | Observed |
|---|---|---|---|---|
| `WP0_BACKEND_DEFAULT.json` | `product/tests` | default | 651/651 | **651/651 passed** |
| `WP0_BACKEND_ENCRYPTED.json` | `product/tests` | `VT_TEST_VAULT_ENCRYPTION=1` | 651/651 | **651/651 passed** |
| `WP0_F04_V10_UNMODIFIED.json` | F04 v1.0 (`8dd8114`, unmodified) | default | 42/44 | **42/44 passed** |
| `WP0_README_E2E_DOUBLE.json` | README end-to-end workflow | TEST DOUBLE | 42/42 | **42/42 passed** |

The two F04 v1.0 failures are the known ones:
`test_f04_api_auth::test_throttle_inflight_counts_against_limit` and
`test_f04_api_auth::test_throttle_state_is_bounded_and_expires`. Both fail with
`ImportError: cannot import name '_Throttle' from 'veritrace.identity'`. The product replaced the in-process
throttle with shared database login accounting, so the v1.0 tests import a symbol that no longer exists. The
owner approved F04 v1.1 for these two tests. WP3 reports v1.0 and v1.1 side by side. The CVE case
`test_f04_db_qualification::test_record_cve_2026_120154_exposure` passes in v1.0 on PostgreSQL 16.16. WP3
reports it separately.

## Frontend

Record: `WP0_FRONTEND_BASE/` (worktree of `89182dd`; Node v24.22.1, npm 11.19.1, Chrome 159.0.8154.59).

| Gate | Expected | Observed |
|---|---|---|
| ESLint (207 tracked files, eslint v10.16.0, config sha256 `0de8feb6…`) | pass | **0 errors, 0 warnings** |
| Production build | pass | **passed** |
| Vitest | 661 | **661/661 passed** |
| Playwright, incidents configuration | pass | **4 passed** |
| Playwright, standard configuration (desktop, tablet, mobile) | pass | **461 passed, 279 skipped, 0 unexpected, 0 flaky** |

The 279 skipped tests (93 per viewport) are opt-in or run-once by design: 267 screenshot captures need
`CAPTURE_SCREENSHOTS=1`, 4 performance measurements need `MEASURE_PERF=1`, and 8 keyboard-path and dialog checks run
once rather than in every viewport. The skip reasons are in `playwright-standard.json`.

The frontend outputs contain absolute host paths. In the published copy, the host home prefix is replaced by
`<HOST_HOME>` and nothing else changes. `WP0_FRONTEND_BASE/SANITIZATION.json` gives, per file, the raw digest, the
published digest and the number of replacements.

## Two harness corrections during WP0 (no product change)

1. **Staging gap.** The first default backend run reported 650/651. The failing test,
   `test_exp05_sensitivity::test_parameterizing_the_harness_leaves_the_pilot_preregistration_and_runs_unchanged`,
   reads `docs/research/EXP05_SYNTHETIC_PILOT/PREREGISTRATION.sha256` and `TRACES.jsonl`. The VS Code harness had
   not staged those two canonical inputs into the fixture (`FileNotFoundError`). The harness now stages them,
   and the rerun is 651/651. The first record is kept unchanged as
   `superseded/WP0_BACKEND_DEFAULT_HARNESS_STAGING_GAP.json`.
2. **Wrong worktree.** The first frontend run used the WP1 worktree instead of the base. Its result (Vitest
   660/661) comes from the WP1 backend sources read by the frontend drift guard. That record moved to WP1 evidence
   (`docs/evidence/VSCODE/WP1/`), where it is the before-state of the WP1 cursor fix. `WP0_FRONTEND_BASE/` is the
   rerun on the base itself.

## Integrity

`SHA256SUMS` covers every file in this directory except itself. `SUMMARY.json` is derived from the fixture records.
