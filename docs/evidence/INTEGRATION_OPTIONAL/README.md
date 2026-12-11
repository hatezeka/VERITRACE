# INTEGRATION_OPTIONAL: VS Code regression of the `cloud/optional-completion` merge

Third run set (`IO3_*`): the regression of the v3 candidate, see [IO3](#io3-the-v3-candidate-a186498) below.

This folder holds the VS Code re-verification of the local integration merge of `cloud/optional-completion`. It
covers the TAR Profiles, the public-testnet path and the BCBCTI product submission. It records both candidates,
every attempt, both failures and their causes, and a comparison with the Cloud evidence in
[`../CLOUD_OPTIONAL/REGRESSION/README.md`](../CLOUD_OPTIONAL/REGRESSION/README.md).

**Everything here is a TEST DOUBLE run.** Every fixture record has `genuineOperations: 0` and
`externalOperations: 0`. No genuine Registry, BCBCTI or testnet write was made, and none was authorized.

The submission tag `veritrace-challenge3-submission` (`eb7d752` → `c4bc920`) is untouched.
`COMPETITION_GENUINE/` and the WP8 marker are untouched. Nothing in this folder was pushed when it was recorded.

## Candidates

| Run set | Candidate | Contents | `product/` tree |
|---|---|---|---|
| `IO_*` | `39ca3b9` | Merge of `f5c937a` into `b9af6b6`. `b9af6b6` was the merge of `a77f8b7` into integration `67fefad`. | `7c79e21` |
| `IO2_*` | `034f742` | Merge of `bec436d` (the route-table fix) into `39ca3b9`. Its tree is identical to `bec436d`. | `d05f4a4` |
| `IO3_*` | `a186498` | Merges of `a095912` (`cloud/optional-completion`) and `3da9309` (`cloud/video-kit`) into integration `8aa70ab`. | `4d2a7ba` |

The backend is the same in both candidates and in the Cloud candidate `d262ee8`:

| Tree | Hash |
|---|---|
| `product/src` | `e6f9c981` |
| `product/tests` | `a6afcf66` |
| `product/lab` | `3151010b` |

Only `product/frontend` differs:

| Candidate | `product/frontend` |
|---|---|
| `d262ee8` | `765b3c94` |
| `39ca3b9` | `79292025` (manifest pins from `f5c937a`) |
| `034f742` | `3beefabd` (route table from `bec436d`) |

## How the runs were made

**Fixture suites.** These ran through `harness/vscode_run.py` (`2f3d0df7`) in the private WSL fixture distribution
`VERITRACE-MEC06-TEST`, using Python 3.12.3 and PostgreSQL 16.16.
- Each run is inside `unshare --net --pid --mount` on a tmpfs, loopback only.
- The product is exported from the named commit with `git archive`.
- The previous harness version is `../VSCODE/HARNESS/vscode_run.py` (`22b5ee09`).

This work added three suites:

| Suite | What runs |
|---|---|
| `e2e-tar-profile` | `lab-up.sh fresh --double`, then `scripts/e2e_workflow.py --registry-control … --tar-profile`. |
| `bcbcti` | `lab/bcbcti_double.py` on `127.0.0.1:18081`, then `lab-up.sh fresh --double` with the runbook's `bcbcti.env`. `scripts/bcbcti_submission_run.py` runs against the double, then the gateway e2e runs in the same lab. |
| `testnet-helper` | The offline tests in `infrastructure/compellio/testnet/test_registry_testnet.py`, staged from the candidate commit with digests. They make no network access. |

The `bcbcti.env` used in the `bcbcti` suite sets:
- `VERITRACE_BCBCTI_UPSTREAM_KIND=TEST_DOUBLE`
- `VERITRACE_BCBCTI_WRITE_AUTHORIZATION=TEST DOUBLE run (VS Code fixture, 2026-12-11); no genuine write`

**Frontend gates.** These ran on the Windows host through `../VSCODE/HARNESS/frontend_run.sh`, which is unchanged
(raw `65871dd0`). Versions: Node v24.22.1, npm 11.19.1, Chrome 159.0.8154.59. The gates are:
- ESLint with Codex's pinned configuration (`0de8feb6`, ESLint v10.16.0);
- `npm run build`;
- Vitest;
- Playwright, with the incidents configuration and the standard configuration.

**Run order.** `harness/chain6_optional.sh` gives the sequential run order. Its first version, used for `IO_*`, is
`harness/history/chain6_optional.r1.sh`. The current version adds a label prefix, so the `IO2_*` run could not
overwrite the `IO_*` records.

## Results

| Check | `IO_*` on `39ca3b9` | `IO2_*` on `034f742` | Cloud `d262ee8` |
|---|---|---|---|
| Testnet Registry helper (offline) | 6/6 | 6/6 | 6/6 |
| BCBCTI submission run (BCBCTI double) | 10 steps, 0 failures | 10 steps, 0 failures | 10/0 |
| Gateway e2e in the same lab | 42/0 | 42/0 | 42/0 |
| e2e `--tar-profile` | 46 steps, 0 failures | 46 steps, 0 failures | 46/0 |
| e2e `lab-up.sh fresh --double` | 42 steps, 0 failures | 42 steps, 0 failures | 42/0 |
| Backend, plain vault | 717/717 | 717/717 | 717 passed |
| Backend, `VT_TEST_VAULT_ENCRYPTION=1` | 717/717 | 717/717 | 717 passed |
| F04 v1.0 (`8dd8114`), plain and encrypted | 42/44 each | 42/44 each | 42/44 |
| F04 v1.1 (`3f9c1ce`), plain and encrypted | 44/44 each | 44/44 each | 44/44 |
| ESLint, 208 tracked files | 0 errors, 0 warnings | 0/0 (both attempts) | not run |
| Build | exit 0 | exit 0 (both attempts) | not run |
| Vitest | **661/663, 2 failed** | 663/663 (both attempts) | not run |
| Playwright incidents | 4 passed | 4 passed (both attempts) | not run |
| Playwright standard | 461 passed, 279 skipped, 0 failed | **attempt 1: 460 passed, 1 failed**; attempt 2: 461 passed, 279 skipped, 0 failed | not run |

Notes on the results:
- **BCBCTI submission.** In both run sets it ends in state `MANIFEST_PENDING`, with `upstream_kind: TEST_DOUBLE`.
  It made `external_writes: 1`, a write to the loopback double that is labelled "no genuine write". It targets
  collection `1e9a75e0-…`. Steps B01–B10 are in the record.
- **TAR profile steps.** The four steps beyond the default 42 are:
  - 5c: TAR profile registration requested;
  - 5d: TAR profile anchored (TEST DOUBLE);
  - 7a: manifest TAR points to its profile;
  - 10d: the independent verifier checks the profile reference.
- **F04 v1.0 failures.** In every v1.0 run the two failures are
  `test_f04_api_auth::test_throttle_state_is_bounded_and_expires` and
  `test_f04_api_auth::test_throttle_inflight_counts_against_limit`. Both fail with
  `ImportError: cannot import name '_Throttle' from 'veritrace.identity'`. The v1.0 tests import a private helper
  that the product no longer exports, and v1.1 removes that import. This is the known result, the same as on the
  tag.
- **Deselection.** Nothing was deselected in any fixture run.

## Failures and their causes

### 1. `IO_FRONTEND`: Vitest 661/663 on `39ca3b9`. A product defect, fixed upstream.

Both failures are in `product/frontend/src/live/domain/inventory.test.ts`, under "route table matches the core API
and its custody-summary extension":

```
backend route counts match the selected backend source
AssertionError: expected 23 to be 22   (inventory.test.ts:73)
every backend route (MEC04.02 and MEC05) is bound by the frontend; none silently ignored
AssertionError: expected 'POST /api/v1/registry/profiles/{name}…' to be 'POST /api/v1/registry/profiles/{name}…'   (inventory.test.ts:84)
```

**Cause.** `ce8298d` added `POST /api/v1/registry/profiles/{name}` to `api.py`, and `40b282a` added five BCBCTI
submission routes to `api_bcbcti.py`. Neither commit bound them in `product/frontend/src/live/api/endpoints.ts`.
The Cloud regression ran no frontend gate, so this was not caught there.

**Fix.** The fix is `bec436d` on `cloud/optional-completion`; see
[`../CLOUD_OPTIONAL/FRONTEND_ROUTE_GUARD/`](../CLOUD_OPTIONAL/FRONTEND_ROUTE_GUARD/README.md).
- It binds all six routes, each with the operation its handler checks.
- It sets `ROUTE_SOURCES` to `api.py` 23 and `api_bcbcti.py` 8.
- It adds `bcbcti_submission.py` to the test's permission sources.
- No check was removed or relaxed.

VS Code checked each binding against the backend `Route(...)` lines and the `authz.require` / `permissions.require`
calls before merging. The `IO2_*` Vitest runs pass 663/663, including all seven route-table checks.

### 2. `IO2_FRONTEND`: Playwright standard, 1 failure on `034f742`. A host resource error, not reproduced.

```
a02-responsive.spec.ts:14 > A02 no page-level horizontal overflow: #/chain-of-custody/EV-SYN-000901?v=1   [project: mobile]
Error: expect(received).toEqual(expected) // deep equality
- Array []
+ Array [
+   "Failed to load resource: net::ERR_NO_BUFFER_SPACE",
+ ]
    at e2e\a02-responsive.spec.ts:20:20
```

The overflow and heading assertions passed. The test failed on its final check, which requires an empty browser
console.

**Cause.** `net::ERR_NO_BUFFER_SPACE` means Windows ran out of socket buffer space (`WSAENOBUFS`) on the connection
to the local dev server. The page was in mock mode: the snapshot shows "MOCK MODE — synthetic data only. Not
connected to any backend or integration." In mock mode the page calls no product route, so `bec436d`'s route-table
change cannot reach it. The same test passed on all three projects in `IO_FRONTEND` and again in
`IO2_FRONTEND_R2`.

The failure-context file Playwright wrote is kept in `IO2_FRONTEND_playwright-test-results/`, with host paths
replaced.

**Rerun.** The owner authorized one rerun of the frontend gates on the same commit, as `IO2_FRONTEND_R2`, keeping
the failed record. No browser or Node process from these runs was still running before the rerun. The failed
`IO2_FRONTEND` directory was hash-checked unchanged afterwards.

`IO2_FRONTEND_R2` passed every gate, and the `a02-responsive` overflow test for that page passed on desktop,
tablet and mobile. The authorized fallback, rerunning only that spec on mobile with `--workers=1` as
`IO2_FRONTEND_R3`, was therefore not needed and was not run. No test was changed.

## IO3: the v3 candidate `a186498`

`a186498` is the local integration head after two `--no-ff` merges into `8aa70ab`:
- `f84e13c` merges `a095912` (`cloud/optional-completion`): the record network label, the report figure and the
  widened rehearsal guard in `product/scripts/genuine_run_record.py`, with three new tests;
- `a186498` merges `3da9309` (`cloud/video-kit`, commits `4082910` and `3da9309`): the presenter
  `product/scripts/video_demo.py` with six tests, `docs/competition/video/**` and `../CLOUD_OPTIONAL/VIDEO_KIT/`.

Neither merge had a conflict. Against `034f742` (`IO2_*`), `product/` differs in four files only:
`scripts/genuine_run_record.py`, `scripts/video_demo.py`, `tests/test_genuine_run_record.py` and
`tests/test_video_demo.py`. `product/src`, `product/lab` and `product/frontend` are unchanged, so the frontend
gates were not rerun.

The runs used the same harness (`harness/vscode_run.py`, `2f3d0df7`) and fixture as `IO2_*`, in the order of
`harness/chain7_io3.sh`.

| Check | Expected | `IO3_*` on `a186498` |
|---|---|---|
| Backend, plain vault (`IO3_BACKEND_DEFAULT`) | 729/729 (723 + 6 presenter tests) | 729/729 |
| Backend, `VT_TEST_VAULT_ENCRYPTION=1` (`IO3_BACKEND_ENCRYPTED`) | 729/729 | 729/729 |
| e2e `lab-up.sh fresh --double` (`IO3_E2E_BUNDLED_DOUBLE`) | 42/0 | 42 steps, 0 failures |

The backend count rises from 717 (`IO2_*`) by 6 record tests (`a095912`; 723) and 6 presenter tests
(`3da9309`; 729). Nothing was deselected. All three records have `genuineOperations: 0` and
`externalOperations: 0`.

## Differences from the Cloud evidence (`../CLOUD_OPTIONAL/REGRESSION/README.md`)

1. **Candidate.**
   - Cloud ran `d262ee8` (`product/` `ba39980`). This folder covers the integration merges `39ca3b9` and `034f742`.
   - The backend, tests and lab trees are identical, so the backend results are directly comparable.
   - The frontend differs by `f5c937a` (manifest pins) and `bec436d` (route table).
2. **Frontend gates.** Cloud ran none, because `node_modules` is absent and network installs are off there. VS Code
   ran all of them. That found a defect Cloud's evidence could not show (failure 1). It was fixed by `bec436d` and
   verified here (Vitest 663/663).
3. **Host-side Playwright failure.** One host resource failure occurred (failure 2) and did not reproduce on
   rerun. Cloud has no counterpart.
4. **Counts.** Every count that both sides ran is identical:
   - backend 717/717 in both profiles;
   - F04 v1.0 42/44 (same two failures) and v1.1 44/44;
   - e2e 42/0 and `--tar-profile` 46/0;
   - BCBCTI 10/0 plus 42/0, with state `MANIFEST_PENDING`;
   - testnet helper 6/6.
5. **F04 profiles.** VS Code ran F04 in both vault profiles. Cloud lists one F04 result per version.
6. **Not re-run here.** These Cloud items were outside the requested scope and stand only on Cloud's evidence:
   - the F05 integrated run: 1,457 cases (1,442 PASS, 14 BLOCKED, 1 NOT_VERIFIED), and its harness crash on
     `performance.json`;
   - the e2e on simulated Shadownet (chain 127823): 42/0 and 46/0;
   - the before-fix run on `40b282a`;
   - the audit-chain check Cloud reports for the BCBCTI lab. The VS Code record contains the BCBCTI steps and
     summary, but no separate audit-chain verification.
7. **Environment.** Cloud ran in its own workspace. VS Code ran in the network-isolated WSL fixture (backend, e2e,
   F04, BCBCTI and testnet helper) and on the Windows host (frontend).

## Files

| Path | Content |
|---|---|
| `IO_*.json`, `IO2_*.json`, `IO3_*.json` | Fixture records, copied byte-for-byte. Each names its candidate, product tree, inputs and harness digests, and holds every case result. |
| `IO_FRONTEND/`, `IO2_FRONTEND/`, `IO2_FRONTEND_R2/` | Frontend gate outputs: `environment.txt`, `steps.txt`, the ESLint, Vitest and Playwright JSON reports, `build.log`, and `frontend-summary.json`. Host home prefix replaced; see each `SANITIZATION.json`. |
| `IO2_FRONTEND_playwright-test-results/` | Playwright's `error-context.md` and `.last-run.json` (saved as `last-run.json`) for the failed `IO2_FRONTEND` test |
| `harness/vscode_run.py` | Fixture harness, `2f3d0df7` (the previous version is `../VSCODE/HARNESS/vscode_run.py`, `22b5ee09`) |
| `harness/publish_evidence.py` | Publisher, `6f0fc472`. It adds `--out-rel` to `6d5bb116` (`../VSCODE/HARNESS/publish_evidence.py`), which the records list in `harnessDigests`. |
| `harness/chain6_optional.sh`, `harness/history/chain6_optional.r1.sh`, `harness/chain7_io3.sh` | Run lists, with the host home prefix replaced; see `harness/SANITIZATION.json` |
| `SUMMARY.json` | Per-record summary derived from the records |
| `SHA256SUMS` | SHA-256 of every file in this folder |
