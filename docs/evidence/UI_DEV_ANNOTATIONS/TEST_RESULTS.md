# Test results (before and after)

Before = `5ec45a2` (origin/integration/veritrace-total-remediation, unchanged). After = `64387dc` (code and test commit
on `ui/remove-dev-annotations`). Host: Windows 11, Node v24.22.1, npm 11.19.1, host Google Chrome. The full
environment of each gate run is in `frontend-gates/*/environment.txt`.

## Frontend gates

Command (from `product/frontend` of the worktree; the script is `tools/frontend_run.sh`):

```
bash frontend_run.sh <worktree> UI_DEV_ANNOTATIONS BEFORE_FRONTEND   # at 5ec45a2
bash frontend_run.sh <worktree> UI_DEV_ANNOTATIONS AFTER_FRONTEND    # at 64387dc
```

Steps: ESLint on every tracked `.js/.mjs/.ts/.tsx` file with the pinned external configuration, `npm run build`,
`npx vitest run --maxWorkers=2`, `npx playwright test -c playwright.incidents.config.ts`,
`npx playwright test` (standard configuration). Raw reports are in `frontend-gates/before/` and
`frontend-gates/after/`.

| Gate | Before (exit) | After (exit) |
|---|---|---|
| ESLint | 208 files, 0 errors, 0 warnings (0) | 212 files, 0 errors, 0 warnings (0). The 4 new files are included. |
| Build (`tsc -b` + Vite) | success (0) | success (0) |
| Vitest | 663 / 663 passed (0) | 668 / 668 passed (0). 663 existing tests + 5 new. |
| Playwright incidents | 4 passed, 0 failed (0) | 4 passed, 0 failed (0) |
| Playwright standard | 461 passed, 0 failed, 279 skipped (0) | 461 passed, 0 failed, 279 skipped (0) |

The standard and incidents configurations run the fixture console (`fixture.html`), which this task did not change.
That is why their counts are identical.

## Backend end-to-end workflow on a fresh lab

Tool: `tools/ui_lab.py` (it imports the pinned harness `tools/harness/vscode_run.py`; the other harness inputs are
byte-identical to `docs/evidence/VSCODE/HARNESS/codex/`). It runs in the private WSL fixture distribution, in its own
PID and mount namespace, on a tmpfs run directory and a virtualenv built from hash-locked wheels. Product commit
`5ec45a2` (the backend is the same before and after; this task changes no backend file).

```
scripts/lab-up.sh fresh --double        # labelled Registry/RPC TEST DOUBLE
python3 scripts/e2e_workflow.py --credentials $LAB_DIR/credentials.json --trust $LAB_DIR/trust.json \
    --out $run_dir/e2e-<tag> --registry-control http://127.0.0.1:26061
```

| Run | Steps | Failures | Upstream | Genuine Compellio | Record |
|---|---|---|---|---|---|
| before (fresh lab, before screenshots) | 42 | 0 | `UP_TEST_DOUBLE` | false | `lab/e2e-before.steps.jsonl` |
| after (new fresh lab, after screenshots) | 42 | 0 | `UP_TEST_DOUBLE` | false | `lab/e2e-after.steps.jsonl` |

Session record: `lab/ui-lab-session.log` (READY before 17:35:46Z, READY after 17:48:17Z, `STOPPED listeners=0`
17:55:07Z, run directory removed, `SESSION_EXIT 0`). Both labs use the labelled TEST DOUBLE, never a genuine
Registry, so these results are laboratory results, not genuine-integration evidence.

## Live-console Playwright suite against the lab (`playwright.live.config.ts`)

This suite was run in addition to the gates the task lists, because the changed console is the live console and its
e2e assertions were updated. The repository configuration expects a bundled Playwright browser build that is not
installed on this host. The first baseline run (`live-suite/before-r1`) therefore failed at browser launch: 52
failed, 1 skipped, 0 passed. That run says nothing about the product. Runs r2 and after use
`tools/playwright.live.local.config.ts.txt`: an untracked local wrapper, not committed to the product, that only sets
`launchOptions.executablePath` to host Chrome.

```
F03_CHROME=<host chrome> VERITRACE_LAB_CREDENTIALS=<lab credentials, scratch file, deleted after the session> \
  npx playwright test -c playwright.live.local.config.ts --reporter=json
```

| Run | Console build (`dist/index.html` SHA-256) | Passed | Failed | Skipped | Exit |
|---|---|---|---|---|---|
| before-r2 | `a03a37c1…` (5ec45a2) | 43 | 7 | 3 | 1 |
| after | `c8567c02…` (64387dc; the whole `dist/` is byte-identical to the build of the commit) | 43 | 7 | 3 | 1 |

The same 7 tests fail before and after, with the same errors (`tools/cmp_live.py` compares all 53 tests: same
statuses). These failures exist at 5ec45a2 and are not caused by this task:

- `navigation follows server-issued operations` (custodian, auditor, orgadmin, platform, forensic, collector-01):
  the expected live-section lists still treat DASH-05/06/07 as unconnected. At 5ec45a2 those sections are connected.
- `unconnected sections show no data and state the dependency`: fails on its first slug, `incident-management`,
  which is connected at 5ec45a2. The changed link assertion in this test is therefore not reached
  (`CHANGED_TESTS.md` #2).

The 3 skips are opt-in tests (live performance, MEC05 screenshots, MEC05 performance). These tests passed after the
change: TEST DOUBLE ("simulated commitments are never shown as genuine"), tenant isolation, session, permission,
error-handling, keyboard, semantics, contrast and responsive tests.

## Development-marker scan of the visible text

Tool: `tools/scan_markers.py` on the `innerText` captured with each screenshot. Output: `marker-scan-before.txt`,
`marker-scan-after.txt`.

- Before: 77 main pages (4 roles). `PARTIAL`, `DASH-`, `MEC0`, `P33`, `F03.01`, `Master Architecture`, `ACT-`,
  `Live product API`, `Integration:`, `NOT CONNECTED` and `mec05.v1` on all 77 pages; `CAP-` on 69; `PD-0` on 22;
  171 distinct marker lines.
- After: 77 main pages. 3 marker lines remain, all server data rendered verbatim: the custody assurance statements
  with `PD-02`/`PD-04` (custody detail, 3 roles) and the `/health/ready` serializer note with `MEC03` (System Health,
  auditor). See `INVENTORY.md`, "Kept on purpose".
- About this version, collapsed: no marker from the task's list. With Technical details expanded: the identifiers are
  all there (for example `DASH-` 64, `CAP-` 220, `Master Architecture` 4 occurrences over 4 roles).

## Mutation checks of the new tests

See `CHANGED_TESTS.md`. Putting the `PARTIAL` badge back made test 1 fail (1 failed, 4 passed). Relabelling the
simulated commitment as `Commitment` made tests 3 and 4 fail (2 failed, 3 passed). Both files were restored and
their SHA-256 was checked.
