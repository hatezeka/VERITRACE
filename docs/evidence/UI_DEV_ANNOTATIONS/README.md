# UI_DEV_ANNOTATIONS: remove development annotations from the live console (presentation only)

| | |
|---|---|
| Branch | `ui/remove-dev-annotations` (local; not pushed, merged or tagged) |
| Base | `5ec45a22cca42e032983697bb015ce8dca19d3c2` = origin/integration/veritrace-total-remediation. Verified before work started; unchanged on origin at the end, as is tag `veritrace-challenge3-submission-v5` (7563b6e → 6ed1c4e). |
| Code and test commit | `64387dcd146e3b099c74ce6211f0752676ae1ba2` |
| Evidence commit | the commit that adds this directory |
| Scope | `product/frontend/src/live` (the live console) and two live-lab e2e spec files. No file under `product/src`, `product/lab`, `product/scripts`, migrations, infrastructure or other `docs/evidence` directories changed (`protected-paths-diff.txt`). |
| Status | Design and implementation verified on a disposable laboratory with the labelled Registry TEST DOUBLE. This is not genuine-integration evidence. Nothing here changes an acceptance status or a gate. |

## What changed

Engineering annotations were removed from the views a console user sees:
- the PARTIAL/LIVE sidebar badges;
- the DASH-xx and "Live product API" chips;
- the "Integration:" boxes with capability and decision identifiers;
- PD-xx, AD-F03-01, BR-F03, MEC0x, Engine G/I and SOC-CTI references in labels and subtitles;
- ACT-* role codes, now shown as readable role names;
- the build footer.

The "Not connected" sidebar group is now "Coming soon". A section that is not fully available still says so in
plain words, and its "About this version" button opens the one place that lists availability. The internal
identifiers (sections, capabilities, limitations, dependencies, the old footer) are only in About's collapsed
"Technical details". Data values, actions, permissions, error messages, the tenant label, Sign out, navigation and
routes are unchanged. TEST DOUBLE / SIMULATED labels and verification outcomes are unchanged. Full list with file,
line, before and after: `INVENTORY.md`.

Not changed:
- **Server data shown verbatim.** These need a backend change:
  - the custody assurance statements with `(PD-02)`/`(PD-04)`;
  - the `/health/ready` serializer note with `MEC03`;
  - the server version string.
- **Error messages**, as the task requires (`Engine G reason:`, `Rejected by the provenance rules (Engine G)`).
- **One status tooltip.** The verification-status explanation `Engine G reports an independent verification …` is
  shown only as a tooltip, and no lab view showed it.
- **The fixture console** (`fixture.html`, `src/sections`, references A01–A04). It is a separate, synthetic design
  harness, opened only through the "design preview (synthetic data)" link. It carries its own MOCK MODE banner and
  never calls the product API. Changing it would have touched the 461 standard Playwright tests and the
  frontend-redesign work, which this task excludes.

## Results (details in `TEST_RESULTS.md`)

| Check | Before (5ec45a2) | After (64387dc) |
|---|---|---|
| ESLint | 208 files, 0 errors | 212 files, 0 errors |
| Build | exit 0 | exit 0 |
| Vitest | 663 / 663 | 668 / 668 (5 new) |
| Playwright incidents | 4 passed / 0 failed | 4 passed / 0 failed |
| Playwright standard | 461 / 0 / 279 skipped | 461 / 0 / 279 skipped |
| Backend e2e, fresh lab | 42 steps / 0 failures | 42 steps / 0 failures |
| Live-console suite on the lab (extra) | 43 passed / 7 failed / 3 skipped | 43 passed / 7 failed / 3 skipped. The same 7 tests fail with the same messages; the failures exist at 5ec45a2. |
| Marker lines in the visible text of the 77 main pages | 171 | 3, all server data |

Changed and added tests, with reasons and mutation checks: `CHANGED_TESTS.md`.

## Contents

| Path | What |
|---|---|
| `INVENTORY.md` | Every annotation: file:line before → after, before text, after text. Also what was kept and why. |
| `CHANGED_TESTS.md` | The 6 changed e2e assertions, the 5 new tests, the mutation checks |
| `TEST_RESULTS.md` | Commands, exit codes and counts of every run |
| `screenshots/before/<role>/`, `screenshots/after/<role>/` | Full-page PNG and visible text (`.txt`) of every live-console section for forensic, custodian, orgadmin and auditor (tenant lab-alpha). That is 16 sections plus the evidence, examinations, provenance and custody detail views a role can read: 77 pages before and 77 after. The after set adds the About dialog, collapsed and with Technical details open, for each role (81). `index.json` maps each file to its route; `<evidence-id>` replaces lab identifiers in routes. |
| `marker-scan-before.txt`, `marker-scan-after.txt` | Marker counts in the visible text (`tools/scan_markers.py`) |
| `frontend-gates/before/`, `frontend-gates/after/` | Raw ESLint, build, Vitest and Playwright reports |
| `lab/` | Disposable lab session log and metadata, e2e step records and log tails, before and after |
| `live-suite/before-r1`, `before-r2`, `after` | Live-console Playwright reports. r1 failed at browser launch, before any test ran; see `TEST_RESULTS.md`. |
| `veritrace-lab/` | State of the owner's VERITRACE-LAB before it was stopped, the stop commands and the free-port check |
| `tools/` | Every tool used: `ui_lab.py`, `ui_shots.cjs`, `scan_markers.py`, `cmp_live.py`, `frontend_run.sh`, `publish_ui_annotations.py`, the harness `vscode_run.py` that `ui_lab.py` imports, and the local Playwright wrapper (`playwright.live.local.config.ts.txt`, not part of the product) |
| `git-diff-stat.txt` | `git diff --stat origin/integration/veritrace-total-remediation 64387dc` |
| `protected-paths-diff.txt` | `git diff origin/integration/veritrace-total-remediation -- product/src product/lab product/scripts`: empty, plus the list of files changed outside `product/frontend`, also empty |
| `SANITIZATION.json` | Text files in which the host home directory was replaced by `<HOST_HOME>`, with raw and published SHA-256 |
| `SHA256SUMS` | SHA-256 of every other file here (LF, two spaces) |

No credentials are recorded. The lab credentials lived only in a scratch file outside the repository, and that file
was deleted when the session ended. Lab identifiers in screenshots belong to the destroyed disposable lab.

## Laboratory handling

**Owner authorization.** The owner authorized stopping VERITRACE-LAB for this task only, using its own scripts,
without deleting any file.

**VERITRACE-LAB before the stop** (`veritrace-lab/before.txt`):
- LAB_DIR `/tmp/veritrace-video.4uhiOz`, copy `/home/vt-video/VERITRACE-VIDEO/product` at 9c2bc56;
- postgres on 55432, the Registry TEST DOUBLE on 26061/28546, `veritrace serve` on 8780, the Vite console on 5173.

**The stop:**
- Stopped at 17:32 UTC with `LAB_DIR=/tmp/veritrace-video.4uhiOz scripts/lab-up.sh stop` (exit 0) and
  `scripts/lab-postgres.sh stop` (exit 0).
- The separately started Vite console was stopped with SIGTERM.
- The LAB_DIR and all files were kept. The distribution was not terminated.
- All five ports were then free (`veritrace-lab/ports-free.txt`).

**The disposable lab:**
- Ran in the private fixture distribution, in a tmpfs run directory, from 17:35 to 17:55 UTC.
- Stopped at the end with `lab-up.sh stop` and `lab-postgres.sh stop`: 0 listeners, run directory removed.
- The fixture distribution is stopped.
- VERITRACE-LAB has not been restarted. The owner restarts it.
