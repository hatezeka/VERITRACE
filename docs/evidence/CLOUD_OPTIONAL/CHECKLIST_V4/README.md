# CLOUD_OPTIONAL / CHECKLIST_V4: pre-submission checks on tag v4

Branch `cloud/checklist-fixes`, based on integration `80a6450`. Everything below was run in the Cloud workspace on
2026-12-12 against **tag `veritrace-challenge3-submission-v4`**:

- commit `ae97db9c98094c4f6dabc9945940d943d66050f7`;
- product tree `7f7398a26fe663cdd526a3c17b481db8268e1761`.

Upstream was the labelled TEST DOUBLE only. No genuine Registry, BCBCTI or chain write was made. **No product code
changed:** this branch changes only REVIEWERS.md, the report text and one line of VIDEO_SCRIPT.md.

**Independence class:** a Claude session that also edited this repository. This is not an independent human
evaluation (P38).

## Summary

| Item | Before | After | Files |
|---|---|---|---|
| F05 on v4 | The report cited F05 on an earlier candidate and "the same result on the v2 backend". v4 had no F05 run. | **1,457 cases: 1,442 PASS, 0 FAIL, 14 BLOCKED, 1 NOT_VERIFIED.** All scenario, experiment and control statuses are identical to the v2-backend run `F-opt-d262ee8`. SC-20 PASS. | `F05-G-v4-ae97db9/` |
| F04 on v4 | No F04 run on v4. | F04 v1.1: **44/44**, both inside F05 (SC-20) and standalone. F04 v1.0: 42/44; the 2 failures are the known `_Throttle` ImportError, the same as on the earlier tags (`../REGRESSION/README.md`). | `F04/`, `F05-G-v4-ae97db9/f04-suite.json` |
| REVIEWERS.md: install | The guide had no dependency install step. In a clean Python, the lab's first Python step fails with `ModuleNotFoundError: No module named 'pydantic'`, and pytest is missing. | The guide now gives the clone, `git checkout` of tag v4 and the hash-checked install from `requirements.lock` and `requirements-test.lock` (as in `product/README.md`). It also names Docker and Foundry for path 2. | `REVIEWERS/before-no-install-step.txt` |
| REVIEWERS.md: stop | `scripts/lab-up.sh stop` stops the app and the TEST DOUBLE but **leaves PostgreSQL running on 55432**. A second `lab-up.sh fresh` in a new `LAB_DIR`, as section 2.2 does, then fails with `pg_ctl: could not start server`. | Both paths now end with `scripts/lab-postgres.sh stop`. After it, a second lab in a new `LAB_DIR` starts (rc 0) and nothing is left running. | `REVIEWERS/before-stop-leaves-postgres.txt`, `REVIEWERS/after-stop-then-second-lab.txt` |
| REVIEWERS.md: chain | "VERITRACE accepts chain 31337 only; public networks are refused" read as a product-wide statement. Since v2 the opt-in Shadownet path exists. | The guide now says this holds on path 2 (default `--network lab`), and points to the separate testnet path. | `REVIEWERS.md` |
| REVIEWERS.md section 1, walked through | — | Fresh clone of the tag: `lab-up.sh fresh --double` rc 0, readiness `UP_TEST_DOUBLE`; e2e **42 steps, 0 failures**; pytest **737 passed**; stop rc 0. | `REVIEWERS/after-section1-*.txt` |
| Report: v4 identity | Tag names only. | Full v4 commit `ae97db9c98094c4f6dabc9945940d943d66050f7`, and the first tag's commit `c4bc920`. | `REPORT/` |
| Report: VERIFIED_SIMULATED | "a test-network commitment gives VERIFIED_SIMULATED" could be read as covering the public testnet. | VERIFIED_SIMULATED is now tied to the labelled Registry TEST DOUBLE, which is what the verifier does: `veritrace_verify/cli.py` exit 4 is "only with `--profile simulated-anchor`". A public testnet is judged under `PUBLIC_TESTNET_DEPTH`. | `REPORT/` |
| Report: F05 sentence | "On an earlier integration candidate … same result on the v2 backend". | "On tag v4 itself … 1,457 … 1,442 passing and none failing, the F04 security suite included (44/44)". | `REPORT/` |
| Report: Run it | Pointed to REVIEWERS.md "on the submission tag", whose copy has neither fix. | Points to REVIEWERS.md on the default branch. | `REPORT/` |

The rebuilt report is still **3 pages**, and the video URL is the only highlighted placeholder
(`REPORT/after-render.pdf`, rendered with LibreOffice). Its first render was 4 pages; the run-it paragraph was
shortened until the text fit on 3 again.

## F05 run details

- The harness is `validation/f05`, unchanged: all 84 files match its `SHA256SUMS`.
- It was given `--candidate-commit ae97db9…` and `--expected-product-tree 7f7398a…`. The freeze manifest
  observed that tree.
- The SC-20 suite was F04 v1.1.
- The holdout seal was opened only after all executions (`summary.json`, `sealing.revealedAfterAllExecutions`).
- Private material (holdout seed, backups, raw logs) stayed outside the repository.

**The launcher.** `f05_launch.py` runs the harness through one wrapper. That wrapper changes only how the output is
written: a dict key that is `None` is written as the string `"null"`. Without it, the known harness defect can
crash the run while it writes `performance.json` (`../REGRESSION/README.md`). No case, measurement or score passes
through the wrapper.

On this run it made no difference. All ten serial commitment states were `None`, so `performance.json` has one key,
`"null": 10`, and the unwrapped harness would not have crashed either.

**Missing files.** Unlike `F-opt-d262ee8`, every output file was written: `performance.json`, `recovery.json`,
`security-probes.json`, `f04-suite.json` and `run-log.json`.

## What this does not cover

- **Locked dependency versions.** PyPI is not reachable from the Cloud workspace, so the walkthrough used the
  interpreter's preinstalled packages, not a fresh install from the locks. Those are CPython 3.13 with a few older
  minor versions than the locks, for example starlette 1.7.0 against the locked 1.10.0. A clean install from the
  locks on CPython 3.12, followed by section 1, is left to the integration owner; see the VS Code prompt.
- **Path 2 (your own Registry).** It needs Docker and the pinned image, and was not walked through here.
- **BCBCTI binding (BCB-03, M12).** The binding of a BCBCTI submission against the Registry and chain is still not
  verified. The report and REVIEWERS.md say so; nothing here changes it.
