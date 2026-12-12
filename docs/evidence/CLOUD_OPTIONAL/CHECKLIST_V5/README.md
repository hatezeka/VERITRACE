# CLOUD_OPTIONAL / CHECKLIST_V5: tests on tag v5, and documents updated for v5 and the genuine runs

Branch `cloud/report-v5`, based on integration `005f830` (after AUTH-09). Everything below was run in the Cloud
workspace on 2026-12-12. The F05 and F04 runs used **tag `veritrace-challenge3-submission-v5`**:

- commit `6ed1c4e1411846271fe24874f62095b020c2d3a1`;
- product tree `c7abf8c3a03fa63374d283c0a229e90ad6d77201`.

Upstream was the labelled TEST DOUBLE only. No genuine Registry, BCBCTI or chain write was made, and none is
authorized (AUTH-08 and AUTH-09 are used).

**Independence class:** a Claude session that also edited this repository. This is not an independent human
evaluation (P38).

## Summary

| Item | Before | After | Files |
|---|---|---|---|
| F05 on v5 | The report cited F05 on tag v4 (`../CHECKLIST_V4/`). v5 had no F05 run. | **1,457 cases: 1,442 PASS, 0 FAIL, 14 BLOCKED, 1 NOT_VERIFIED.** All 18 scenario, 12 experiment and 20 control statuses, and the per-scenario case counts, are identical to the v4 run `G-v4-ae97db9`. SC-20 (F04 v1.1) 44/44. Holdout revealed after all executions. | `F05-G-v5-6ed1c4e/` |
| F04 on v5, standalone | No standalone run on v5. | F04 v1.1: **44/44**. F04 v1.0: 42/44; both failures are the known `ImportError: cannot import name '_Throttle'`, as on v4. | `F04/` |
| Report | Tag v4, commit `ae97db9`; BCBCTI "not yet verified against the Registry and chain"; Shadownet "partial, neither completed"; "Partial or planned" listed both bindings; Run it said "check out tag v4". | Tag v5, commit `6ed1c4e`; integrated build 743/743 and the clean install; BCBCTI binding **VERIFIED** (AUTH-08); Shadownet **complete** (AUTH-09: blocks 7,805,125 and 7,805,128, 38/0, verifier VERIFIED), the receipt relay disclosed, AUTH-04 and AUTH-07 kept as history; scope "local chain and the public Shadownet testnet; no mainnet"; Run it points to the one-command quickstart; the next steps no longer list the completed bindings. Market "Why now" paragraph (cherry-picked from `cloud/report-market`). | `REPORT/` |
| Report length | 4 pages (`before-005f830.txt`) | **4 pages**, 1,733 words; the video URL is the only highlighted placeholder (`REPORT/after-render.pdf`, LibreOffice) | `REPORT/` |
| Video presenter, scene 4 | Rendered from the committed records on `005f830`, scene 4 showed `COMPETITION_TESTNET_V4` as **PARTIAL** (stopped at 5d) and `BCBCTI_PRODUCT_SUBMISSION_GENUINE_V4` with the binding `INDETERMINATE`. It did not know the v5 directories. A new test that adds v5 records failed (`VIDEO/test-before.txt`). | `RECORD_GROUPS` prefers `*_V5`, and a binding with `M12_REGISTRY_AND_CHAIN_VERIFIED` is shown as a pass with its Registry / chain outcome; the old INDETERMINATE row is unchanged for v4 and earlier. The same render now shows `COMPETITION_TESTNET_V5` (both TARs VERIFIED, verifier VERIFIED, checksums 2/2 and 7/7) and the BCBCTI v5 record (`VERIFIED M12_REGISTRY_AND_CHAIN_VERIFIED`, `MATCH / BOUND`, checksums 3/3 and 3/3). `tests/test_video_demo.py` 8/8. | `VIDEO/` |
| Video cards and script | End card "tag …-v4"; limits card "local laboratory chain only"; script for v4 with "BCBCTI submission tested on a test double" in shot 7. | Cards regenerated with `--tag veritrace-challenge3-submission-v5 --testnet-recorded --bcbcti-recorded`. Script: tag v5, the AUTH-08 and AUTH-09 records in the material table, shot 4b shows the v5 testnet and BCBCTI records, shot 7 text equals the limits card. | `docs/competition/video/`, `docs/competition/VIDEO_SCRIPT.md` |
| REVIEWERS.md | "v4 (commit `ae97db9`) is the current code"; BCBCTI "not yet verified"; Shadownet "both genuine runs are partial"; `git checkout …-v4`. | v5 (commit `6ed1c4e`); AUTH-08 VERIFIED and AUTH-09 complete, with the earlier runs kept; `git checkout …-v5`; the testnet limitation now states the one complete run, the 3-confirmation policy and the relay; a new limitation that only TAR version 1 is bound. | `REVIEWERS.md` |
| Backend suite on this branch | — | **744 passed** (743 on v5 plus the new presenter test), PostgreSQL 16 lab with the TEST DOUBLE. | `BACKEND/` |

`docs/competition/SUBMISSION_STATUS.md` was updated to match: the v5 tag row, AUTH-08 and AUTH-09 in the
authorization list, the run B and C sections, and the report rebuild command.

## F05 run details

- The harness is `validation/f05`, unchanged: all 84 files match its `SHA256SUMS`.
- It was given `--candidate-commit 6ed1c4e…` and `--expected-product-tree c7abf8c3…`; the freeze manifest observed
  that tree.
- Case identifiers are drawn per run, so cases are compared by scenario and status, not by identifier.
- The launcher `f05_launch.py` is the same as on v4: it only writes a `None` dict key as `"null"`
  (`../CHECKLIST_V4/README.md`).
- Private material (holdout seed, backups, raw logs) stayed outside the repository. The laboratory was stopped
  afterwards, PostgreSQL included.

## What this does not cover

- **Locked dependency versions.** PyPI is not reachable from Cloud, so these runs used the interpreter's preinstalled
  packages (CPython 3.13). The clean install from the locks on v5 passed in VS Code (IO5).
- **Path 2 (your own Registry)** and the genuine runs themselves are recorded by VS Code
  (`../../BCBCTI_PRODUCT_SUBMISSION_GENUINE_V5/`, `../../COMPETITION_TESTNET_V5/`).
- The scripts name Cloud workspace paths; they are records of what ran, not portable tools.
