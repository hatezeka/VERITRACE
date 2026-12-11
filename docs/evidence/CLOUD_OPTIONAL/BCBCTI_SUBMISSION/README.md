# CLOUD_OPTIONAL / BCBCTI_SUBMISSION: CAP-17-01 product submission (TEST DOUBLE only)

This work is on branch `cloud/optional-completion`, base `310e26d`. The runbook is
`docs/competition/BCBCTI_SUBMISSION_RUNBOOK.md`.

## Evidence files

| File | What it shows |
|---|---|
| `before.txt` | `tests/test_bcbcti_submission.py` on the base: 2 failed, 8 errors, 1 passed. The one pass proves nothing, because the base refuses the unknown setting anyway. |
| `after.txt` | 11 passed. |
| `after-targeted.txt` | Neighbouring CTI/BCBCTI/HTTP modules: 40 passed. |
| `e2e-submission-simulated*.{txt,json,jsonl}` | `scripts/bcbcti_submission_run.py` in a `lab-up.sh fresh --double` laboratory, with `bcbcti.env` pointing at `lab/bcbcti_double.py`. Result: 10 steps, 0 failures. The gateway e2e in the same laboratory: 42 steps, 0 failures. The audit chain verifies. |

## Defects reproduced before the change

1. The product had no BCBCTI submission path. The only genuine submission (P04.02.02) was made by a laboratory script.
2. `VERITRACE_BCBCTI_COLLECTIONS` could not be set from the environment, because a list setting given a string failed validation. As a result, the running product could not be configured for BCBCTI at all.

## Defect found during implementation

The principal identifiers come back as strings, so the first separation-of-duties comparison never matched. The database CHECK `approved_by <> requested_by` caught it (HTTP 500 instead of 403). The comparison is now normalised, and the test asserts 403 `SEPARATION_OF_DUTIES`.

## Status of these results

Every outcome here is SIMULATED. No genuine BCBCTI write was made from the Cloud workspace.
