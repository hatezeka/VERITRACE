# CLOUD_OPTIONAL / RECORD_REHEARSAL_GUARD: a rehearsal record can never land in a genuine evidence directory

**Found by VS Code during AUTH-03.** `genuine_run_record.py --rehearsal` refused only an output directory named
exactly `COMPETITION_GENUINE`. Other names were accepted: `COMPETITION_GENUINE_PROFILE` (run A),
`COMPETITION_TESTNET` (run C) and `BCBCTI_PRODUCT_SUBMISSION_GENUINE` (run B). For AUTH-03, the harness kept the
rehearsal record private.

**Fix.** A rehearsal is now refused for any directory whose name starts with `COMPETITION_GENUINE` or
`COMPETITION_TESTNET`, or contains `GENUINE`. The check ignores case, and nothing is written.

| File | Result |
|---|---|
| `before.txt` | 4 failed, 13 passed |
| `after.txt` | 17 passed |
