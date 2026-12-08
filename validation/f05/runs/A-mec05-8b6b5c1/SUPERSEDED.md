# Superseded run (kept for traceability)

This run was executed against the MEC05 qualified tree with a fresh sealed holdout. Two of its steps
crashed because of **evaluator harness defects**, not product behaviour:

| Step | Harness defect | Correction |
|---|---|---|
| BB-16 | The listener check called `ss`, which is not installed in this workspace | It now reads `/proc/net/tcp{,6}` |
| RECOVERY (BB-11 restore, SC-11, SC-16) | `pg_dump` ran as the `postgres` account and could not reach the 0700 evaluator-private directory. The empty restore then made every request fail. | The backup now lives in the evaluator-owned lab directory, and both `pg_dump` and `pg_restore` failures abort explicitly |

All other cases stand as executed. They are not mixed into run A2's denominators. Run A2 re-executed the full
suite with a new fresh seed, so its holdout and identifiers are independent of this run.
