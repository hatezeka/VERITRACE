# BCBCTI submission: track through the upstream reconciliation cycle (12 December 2026)

**Problem (from the genuine AUTH-05 run, 11 December, reported by VS Code).** The single genuine submission was
accepted (202, `external_writes=1`, second dispatch 409, exactly 1 contract creation). Then:
- 6a FAIL: status stayed `STATUS_PENDING`. BCBCTI's status listed the item as pending, with a registry receipt id.
- 6b FAIL: reconciliation reported `MISSING` / `NO_MANIFEST_ENTRY`, because BCBCTI's manifest was `{}`.

BCBCTI updates status and manifest only on its reconciliation pass. In Production that pass runs every 5 minutes
(read by VS Code from the image's `appsettings.json`; earlier laboratories set `00:00:05`, see
`docs/evidence/P04.02.01/LIFECYCLE.jsonl`). `bcbcti_submission_run.py` tracked for about 70 s, and the
laboratory was stopped. Two defects follow:
1. The driver gives up before the upstream can answer.
2. The product claims absence (`MISSING`) for a version whose own write-once submission the upstream still
   reports as pending.

**Reproduction.** `lab/bcbcti_double.py --reconcile-after SECONDS` (new) keeps an accepted object pending (with
a receipt id) and the manifest `{}` for that long, as the genuine BCBCTI did.
- `before/driver-120s*`: the driver on unchanged v3 product code (`afda8e2`), with a 120 s upstream cycle. Steps
  6a FAIL `STATUS_PENDING` and 6b FAIL `MISSING NO_MANIFEST_ENTRY`, the same pattern as AUTH-05.
- `before/pytest_product_before.txt`: the new test `test_upstream_reconciliation_cycle_is_pending_not_missing`
  on unchanged product code fails with `('MISSING', 'NO_MANIFEST_ENTRY')`.

**Change.**
- `scripts/bcbcti_submission_run.py`: tracks, read-only, until the status leaves `STATUS_PENDING`.
  `--track-timeout` defaults to 420 s and `--track-interval` to 5 s. Step 6a records rounds and seconds. Still
  exactly one dispatch.
- `src/veritrace/bcbcti_observation.py`: no manifest entry, while this tenant's own write-once submission of
  that exact version to that upstream collection is `STATUS_PENDING`, gives `INDETERMINATE` /
  `UPSTREAM_SUBMISSION_PENDING` with the submission's intent id. Any other absence stays `MISSING` (new test
  `test_absence_without_a_pending_submission_is_still_missing`). Nothing is sent upstream.
- `lab/bcbcti_double.py`: `--reconcile-after`. An empty manifest is served as `{}`, as by the genuine BCBCTI.
- `frontend/.../incidents-manifest.json`: pin of `bcbcti_observation.py` updated (`before/pin_check_before.txt`
  1 mismatch, `after/pin_check_after.txt` 0).
- `docs/competition/BCBCTI_SUBMISSION_RUNBOOK.md`: "Reconciliation cycle" section; set the 5-second cycle; keep
  the laboratory up until the driver returns.

**After.**

| Check | Result | File |
|---|---|---|
| Submission tests | 13 passed | `after/pytest_product_after.txt` |
| Driver, 120 s upstream cycle | 10 steps, 0 failures; 6a after 14 rounds, 124 s | `after/driver-120s*` |
| Driver, 300 s cycle (the genuine Production default) | 10 steps, 0 failures; 6a after 32 rounds, 300 s | `after/driver-300s*` |
| Backend suite, default vault | 731 passed (729 + 2 new) | `after/full-plain.txt` |
| Backend suite, `VT_TEST_VAULT_ENCRYPTION=1` | 731 passed | `after/full-enc.txt` |

The first encrypted attempt (`after/full-enc-attempt1-same-cluster.txt`, its disposable test password redacted)
ran on the same PostgreSQL cluster as the default run. It failed only in
`test_durable_ai_execution.py::test_ml_availability_persists_bound_results_in_shared_admission`: that test
creates the cluster-level role `vt_ml_qualification_worker` and does not drop it, so a second run on one cluster
cannot create it again. This is unrelated to this change; the VS Code fixture uses a fresh cluster per run. After
`DROP ROLE vt_ml_qualification_worker` the encrypted run passed 731/731.

Not run here: frontend Vitest and Playwright (no `node_modules` in Cloud). The pin check above reproduces the
digest assertion of `inventory.test.ts`.

These are TEST DOUBLE results. They show the product and driver logic, not genuine BCBCTI behaviour.
`driver_run.sh` is the Cloud script that produced the driver runs.
