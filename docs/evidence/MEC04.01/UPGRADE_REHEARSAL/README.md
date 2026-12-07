# In-place upgrade rehearsal: published MEC04 → MEC04.01 with a pending calibration (TEST DOUBLE only)

This rehearses the path Codex Local takes if its calibration TAR was written by the published MEC04 product
(product tree `520dd4d2…`) before MEC04.01 is installed.

1. `lab-up.sh fresh --double` on the published MEC04 tree applied migrations [1, 2, 3].
2. The API ran with `VERITRACE_BATCH_ANCHORING=false` and the runtime and creation pins withheld.
   `calibration_procedure.sh` wrote one TAR, and the intent ended `MANUAL_REVIEW INDETERMINATE:UNPINNED`
   (`01_calibration_on_published_mec04.txt`).
3. The product API was stopped. The upstream (TEST DOUBLE) process kept running with the same PID
   (`02_upstream_pid.txt`).
4. MEC04.01 tree `92dfcb99…`: `python3 -m veritrace db migrate` applied `[4]` only (`03_db_migrate.txt`).
   `export-trust` was then re-run (trust now carries `key_state`), and the API restarted with the pins
   present. Readiness: migrations CURRENT, chain trust PINNED, batch anchoring false.
5. A read-only reconcile of the calibration intent gave `VERIFIED` with 1 DISPATCH attempt. The evidence item
   has exactly one intent, and every external assurance dimension is SIMULATED (`05_result.txt`).

The calibration chain identity was preserved: no upstream restart and no second write. None of these values
is genuine evidence.
