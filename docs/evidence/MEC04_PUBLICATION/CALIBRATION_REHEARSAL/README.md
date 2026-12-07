# Calibration procedure rehearsal (TEST DOUBLE only)

Rehearses handoff §4 against the labelled TEST DOUBLE, from a clean clone at `70c3303`:

1. API started with `VERITRACE_BATCH_ANCHORING=false` and the runtime and creation pins withheld.
2. `calibration_procedure.sh` submitted one item and requested one commitment, giving
   `MANUAL_REVIEW INDETERMINATE:UNPINNED` (`calibration_intent_before.json`).
3. The read-only commands ran: `pin-code` and `observe-creation` (both outputs are recorded; the values are
   the double's synthetic code).
4. **Only the product API** was restarted with the pins present. The read-only reconcile then gave
   `VERIFIED` with 1 DISPATCH attempt (`calibration_intent_after.json`). The evidence item has exactly one
   intent (`EVIDENCE_MANIFEST`), so no batch TAR was written.

The first rehearsal attempt restarted the TEST DOUBLE together with the API (`lab-up.sh start --double`). The
upstream state was replaced, and the re-observation correctly ended in `INVALID REGISTRY_MISMATCH`, never
VERIFIED. In the genuine handoff, `lab-up.sh start` without `--double` restarts only the product API; the
native Registry and Anvil must not be restarted between calibration and re-observation (handoff §7).

None of these values is genuine evidence.
