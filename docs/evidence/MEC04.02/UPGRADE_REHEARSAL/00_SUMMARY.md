# MEC04.02 in-place rehearsal (TEST DOUBLE; not genuine; synthetic records only)

Upstream: the MEC04.02 TEST DOUBLE (`lab/registry_double.py`), which emulates ASP.NET Core content negotiation
for `ActionResult<string>` on the two raw routes. It ran as one process for the whole rehearsal
(PID in 02, 05 and 11 is the same). `VERITRACE_BATCH_ANCHORING=false` throughout.

1. `lab-up fresh --double` with the published product source at 6b68684 (product tree 92dfcb99…): migrations [1,2,3,4].
2. One calibration commitment through the 6b68684 API. The 6b68684 gateway sent `Accept: application/json, text/plain`
   on the raw routes, received a quoted JSON string, and classified the intent INVALID / REGISTRY_MISMATCH
   (the CODEX.LOCAL.GENUINE.03 shape, reproduced synthetically). Double writes: 1 POST, 1 transaction.
3. API stopped only. Candidate `db migrate` applied [5]; reapply []; trust re-exported; API restarted on the candidate.
4. Requalification through the API: auditor 404, other-tenant custodian 404, custodian 201.
   Outcome REQUALIFIED_SIMULATED; classification VERIFIED_INTEGRITY; dispatches 1 -> 1; raw routes requested with
   `Accept: text/plain`; intent still INVALID / REGISTRY_MISMATCH; disposition
   REQUALIFIED_SIMULATED_ORIGINAL_INVALID_RETAINED, genuine false. Double writes during requalification: 0.
5. `registry export-commitment` (read-only) then the independent `veritrace_verify verify-commitment`:
   simulated-anchor -> VERIFIED_SIMULATED (exit 4); anchored -> INCONCLUSIVE (exit 2). Never VERIFIED on a double.
6. One workflow commitment through the candidate API: VERIFIED_AGAINST_TEST_DOUBLE_SIMULATED.
   Final double writes: 2 POST, 0 PUT, 2 transactions (1 calibration + 1 workflow). No upstream restart.

A first attempt was discarded (kept in ../REHEARSAL_ATTEMPT1_DISCARDED): it ran without
`VERITRACE_BATCH_ANCHORING=false`, so the 6b68684 worker also dispatched a MERKLE_BATCH TAR. The
requalification itself still made zero writes there, but the run violated the single-TAR boundary and is not used.
