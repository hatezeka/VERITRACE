# P04 interruption (T02) and shared-writer (W01) proposed protocol

CLAUDE.CORE.COMPELLIO.01 · 7 December 2026 · **PROPOSED, NOT EXECUTED, not authorized** · supports canonical T02 and W01 in [P04_EXPERIMENT_PROTOCOL.md](../../../integrations/runtime/P04_EXPERIMENT_PROTOCOL.md) and does not replace them

Execution requires explicit Codex and developer authorization. This record replaces no canonical experiment and changes no canonical count. The canonical T02 result (PARTIAL; interruption pending) and W01 (wholly unexecuted) stay as recorded. All steps use the isolated cloud lab (`infrastructure/cloud-compellio-lab`), one synthetic collection, the lab's own chain 31337 and an ephemeral signer. A proposed run uses a **separate Compose project** (for example `VT_LAB_PROJECT=vt-cloudlab-t02`) so the C01 evidence instance is never disturbed.

## 1. Source facts that shape the protocol (pinned source; selected images confirmed byte-equivalent)

| ID | Fact | Location |
|---|---|---|
| F1 | The Registry writes `{receipt}.json` **before** the chain transaction. On deployment failure it throws, and the file stays as an orphan with no index entry. *Observed in C01-R11: 1 orphan, index unchanged.* | `TAR.cs:60-76` |
| F2 | The index `TARReceipts.csv` is read in full and **rewritten in full** after the transaction (`SaveTARs`). There is no lock or atomic rename | `TAR.cs:35-44, 98-99` |
| F3 | Update versions are `count(existing rows for id) + 1`, computed from the snapshot read **before** the transaction | `TAR.cs:91-92` |
| F4 | Deployment sends the transaction, sleeps 2 s, reads it, sleeps 2 s, then reads the receipt. With no receipt the outcome is an exception. A pending transaction can still be mined later | `TARContract.cs:102-150` |
| F5 | A new Nethereum client is used per operation, with no explicit nonce coordination for the single configured key | `TARContract.cs` |
| F6 | BCBCTI `MaxConcurrentIngestions` bounds parallelism **within one submitted batch** (`ParallelOptions`). It does not serialize separate TAXII requests | `StixIngestionService.cs:60-65` |
| F7 | BCBCTI journals, then calls the Registry, then writes receipt and manifest. `ReconciliationHostedService` re-reads pending operations every `ReconciliationFrequency` through `GET /api/v1/TAR/tarId/{receipt}`, and times them out after `PendingOperationTimeout` | `StixReconciliationService.cs:53-96` |
| F8 | Registry and BCBCTI use the same signer key whenever both are configured from one Registry instance (the canonical integrated design) | compose / native configuration |

## 2. T02 controlled dependency interruption (proposed experiment ID **C02-T02I**)

**Objective:** the canonical T02 clause, "a developer-controlled dependency interruption using the synthetic fixture. Collect outcome, retry eligibility and reconciliation without blind resubmission."

**Deterministic interruption method (no process race).** Before the interrupted submission, put Anvil into manual mining (`cast rpc evm_setAutomine false`). The Registry's transaction then stays pending, the receipt read in F4 returns nothing, and the Registry reports failure while a valid transaction remains in the mempool. Mining later (`cast rpc evm_mine`) turns the outcome into "committed on chain, unknown to the Registry". That is the ambiguous outcome T02 targets, and it requires no process kill.

| Step | Action | Recorded observation |
|---|---|---|
| 0 | Preflight: fresh project, signer funded, chain height H0, Registry index digest, BCBCTI manifest digest, signer nonce N0 | `PREFLIGHT` |
| 1 | Submit and complete the T01-style fixture v1 (baseline) | status, receipt, TAR, chain index 0 |
| 2 | `evm_setAutomine false` | RPC result |
| 3 | Submit newer fixture v2 through TAXII. Poll the status with a bounded deadline (no resubmission) | TAXII 202. Status pending, failed or complete. BCBCTI journal, receipts, manifest. Registry index and files. Mempool (`txpool_content`). Signer nonce |
| 4 | Wait at least one `ReconciliationFrequency` (5 s in the lab) and record the reconciliation outcome while mining is still paused | status transitions and BCBCTI logs |
| 5 | `evm_mine` once, then `evm_setAutomine true` | block H0+k, the contract and checksum now on chain |
| 6 | Independently enumerate the on-chain contracts deployed by the signer since H0, with their `getChecksum` and `totalVersions` | RPC evidence |
| 7 | Run reconciliation again with no client resubmission. Record whether BCBCTI or the Registry ever binds the mined commitment | status, receipts, index |
| 8 | Classify: **A** consistent success; **B** consistent failure, nothing on chain; **C** on-chain commitment with no Registry or BCBCTI binding (ambiguous); **D** duplicate commitment after a retry | outcome table |
| 9 | Retry eligibility: submit v2 again **only if** step 8 classified B. Otherwise record "retry not eligible" | |

**Variant C02-T02K (process interruption, optional, separately authorized):** `docker kill --signal KILL` on `registry-api` while manual mining holds a transaction pending, then restart and repeat steps 5–8. This exercises F1 and F2 across a crash.

**Pass conditions (proposed):** no class C or D outcome remains unreconciled after step 7. Otherwise the result is a recorded FAIL with exact evidence. A FAIL here is a valid and expected outcome, given F1–F4.

## 3. W01 shared-writer admission (proposed experiment ID **C02-W01**)

**Objective:** the canonical W01 clause. Inventory the write producers, show coordinated admission or isolation by tracing two serialized synthetic intents, and preserve receipts and the reconciled outcome for an ambiguous response.

| Phase | Action | Recorded observation |
|---|---|---|
| W-a inventory | From configuration and source, record every producer: direct Registry API clients, the BCBCTI ingestion producer, the BCBCTI reconciliation worker, the persistence instance (one `registry-data` volume), worker counts and a signer *reference* (address only, never the key) | producer table |
| W-b serialized intents | Intent 1: direct Registry `PUT` on TAR X. Then, only after its receipt, intent 2: a BCBCTI v2 submission on a different object. Both use the same signer | two receipts, nonces N and N+1, index digest after each |
| W-c ambiguous response | Repeat W-b with manual mining paused during intent 1, as in T02 step 2, then submit intent 2 | whether intent 2 is admitted, blocked or reordered. Nonce gaps. Final reconciled outcome |
| W-d isolation alternative | Same as W-b, with two Registry instances holding **different** lab signers and separate volumes | evidence that isolation removes the F2/F5 contention |

**Excluded from the proposed W01 unless separately authorized:** truly concurrent writers (two simultaneous requests). Given F2, F3 and F5, concurrent writes can lose index rows or produce duplicate versions. That is a destructive experiment on the lab index and needs explicit approval. If approved, run it as **C02-W01C** in a disposable project with ≤5 paired requests and a before/after index digest.

## 4. Safety and evidence rules (all variants)

- Synthetic fixtures only (TEST-NET-1 addresses). Local chain 31337 only. The ephemeral signer is never printed, and `lab.sh leak-scan` must pass.
- A separate Compose project, and `lab.sh destroy --yes` only for that project afterwards. No prune and no other project touched.
- Every request and RPC goes to JSONL with exact byte hashes (`vtlab.py`). Results stay under new IDs (C02-*). Canonical T02 and W01 records are never overwritten.
- Stop conditions: any unexpected write outside the lab project, memory over 80% of the lab limits, or any evidence of key material in output.

## 5. Readiness

| Item | Status |
|---|---|
| Lab capability (manual mining, kill and restart, separate projects, independent RPC reads) | READY. Verified in C01 (`chain-stop`/`chain-start`, same-state restart PASS, separate-project re-run 28/28 identical) |
| Instrumentation (`vtlab.py` recorder, chain reads, bind and artifact verification) | READY |
| Authorization | **NOT GRANTED**. Requires Codex and developer approval of C02-T02I (and optionally C02-T02K, C02-W01, C02-W01C) |
| Windows-specific obligations | Not covered. Cloud results would not discharge the approved Windows-host interruption scope |
