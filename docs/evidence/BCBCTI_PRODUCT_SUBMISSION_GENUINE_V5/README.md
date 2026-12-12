# BCBCTI product submission on v5 (AUTH-08): 10 steps, 0 failures, TAR binding VERIFIED

**Result.** Genuine BCBCTI (the pinned `ghcr.io/compellio/bcbcti@sha256:8c486b99…`, revision `44f6ecc`) accepted one
VERITRACE CAP-17-01 submission. VERITRACE then bound the TAR that BCBCTI created to the Registry and the chain.

**What BCBCTI did:**
- it answered the POST with HTTP 202, and the intent records `external_writes=1`;
- it refused a second dispatch with 409;
- the local chain shows exactly 1 contract creation;
- status tracking reached `MANIFEST_PENDING`, and BCBCTI's status reports `complete` with 1 success;
- its manifest lists the exact version with this entry:
  - `x_bcbcti_registry_tar_id` `urn:tar:eip155.31337:0x5fbdb2315678afecb367f032d93f642f64180aa3`;
  - version 1;
  - receipt `35e870c2-ec80-4978-9e8a-0d739b2c9557`.

**What VERITRACE checked (BCB-03).** VERITRACE resolved that TAR via the genuine Registry and bound it to the chain.
Every read was read-only. The binding is **`VERIFIED` / `M12_REGISTRY_AND_CHAIN_VERIFIED`**:

| Check | Result |
|---|---|
| Upstream kind | `GENUINE_LAB` |
| Stored wrapper | A `stixBundle` with one artifact that references this tenant's object digest `sha256:fd4adeae…f688` |
| Registry | `MATCH`. Version raw = payload `c168d4e5…9c5a`, and the receipt route matches the manifest's TAR, version and receipt |
| Chain | `BOUND`. Contract identity `MATCHES_PINNED_CODE` (code sha256 `20f41f90…5d29`), block 1, chain index 0 |
| Classification | `VERIFIED_INTEGRITY` |

The run was made on tag `veritrace-challenge3-submission-v5` (commit `6ed1c4e`, product tree `c7abf8c3`) on 12 December
2026 at 14:46 UTC. It was made once, with no retry. BCBCTI ran with `BCBCTI__Ingestion__ReconciliationFrequency=00:00:05`,
and the driver with `--track-timeout 420`. Both settings are named in AUTH-08.

This run follows AUTH-06 on v4, in [`../BCBCTI_PRODUCT_SUBMISSION_GENUINE_V4/`](../BCBCTI_PRODUCT_SUBMISSION_GENUINE_V4/README.md),
which is unchanged. That run stopped at `INDETERMINATE` (M12 pending), because v4 had no TAR binding.

| File | Content |
|---|---|
| `steps.jsonl`, `summary.json` | The output of `product/scripts/bcbcti_submission_run.py --require-genuine --track-timeout 420`, unmodified |
| [`run-context/`](run-context/README.md) | The AUTH-08 text with the owner's reply, the run context (image, contract check, chain count, `binding.m12` in full, after-run reads) and its README |
| `SHA256SUMS` | SHA-256 of `README.md`, `steps.jsonl` and `summary.json` |

## Steps

| Step | Expected | Observed | Result |
|---|---|---|---|
| 1a, 1b: TLP:CLEAR collection and source | 201, 201 | 201, 201 | PASS |
| 2a, 2b: synthetic indicator received and activated | 200, 200 | 200, 200 | PASS |
| 3: prepared with the frozen envelope | 201 PREPARED | 201 PREPARED | PASS |
| 4: approved by a distinct custodian | 200 QUEUED | 200 QUEUED | PASS |
| 5: dispatched exactly once | 200, STATUS_PENDING or MANIFEST_PENDING, external_writes=1 | 200 STATUS_PENDING, external_writes=1. Upstream HTTP 202 | PASS |
| 5b: a second dispatch is refused | 409 | 409 | PASS |
| 6a: status tracked (read-only, up to 420 s) | MANIFEST_PENDING | MANIFEST_PENDING, after 1 round (0.5 s) | PASS |
| 6b: exact version reconciled with the upstream manifest; its TAR resolved via the Registry and bound to the chain (read-only) | VERIFIED M12_REGISTRY_AND_CHAIN_VERIFIED | `VERIFIED M12_REGISTRY_AND_CHAIN_VERIFIED` (M12 `VERIFIED M12_REGISTRY_AND_CHAIN_VERIFIED`) | PASS |

**After-run reads (read-only).** These were made right after the script:
- `GET /api/status/f37638f1-…` returned 200: `status: complete`, 1 success, 0 pending;
- `GET /api/collections/1e9a75e0-…/manifest` returned 200 with one object: the exact version, its TAR ID, TAR version
  1 and receipt;
- the chain had 1 transaction and 1 contract creation (0 before the submission).

**The TAR address is the same as in AUTH-06** (`0x5fbdb231…0aa3`). Both runs start a fresh Anvil chain, and on each
the Registry's deployer creates its first contract there, so the address is the same. The chains are different:
AUTH-06's genesis was `0xbc439e48…`, and this run's is `0x735278c8…`. This TAR was created in this run, at block 1 of
this run's chain.

Details are in [`run-context/README.md`](run-context/README.md).
