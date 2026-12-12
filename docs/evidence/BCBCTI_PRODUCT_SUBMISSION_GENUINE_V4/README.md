# BCBCTI product submission, genuine run B again (AUTH-06): 10 steps, 0 failures

**Result.** Genuine BCBCTI (the pinned `ghcr.io/compellio/bcbcti@sha256:8c486b99…`, revision `44f6ecc`)
accepted one VERITRACE CAP-17-01 submission and reconciled it within the run:
- the POST was answered with HTTP 202, and the intent records `external_writes=1`;
- a second dispatch was refused with 409;
- the local chain shows exactly 1 contract creation;
- status tracking reached `MANIFEST_PENDING`, and BCBCTI status reports `complete` with 1 success;
- BCBCTI's manifest lists the exact version with `x_bcbcti_registry_tar_id`
  `urn:tar:eip155.31337:0x5fbdb2315678afecb367f032d93f642f64180aa3`, version 1, and receipt
  `7d6a7212-e8e8-4d10-ab4b-2923ef083379`.

**What it does not show.** The binding is `INDETERMINATE` /
`OBSERVED_PENDING_M12_REGISTRY_AND_CHAIN_VERIFICATION`. The product saw the TAR ID in BCBCTI's manifest, but the
TAR was not read back from the Registry or verified on chain. That is the expected result of this procedure, not a
failure.

The run was made on tag `veritrace-challenge3-submission-v4` (commit `ae97db9`, product tree `7f7398a`) on 12 December
2026 at 09:23 UTC. It was made once, with no retry. BCBCTI ran with `BCBCTI__Ingestion__ReconciliationFrequency=00:00:05`,
and the driver with `--track-timeout 420`. Both settings are named in AUTH-06.

This run follows the PARTIAL AUTH-05 run in [`../BCBCTI_PRODUCT_SUBMISSION_GENUINE/`](../BCBCTI_PRODUCT_SUBMISSION_GENUINE/README.md),
which is unchanged.

| File | Content |
|---|---|
| `steps.jsonl`, `summary.json` | The output of `product/scripts/bcbcti_submission_run.py --require-genuine --track-timeout 420`, unmodified |
| [`run-context/`](run-context/README.md) | The AUTH-06 text, the run context (image, contract check, chain count, after-run reads) and its README |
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
| 6b: exact version reconciled with the upstream manifest (read-only) | INDETERMINATE (M12 pending) | `INDETERMINATE OBSERVED_PENDING_M12_REGISTRY_AND_CHAIN_VERIFICATION` | PASS |

**After-run reads (read-only).** These were made right after the script:
- `GET /api/status/82e7e955-…` returned 200: `status: complete`, 1 success, 0 pending, receipt `7d6a7212-…`;
- `GET /api/collections/1e9a75e0-…/manifest` returned 200 with one object: the exact version, its TAR ID, TAR version
  1 and receipt;
- the chain had 1 transaction and 1 contract creation (0 before the submission).

**Compared with AUTH-05.** The submission path, image and laboratory are the same. Two settings changed, both named
in AUTH-06:
- the 5-second reconciliation cycle (AUTH-05 ran with the image's 5-minute default);
- tracking up to 420 s (AUTH-05 tracked for 10 × 2 s).

The product also changed between the two runs (v3 → v4): an absence while the tenant's own submission is pending
is now `INDETERMINATE`, not `MISSING`. That rule did not apply here, because the manifest already listed the
version.

Details are in [`run-context/README.md`](run-context/README.md).
