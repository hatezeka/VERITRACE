# BCBCTI product submission, genuine run B (AUTH-05): PARTIAL result

**Result: PARTIAL.** Genuine BCBCTI (the pinned `ghcr.io/compellio/bcbcti@sha256:8c486b99…`, revision `44f6ecc`)
accepted one VERITRACE CAP-17-01 submission:
- the POST was answered with HTTP 202, and the intent records `external_writes=1`;
- a second dispatch was refused with 409;
- the local chain shows exactly 1 contract creation;
- BCBCTI status lists the item as pending, with an `x_bcbcti_registry_receipt_id`.

**Status and manifest were not reconciled within the run.**

The run was made on tag `veritrace-challenge3-submission-v3` (commit `afda8e2`, product tree `4d2a7ba`) on 11 December
2026 at 23:21 UTC, once, with no retry.

| File | Content |
|---|---|
| `steps.jsonl`, `summary.json` | The output of `product/scripts/bcbcti_submission_run.py --require-genuine`, unmodified |
| [`run-context/`](run-context/README.md) | The AUTH-05 text, the run context (image, contract check, chain count, after-run reads) and its README |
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
| 6a: status tracked (read-only, 10 polls 2 s apart) | MANIFEST_PENDING | STATUS_PENDING | **FAIL** |
| 6b: exact version reconciled with the upstream manifest (read-only) | INDETERMINATE (M12 pending) | `MISSING NO_MANIFEST_ENTRY` | **FAIL** |

**Step 6b.** The product's code for 6b is `MISSING NO_MANIFEST_ENTRY`. It means the exact version was **not yet
listed in BCBCTI's manifest at the time of the read, while BCBCTI status was pending**. It does not show that BCBCTI
lost the object.

**After-run reads (read-only).** These were made right after the script:
- `GET /api/status/e352ce13-…` returned 200 with `status: pending`, 1 pending item and the
  `x_bcbcti_registry_receipt_id` `faf6071b-9946-4a95-b266-f939f9737009`;
- `GET /api/collections/1e9a75e0-…/manifest` returned 200 `{}`;
- the chain had 1 transaction and 1 contract creation (0 before the submission).

**Likely cause (unconfirmed).**
- BCBCTI ran in Production, where the image's `ReconciliationFrequency` is 5 minutes.
- The laboratory was stopped about 70 s after the dispatch.
- The earlier P04.02.01 laboratory set `BCBCTI__Ingestion__ReconciliationFrequency` to `00:00:05`
  (`docs/evidence/P04.02.01/LIFECYCLE.jsonl`). The AUTH-05 harness did not.
- `bcbcti_submission_run.py` tracks status for 10 × 2 s only.

Details are in [`run-context/README.md`](run-context/README.md).
