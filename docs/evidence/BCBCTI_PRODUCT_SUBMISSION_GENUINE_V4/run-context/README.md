# Run context of genuine run B again (AUTH-06, BCBCTI product submission)

The parent directory holds the output of `product/scripts/bcbcti_submission_run.py` exactly as it was written
(`steps.jsonl`, `summary.json`), with a README and `SHA256SUMS`. This directory adds the context the script does
not capture.
- Every value in [RUN_CONTEXT.json](RUN_CONTEXT.json) is copied from the harness record
  [`docs/evidence/VSCODE/AUTH06/AUTH06_BCBCTI_GENUINE.json`](../../VSCODE/AUTH06/AUTH06_BCBCTI_GENUINE.json) or from its
  inputs.
- [AUTHORIZATION.txt](AUTHORIZATION.txt) is the owner's AUTH-06 text, verbatim, followed by the owner's decision
  line.

| Item | Value |
|---|---|
| Authorization | AUTH-06, decided by the owner on 12 December 2026 (decision line: "Owner decision (Hata Zeka, 12 December 2026, 09:44 CET): "mire opsioni 1"."). It allows exactly ONE BCBCTI submission, in option (b), with `ReconciliationFrequency=00:00:05` and `--track-timeout 420`, and no retry |
| Product setting | `VERITRACE_BCBCTI_WRITE_AUTHORIZATION` is capped at 500 characters by the product (`config.py`). It held a 306-character reference: the AUTH-06 heading and scope, plus the SHA-256 `260a72bf…` of `AUTHORIZATION.txt`. The intent stores that text |
| Code | Tag `veritrace-challenge3-submission-v4` (object `2479f8d`) → commit `ae97db9c98094c4f6dabc9945940d943d66050f7`, product tree `7f7398a26fe663cdd526a3c17b481db8268e1761`. This tree is regression-tested in [INTEGRATION_OPTIONAL](../../INTEGRATION_OPTIONAL/README.md) (IO4) |
| BCBCTI | `ghcr.io/compellio/bcbcti@sha256:8c486b99d43bd9d27e0ee69d47a02c1eb8b9a6c72e05387f488ae5fb5d00e03d`, revision `44f6ecc`, run from its digest-verified image rootfs (image user 1654). It ran in Production on `127.0.0.1:18080`, with the image's own environment, the `bcbcti` service settings of `infrastructure/compellio/bcbcti-lab/compose.yaml`, and `BCBCTI__Ingestion__ReconciliationFrequency=00:00:05`. Its Registry was the in-fixture Registry; storage was on the tmpfs |
| Registry | `ghcr.io/compellio/dcap-web@sha256:3784b77c…69b7`, launched as in AUTH-02, AUTH-03 and AUTH-05: image user 1654, `127.0.0.1:26060`, Production |
| Chain | Anvil 1.5.1, binary sha256 `b47362d2…a9f738`, chain 31337, genesis `0xbc439e48…4fca121` |
| Isolation | VERITRACE-MEC06-TEST fixture: unshared network, PID and mount namespaces, loopback only, tmpfs. VERITRACE-LAB was Stopped before and after |
| Contract check | Done in the same run, before any write. The Production instance answers 404 for `/openapi/v1.json`, so a probe-only Development instance of the same image served it. That instance's Registry URL was a closed port, and it was stopped before `lab-up.sh`. CTI01, CTI02 and CTI03 are equal to `docs/evidence/P03.09/BCBCTI_OPENAPI.json`. The live document's sha256 (`bd0d8bae…`) is the same as in AUTH-05. `GET /api/collections` returned the collection `1e9a75e0-0a6b-412f-a445-fb050f3523b7` |
| Product | `lab-up.sh fresh --registry http://127.0.0.1:26060 --rpc http://127.0.0.1:28545 --expect-genesis <block 0>`, with `bcbcti.env` set to `GENUINE_LAB`, `http://127.0.0.1:18080`, that collection, `WRITE_ENABLED=true` and `WRITE_AUTHORIZATION`. No product commitment was requested. The laboratory stayed up until the driver returned |
| Submission | Intent `653462e2-25eb-4752-96ba-7c18ffa0d5bd`; indicator `indicator--96b271db-dd98-498a-b590-4a2d4edcab5c`, for a reserved `.invalid` domain. Dispatched at 09:23:42Z: upstream HTTP 202, `external_writes=1`, status id `82e7e955-c930-49ed-8f09-ed9c882bd61a`. A second dispatch returned 409 |
| Tracking | Step 6a, PASS: `MANIFEST_PENDING` after 1 round (0.5 s) of the allowed 420 s |
| Reconciliation | Step 6b, PASS: read-only, manifest complete (1 page). BCBCTI listed the exact version on 09:23:46.73Z, with `x_bcbcti_registry_tar_id` `urn:tar:eip155.31337:0x5fbdb2315678afecb367f032d93f642f64180aa3`, `x_bcbcti_registry_version_id` 1 and receipt `7d6a7212-e8e8-4d10-ab4b-2923ef083379`. Binding `INDETERMINATE` / `OBSERVED_PENDING_M12_REGISTRY_AND_CHAIN_VERIFICATION` |
| After-run reads | Status 200, `complete`, 1 success, 0 pending. Manifest 200, with the one object above. The Registry storage holds 2 files, and BCBCTI's storage 5 |
| Write settings | After the run, the `VERITRACE_BCBCTI_WRITE_*` lines were removed from `bcbcti.env` and `app.env`; 0 remain in each |
| AUTH-06 balance | The allowance was exactly ONE submission and the one TAR BCBCTI creates for it. One submission was dispatched; the chain shows 1 transaction and 1 contract creation (0 before). **0 remain.** No retry |
| Rehearsal | `AUTH06_REHEARSAL`: the same laboratory, with `lab/bcbcti_double.py` as the upstream. `--require-genuine` stopped at step 3b with the intent PREPARED and 0 external writes. The procedure without the flag ran 10 steps with 0 failures. The chain showed 0 contract creations |
| Protected state | The WP8, AUTH-03, AUTH-04 and AUTH-05 records and markers were hashed before and after the run and are unchanged |

## Limitations

- **TAR not verified.** The binding is `INDETERMINATE` (M12 pending). The TAR ID comes from BCBCTI's manifest. The
  contract creation on the chain was counted. Neither was read back from the Registry or verified on chain, so the
  record does not show that the manifest's TAR is the contract the chain shows.
- **Object artifact.** The product's read of the object's content address on BCBCTI (`GET /objects/<token>.json`)
  returned 404 with an empty body: `UNAVAILABLE`, scope "object artifact only". The laboratory's public storage URL
  is the placeholder `https://cti-storage.example.invalid/`.
- **Reconciliation cycle.** It was set to 5 s for this run. The image's Production default is 5 minutes. With that
  default, a reader would see `STATUS_PENDING` for up to 5 minutes, as in AUTH-05.
- **Chain.** This is a local Anvil chain with the laboratory policy: not a testnet, and not production finality.
- **OpenAPI source.** The OpenAPI document came from a probe-only Development instance of the same image. The
  submitting instance ran in Production.
- **Raw outputs** stay in a private archive (`privateArchiveSha256` in the harness record) and are not published.
- **Status.** This is laboratory evidence. It is not formal acceptance, and no gate is set.

`SHA256SUMS` in this directory covers `AUTHORIZATION.txt`, `README.md` and `RUN_CONTEXT.json`.
