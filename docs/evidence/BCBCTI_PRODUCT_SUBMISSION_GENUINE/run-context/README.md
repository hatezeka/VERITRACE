# Run context of genuine run B (AUTH-05, BCBCTI product submission): PARTIAL

The parent directory holds the output of `product/scripts/bcbcti_submission_run.py` exactly as it was written
(`steps.jsonl`, `summary.json`), with a README and `SHA256SUMS`. This directory adds the context the script does
not capture. Every value in [RUN_CONTEXT.json](RUN_CONTEXT.json) is copied from the harness record
[`docs/evidence/VSCODE/AUTH05/AUTH05_BCBCTI_GENUINE.json`](../../VSCODE/AUTH05/AUTH05_BCBCTI_GENUINE.json) or from its
inputs. [AUTHORIZATION.txt](AUTHORIZATION.txt) is the owner's AUTH-05 text, verbatim.

| Item | Value |
|---|---|
| Authorization | AUTH-05, decided by the owner on 11 December 2026: exactly ONE BCBCTI submission, option (b), no retry. Publication as a partial result decided by the owner after the run |
| Product setting | `VERITRACE_BCBCTI_WRITE_AUTHORIZATION` is capped at 500 characters by the product (`config.py`). It held a 285-character reference: the AUTH-05 heading and scope, plus the SHA-256 `a8852fe1…` of `AUTHORIZATION.txt`. The intent stores that text |
| Code | Tag `veritrace-challenge3-submission-v3` (object `445c5ba`) → commit `afda8e251f307017cf877fd81fe086673dca7727`, product tree `4d2a7bab2d009e5d36e7e999570aa5854712fe7b`. This tree is regression-tested in [INTEGRATION_OPTIONAL](../../INTEGRATION_OPTIONAL/README.md) (IO3) |
| BCBCTI | `ghcr.io/compellio/bcbcti@sha256:8c486b99d43bd9d27e0ee69d47a02c1eb8b9a6c72e05387f488ae5fb5d00e03d`, revision `44f6ecc`, from its digest-verified image rootfs (image user 1654). It ran in Production on `127.0.0.1:18080`, with the image's own environment and the `bcbcti` service settings of `infrastructure/compellio/bcbcti-lab/compose.yaml`. Its Registry was the in-fixture Registry; storage was on the tmpfs. `ReconciliationFrequency` was not set, so the image's `00:05:00` applied |
| Registry | `ghcr.io/compellio/dcap-web@sha256:3784b77c…69b7`, the same launch as AUTH-02 and AUTH-03: image user 1654, `127.0.0.1:26060`, Production |
| Chain | Anvil 1.5.1, binary sha256 `b47362d2…a9f738`, chain 31337, genesis `0xfcc7acfa…ae92c33` |
| Isolation | VERITRACE-MEC06-TEST fixture: unshared network, PID and mount namespaces, loopback only, tmpfs. VERITRACE-LAB was Stopped before and after. The retained Windows-native laboratory (option (a)) was not used |
| Contract check | Done in the same run, before any write. The Production instance answers 404 for `/openapi/v1.json`. A probe-only Development instance of the same image served it; that instance's Registry URL was a closed port, and it was stopped before `lab-up.sh`. CTI01, CTI02 and CTI03 (paths, parameters, request and response media types) are equal to `docs/evidence/P03.09/BCBCTI_OPENAPI.json` and are listed in `docs/integrations/BCBCTI_API_CONTRACTS.md`. The rehearsal found one document difference, `servers[0].url` (the probe port). `GET /api/collections` gave the collection `1e9a75e0-0a6b-412f-a445-fb050f3523b7` |
| Product | `lab-up.sh fresh --registry http://127.0.0.1:26060 --rpc http://127.0.0.1:28545 --expect-genesis <block 0>`, with `bcbcti.env` set to `GENUINE_LAB`, `http://127.0.0.1:18080`, that collection, `WRITE_ENABLED=true` and `WRITE_AUTHORIZATION`. No product commitment was requested |
| Submission | Intent `60668c81-…`; indicator `indicator--2ba53516-3d00-4b55-bc88-a43807f1d03d` for a reserved `.invalid` domain. Dispatched at 23:21:03Z: upstream HTTP 202, `external_writes=1`, status id `e352ce13-b278-44db-b63f-a5974e0d2e98`. A second dispatch returned 409 |
| Tracking | 10 status polls, 2 s apart: the state stayed `STATUS_PENDING` (step 6a, FAIL) |
| Reconciliation | 23:22:12Z, read-only, manifest complete (1 page). The exact version was not yet listed in BCBCTI's manifest at the time of the read, while BCBCTI status was pending. The product reports this as `MISSING NO_MANIFEST_ENTRY` (step 6b, FAIL) |
| After-run reads | Status 200, `pending`, 1 pending item with `x_bcbcti_registry_receipt_id` `faf6071b-9946-4a95-b266-f939f9737009`. Manifest 200 `{}`. The Registry storage holds 2 files, BCBCTI storage 4 |
| Write settings | After the run, the `VERITRACE_BCBCTI_WRITE_*` lines were removed from `bcbcti.env` and `app.env` (0 left in each) |
| AUTH-05 balance | The allowance was exactly ONE submission and the one TAR BCBCTI creates for it. One submission was dispatched; the chain shows 1 transaction and 1 contract creation (0 before). **0 remain.** No retry |
| Rehearsal | `AUTH05_REHEARSAL`, the same laboratory with `lab/bcbcti_double.py` as the upstream. `--require-genuine` stopped at step 3b with the intent PREPARED and 0 external writes. The procedure without the flag ran 10 steps with 0 failures. The chain showed 0 contract creations |

## Likely cause (unconfirmed)

- BCBCTI ran in Production, where `ReconciliationFrequency` is `00:05:00` (`app/appsettings.json` of the image).
- The laboratory was stopped about 70 s after the dispatch: dispatch at 23:21:03Z, last read at 23:22:12Z.
- The earlier P04.02.01 laboratory set `BCBCTI__Ingestion__ReconciliationFrequency` to `00:00:05`
  ([`../../P04.02.01/LIFECYCLE.jsonl`](../../P04.02.01/LIFECYCLE.jsonl)). P04.02.02 and
  `docs/integrations/runtime/LAB_RUNBOOK.md` use the same value. The AUTH-05 harness did not set it.
- `bcbcti_submission_run.py` tracks status for 10 × 2 s only.

BCBCTI logged at Information level, which shows no ingestion detail. The laboratory's tmpfs no longer exists, so
the cause cannot be checked further.

## Limitations

- **No reconciliation.** Status and manifest were not reconciled within the run. No TAR ID, TAR version or manifest
  extension (`x_bcbcti_registry_tar_id`, `x_bcbcti_registry_version_id`) was observed.
- **TAR not verified.** The contract creation on the chain was counted but not read back or verified. No M12
  Registry and chain verification of that TAR exists.
- **Chain.** This is a local Anvil chain with the laboratory policy: not a testnet, and not production finality.
- **OpenAPI source.** The OpenAPI document came from a probe-only Development instance of the same image. The
  submitting instance ran in Production.
- **Raw outputs** stay in a private archive (`privateArchiveSha256` in the harness record) and are not published.
- **Status.** This is laboratory evidence. It is not formal acceptance, and no gate is set.

`SHA256SUMS` in this directory covers `AUTHORIZATION.txt`, `README.md` and `RUN_CONTEXT.json`.
