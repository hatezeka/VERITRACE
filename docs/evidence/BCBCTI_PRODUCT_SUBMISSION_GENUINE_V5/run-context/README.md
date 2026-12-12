# Run context of the AUTH-08 BCBCTI product submission on v5

The parent directory holds the output of `product/scripts/bcbcti_submission_run.py` exactly as it was written
(`steps.jsonl`, `summary.json`), with a README and `SHA256SUMS`. This directory adds the context the script does not
capture:
- Every value in [RUN_CONTEXT.json](RUN_CONTEXT.json) is copied from the harness record
  [`docs/evidence/VSCODE/AUTH08/AUTH08_BCBCTI_GENUINE.json`](../../VSCODE/AUTH08/AUTH08_BCBCTI_GENUINE.json) or from its
  inputs.
- [AUTHORIZATION.txt](AUTHORIZATION.txt) is the AUTH-08 text from `VSCODE_V5_PROMPT.md`, verbatim, followed by the
  owner's reply line.

## Authorization and code

| Item | Value |
|---|---|
| Authorization | AUTH-08. The owner replied "po" in the VS Code chat on 12 December 2026 at 15:45 CET, in answer to the exact text. It allows exactly ONE BCBCTI submission, in option (b), with `ReconciliationFrequency=00:00:05` and `--track-timeout 420`, and no retry |
| Product setting | `VERITRACE_BCBCTI_WRITE_AUTHORIZATION` is capped at 500 characters by the product (`config.py`). It held a 306-character reference: the AUTH-08 heading and scope, plus the SHA-256 `7f9b5f4b…` of `AUTHORIZATION.txt`. The intent stores that text |
| Code | Tag `veritrace-challenge3-submission-v5` (object `7563b6e`) → commit `6ed1c4e1411846271fe24874f62095b020c2d3a1`, product tree `c7abf8c3a03fa63374d283c0a229e90ad6d77201`. This tree is regression-tested in [INTEGRATION_V5](../../INTEGRATION_V5/README.md) (IO5) |

## Laboratory

| Item | Value |
|---|---|
| BCBCTI | `ghcr.io/compellio/bcbcti@sha256:8c486b99d43bd9d27e0ee69d47a02c1eb8b9a6c72e05387f488ae5fb5d00e03d`, revision `44f6ecc`. Launched as in AUTH-06: from its digest-verified image rootfs as image user 1654, in Production on `127.0.0.1:18080`, with the `bcbcti` compose service settings and `BCBCTI__Ingestion__ReconciliationFrequency=00:00:05`. Its Registry was the in-fixture Registry; storage was on the tmpfs |
| Registry | `ghcr.io/compellio/dcap-web@sha256:3784b77c…69b7`: image user 1654, `127.0.0.1:26060`, Production |
| Chain | Anvil 1.5.1, binary sha256 `b47362d2…`, chain 31337, genesis `0x735278c8…75b28` |
| Product laboratory | `lab-up.sh fresh --registry http://127.0.0.1:26060 --rpc http://127.0.0.1:28545 --expect-genesis <block 0>`, the same genuine Registry and Anvil as BCBCTI. This is what lets the product resolve and bind BCBCTI's TAR. `bcbcti.env` was set to `GENUINE_LAB`, `http://127.0.0.1:18080`, the collection, `WRITE_ENABLED=true` and `WRITE_AUTHORIZATION`. No product commitment was requested |
| Isolation | VERITRACE-MEC06-TEST fixture: unshared network, PID and mount namespaces, loopback only, tmpfs. VERITRACE-LAB was Stopped before and after |
| Contract check | Done in the same run, before any write, as in AUTH-06. CTI01, CTI02 and CTI03 are equal to `docs/evidence/P03.09/BCBCTI_OPENAPI.json`. The live document's sha256 (`bd0d8bae…`) is the same as in AUTH-05 and AUTH-06. The OpenAPI came from a probe-only Development instance whose Registry URL was a closed port; it was stopped before `lab-up.sh`. `GET /api/collections` returned 200 and the collection `1e9a75e0-0a6b-412f-a445-fb050f3523b7` |

## Submission and binding

| Item | Value |
|---|---|
| Submission | Intent `2c1c6bb4-da31-4374-92b2-34704c6871ea`; indicator `indicator--fe7a7f05-bbb7-4620-a542-a5a89815fa2f`, for a reserved `.invalid` domain, version `2026-12-12T14:46:29.000Z`. Dispatched at 14:46:29.74Z: upstream HTTP 202, `external_writes=1`, status id `f37638f1-344e-4d47-975f-aa2893e58bdf`. A second dispatch returned 409 |
| Tracking | Step 6a, PASS: `MANIFEST_PENDING` after 1 round (0.5 s) of the allowed 420 s |
| Manifest | Read-only, manifest complete (1 page). BCBCTI listed the exact version at 14:46:34.34Z, with TAR `urn:tar:eip155.31337:0x5fbdb2315678afecb367f032d93f642f64180aa3`, version 1, receipt `35e870c2-ec80-4978-9e8a-0d739b2c9557` |
| Binding (step 6b, PASS) | **`VERIFIED` / `M12_REGISTRY_AND_CHAIN_VERIFIED`**. `binding.m12`, in full in RUN_CONTEXT.json, is summarized below |
| After-run reads | Status 200, `complete`, 1 success, 0 pending. Manifest 200, with the one object above. The Registry storage holds 2 files, and BCBCTI's storage 5 |
| Write settings | After the run, the `VERITRACE_BCBCTI_WRITE_*` lines were removed from `bcbcti.env` and `app.env`; 0 remain in each |
| AUTH-08 balance | The allowance was exactly ONE submission and the one TAR BCBCTI creates for it. One submission was dispatched; the chain shows 1 transaction and 1 contract creation (0 before). **0 remain.** No retry |

`binding.m12`:

| Field | Value |
|---|---|
| `result` | `VERIFIED` |
| `reason` | `M12_REGISTRY_AND_CHAIN_VERIFIED` |
| `classification` | `VERIFIED_INTEGRITY` |
| `upstream_kind` | `GENUINE_LAB` |
| `tar_id` | `urn:tar:eip155.31337:0x5fbdb2315678afecb367f032d93f642f64180aa3` |
| `registry_version` | 1 |
| `receipt_id` | `35e870c2-ec80-4978-9e8a-0d739b2c9557` |
| `payload_sha256` | `c168d4e5b1941065ba4f22de202de1c2c2fa69d0bb7840610da6dfba32b79c5a` |
| `wrapper` | `stixBundle`, 1 artifact, 1 object reference, no problem |
| `registry` | `MATCH`, no problems. `receipt_route_matches: true`, `version_raw_matches_payload: true`, history `[c168d4e5…]` |
| `chain` | `BOUND`. `MATCHES_PINNED_CODE`, code sha256 `20f41f90…5d29`, block 1, block hash `0x28839959…d1db`, chain index 0 |

## Rehearsal and protected state

**Rehearsal (`AUTH08_REHEARSAL`).** It ran in the same laboratory, with `lab/bcbcti_double.py` as the upstream and
without `--registry`. Pointing the double at the genuine Registry would have created a TAR, which is a write.
- `--require-genuine` stopped at step 3b, with the intent PREPARED and 0 external writes.
- The procedure without the flag passed steps 1–6a.
- Step 6b alone failed, as designed: `INDETERMINATE`, with m12 `TAR_ID_MALFORMED`. The double's placeholder TAR is
  not a TAR of the genuine Registry, and M12 did not verify it.
- The chain showed 0 contract creations.
- The `VERIFIED_SIMULATED` path is covered by IO5 (`IO5_BCBCTI_M12`).

**Protected state.** The WP8 and AUTH-03 to AUTH-07 records and markers were hashed before and after the run and are
unchanged.

## Limitations

- **TAR versions.** The binding covers TAR version 1, the CREATE, on the configured chain. A later TAR version
  (BCB-05) would be reported `INDETERMINATE`, not judged.
- **Chain.** This is a local Anvil chain 31337 under `LAB_ANVIL_INCLUSION`: not a testnet, and not production
  finality.
- **Object artifact.** The product's read of the object's content address on BCBCTI (`GET /objects/<token>.json`)
  returned 404 with an empty body: `UNAVAILABLE`. That sub-check's scope label
  (`OBJECT_ARTIFACT_ONLY_OUTER_TAR_AND_CHAIN_NOT_VERIFIED`) describes the artifact read alone. The TAR binding does
  not depend on it, because it checks the Registry's stored wrapper bytes against the tenant's object digest.
- **Reconciliation cycle.** It was set to 5 s for this run. The image's Production default is 5 minutes.
- **OpenAPI source.** The OpenAPI document came from a probe-only Development instance of the same image. The
  submitting instance ran in Production.
- **Raw outputs** stay in a private archive (`privateArchiveSha256` in the harness record) and are not published.
- **Status.** This is laboratory evidence. It is not formal acceptance, and no gate is set.

`SHA256SUMS` in this directory covers `AUTHORIZATION.txt`, `README.md` and `RUN_CONTEXT.json`.
