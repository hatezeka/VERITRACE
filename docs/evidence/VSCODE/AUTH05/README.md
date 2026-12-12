# AUTH-05: harness records of run B (BCBCTI product submission, option (b))

The published record is [`../../BCBCTI_PRODUCT_SUBMISSION_GENUINE/`](../../BCBCTI_PRODUCT_SUBMISSION_GENUINE/README.md).
Its result is **PARTIAL**:
- one genuine BCBCTI submission was accepted (HTTP 202, `external_writes=1`, second dispatch 409);
- the chain shows 1 contract creation;
- status and manifest were not reconciled within the run.

## Records

| Record | Run | Result |
|---|---|---|
| `AUTH05_REHEARSAL.json` | Rehearsal on tag v3. Genuine Anvil, Registry and BCBCTI are started, but BCBCTI is used read-only: the contract check and `GET /api/collections`. The product's upstream is `lab/bcbcti_double.py` | PASS. The CTI01–CTI03 contract check matched. `--require-genuine` stopped at step 3b with 0 external writes. The procedure ran 10 steps with 0 failures. The chain showed 0 contract creations |
| `AUTH05_BCBCTI_GENUINE.json` | The one genuine run under AUTH-05. Marker `GENUINE_RUN_ATTEMPTED_AUTH05` (it refuses a second invocation) | FAIL (exit 50), published as PARTIAL. Steps 1a–5b passed, and 6a and 6b failed (see the record's README). The chain went from 0 to 1 contract creation. The WRITE lines were removed afterwards |

Both records name:
- the candidate (`afda8e2`, product tree `4d2a7ba`) and the provenance clone;
- the input and tool digests;
- the WSL states before and after, which were Stopped, Stopped;
- the WP8 and AUTH-03 records and markers, hashed before and after (`protectedUnchanged: true`).

The private archive of raw outputs (`privateArchiveSha256`) is not published.

## Tools

| File | sha256 | Role |
|---|---|---|
| `tools/auth05_run.py` | `be01dbdf…` | The harness of the genuine run. It imports `auth03_run.py` (`333bce53`, [`../AUTH03/tools/`](../AUTH03/tools/auth03_run.py)) for the provenance clone and the staging of the Registry image and Anvil |
| `tools/history/auth05_run.r1.py` | `65d79c29…` | The harness version that ran the rehearsal. It differs in one line, `write_authorization_reference`: r1 hashed the text without its final newline, and the current version hashes the AUTHORIZATION.txt file (text + newline). The rehearsal does not use that function |
| `tools/bprobe.py` | `f5dc5c63…` | The read-only OpenAPI comparison (CTI01–CTI03) and the collections reader |

## Known gap in the harness

The harness did not set `BCBCTI__Ingestion__ReconciliationFrequency`. The image's Production value, `00:05:00`,
applied. The earlier P04.02.01 and P04.02.02 laboratories set `00:00:05`. The harness also stopped the laboratory
about 70 s after the dispatch. This is the likely, unconfirmed, cause of the unreconciled status and manifest. No
further submission is authorized (AUTH-06 is not granted).
