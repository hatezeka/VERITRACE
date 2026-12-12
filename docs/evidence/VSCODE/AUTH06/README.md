# AUTH-06: harness records of run B again (BCBCTI product submission, option (b))

The published record is [`../../BCBCTI_PRODUCT_SUBMISSION_GENUINE_V4/`](../../BCBCTI_PRODUCT_SUBMISSION_GENUINE_V4/README.md).
Its result is 10 steps with 0 failures:
- one genuine BCBCTI submission was accepted (HTTP 202, `external_writes=1`; the second dispatch got 409);
- the chain shows 1 contract creation;
- BCBCTI's manifest lists the exact version with its TAR ID;
- the binding is `INDETERMINATE` (M12 Registry and chain verification pending).

## Records

| Record | Run | Result |
|---|---|---|
| `AUTH06_REHEARSAL.json` | Rehearsal on tag v4. Genuine Anvil, Registry and BCBCTI are started, but BCBCTI is used read-only, for the contract check and `GET /api/collections`. The product's upstream is `lab/bcbcti_double.py` | PASS. The CTI01–CTI03 contract check matched. `--require-genuine` stopped at step 3b with 0 external writes. The procedure ran 10 steps with 0 failures. The chain showed 0 contract creations |
| `AUTH06_BCBCTI_GENUINE.json` | The one genuine run under AUTH-06. The marker `GENUINE_RUN_ATTEMPTED_AUTH06` refuses a second invocation | PASS (exit 0): 10 steps, 0 failures. The chain went from 0 to 1 contract creation. The WRITE lines were removed afterwards |

Both records name:
- the candidate (`ae97db9`, product tree `7f7398a`) and the provenance clone;
- the input and tool digests;
- the WSL states before and after (Stopped, Stopped);
- the WP8, AUTH-03, AUTH-04 and AUTH-05 records and markers, hashed before and after (`protectedUnchanged: true`).

The private archive of raw outputs (`privateArchiveSha256`) is not published.

## Tools

| File | sha256 | Role |
|---|---|---|
| `tools/auth06_run.py` | `2659418d…` | The harness of the rehearsal and the genuine run. It is derived from `auth05_run.py` ([`../AUTH05/tools/`](../AUTH05/tools/auth05_run.py), unchanged) and changes only what AUTH-06 names (listed below). It imports `auth03_run.py` (`333bce53`, [`../AUTH03/tools/`](../AUTH03/tools/auth03_run.py)) |
| `bprobe.py` | `f5dc5c63…` | Unchanged; published in [`../AUTH05/tools/bprobe.py`](../AUTH05/tools/bprobe.py) |

`auth06_run.py` differs from `auth05_run.py` in these points:
- it requires tag v4 and the IO4-tested product tree;
- it adds `BCBCTI__Ingestion__ReconciliationFrequency=00:00:05` to BCBCTI's environment;
- it passes `--track-timeout 420` to the driver;
- it writes the record to `../docs/evidence/BCBCTI_PRODUCT_SUBMISSION_GENUINE_V4`;
- it uses the marker `GENUINE_RUN_ATTEMPTED_AUTH06`;
- it checks the AUTH-06 text, including the owner's decision line;
- it adds the AUTH-04 and AUTH-05 records and markers to the protected state.
