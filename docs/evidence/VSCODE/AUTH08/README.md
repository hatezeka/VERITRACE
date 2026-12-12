# AUTH-08: harness records of the BCBCTI product submission on v5 (option (b))

The published record is [`../../BCBCTI_PRODUCT_SUBMISSION_GENUINE_V5/`](../../BCBCTI_PRODUCT_SUBMISSION_GENUINE_V5/README.md).
Its result is 10 steps with 0 failures:
- one genuine BCBCTI submission was accepted (HTTP 202, `external_writes=1`; the second dispatch got 409);
- the chain shows 1 contract creation;
- BCBCTI's manifest lists the exact version with its TAR ID;
- VERITRACE resolved that TAR via the genuine Registry and bound it to the chain: `VERIFIED` /
  `M12_REGISTRY_AND_CHAIN_VERIFIED` (BCB-03).

## Records

| Record | Run | Result |
|---|---|---|
| `AUTH08_REHEARSAL.json` | Rehearsal on tag v5. Genuine Anvil, Registry and BCBCTI are started, but BCBCTI is used read-only, for the contract check and `GET /api/collections`. The product's upstream is `lab/bcbcti_double.py` without `--registry` | PASS. The CTI01–CTI03 contract check matched. `--require-genuine` stopped at step 3b with 0 external writes. The procedure passed steps 1–6a. Step 6b alone failed, as designed (`INDETERMINATE`, m12 `TAR_ID_MALFORMED`), because the double's placeholder TAR is not in the genuine Registry. The chain showed 0 contract creations |
| `AUTH08_BCBCTI_GENUINE.json` | The one genuine run under AUTH-08. The marker `GENUINE_RUN_ATTEMPTED_AUTH08` refuses a second invocation | PASS (exit 0): 10 steps, 0 failures, 6b `VERIFIED`. The chain went from 0 to 1 contract creation. The WRITE lines were removed afterwards |

Both records name:
- the candidate (`6ed1c4e`, product tree `c7abf8c3`) and the provenance clone;
- the input and tool digests;
- the WSL states before and after (Stopped, Stopped);
- the WP8 and AUTH-03 to AUTH-07 records and markers, hashed before and after (`protectedUnchanged: true`).

The private archive of raw outputs (`privateArchiveSha256`) is not published.

## Tools

| File | sha256 | Role |
|---|---|---|
| `tools/auth08_run.py` | `4ccf80a6…` | The harness of the rehearsal and the genuine run. It is derived from `auth06_run.py` (`2659418d`, [`../AUTH06/tools/`](../AUTH06/tools/auth06_run.py), unchanged). It imports `auth03_run.py` (`333bce53`, [`../AUTH03/tools/`](../AUTH03/tools/auth03_run.py)) |
| `bprobe.py` | `f5dc5c63…` | Unchanged; published in [`../AUTH05/tools/bprobe.py`](../AUTH05/tools/bprobe.py) |

`auth08_run.py` differs from `auth06_run.py` in these points:
- it requires tag v5 and the IO5-tested product tree;
- it writes the record to `../docs/evidence/BCBCTI_PRODUCT_SUBMISSION_GENUINE_V5`;
- it uses the marker `GENUINE_RUN_ATTEMPTED_AUTH08`;
- it checks the AUTH-08 text, including the owner's reply line;
- it adds the AUTH-06 and AUTH-07 records and markers to the protected state;
- it changes the rehearsal acceptance, for the reason above. Steps 1–6a must pass, 6b alone must fail, and 6b must be
  neither `VERIFIED` nor `VERIFIED_SIMULATED`.

The fixture, the images, the compose environment (`ReconciliationFrequency=00:00:05`), `--track-timeout 420` and the
product laboratory are those of AUTH-06. On v5, the driver's step 6b itself requires `VERIFIED` against a genuine
laboratory.
