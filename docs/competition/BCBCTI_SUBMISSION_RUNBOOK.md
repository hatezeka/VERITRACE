# BCBCTI product submission (CAP-17-01)

Status: **implemented and tested against the labelled TEST DOUBLE only.** The genuine run happens on the owner's
machine, against the patched BCBCTI laboratory used in P04.02.02, after the owner has written an authorization.

## Flow

| Step | Route | Role (P07 matrix) | Result |
|---|---|---|---|
| Prepare | `POST /api/v1/cti/objects/{key}/bcbcti-submissions` `{upstream_collection}` | ACT-CTI (`CAP-17-01 request`) | `PREPARED` with the frozen RFC 8785 envelope `{"objects":[object]}`. It is `BLOCKED` when the version is not TLP:CLEAR (TLP:RED is never submitted), not ACTIVE, not admissible as STIX 2.1, or when the upstream collection is not in the verified profile. |
| Approve | `POST /api/v1/bcbcti/submissions/{id}/approval` `{reason, expected_revision}` | ACT-CUSTODIAN or ACT-ORG-ADMIN (`approve`); never the requester | `QUEUED`, carrying the recorded owner authorization, when writes are enabled. Otherwise `BLOCKED GENUINE_WRITE_NOT_AUTHORIZED`. |
| Dispatch | `POST /api/v1/bcbcti/submissions/{id}/dispatch` | ACT-WORKER or ACT-INTEGRATION (`execute`); never the requester or the approver | Exactly one write: `POST /api/collections/{id}/objects` with the TAXII 2.1 media type, on loopback only. The write is counted and committed before it is sent. A timeout gives `AMBIGUOUS DISPATCH_OUTCOME_UNKNOWN_NO_RESEND`. A second dispatch returns 409. The database refuses a second write. |
| Track | `POST /api/v1/bcbcti/submissions/{id}/status-tracking` | `bcbcti.status.execute` | Read-only status polling. A success gives `MANIFEST_PENDING`. |
| Reconcile | `POST /api/v1/cti/objects/{key}/bcbcti-reconciliation` | ACT-CTI | Read-only check of the manifest, the content-addressed artifact and (BCB-03) the manifest entry's TAR via the Registry and the chain. `VERIFIED` only on a genuine BCBCTI, Registry and chain; `VERIFIED_SIMULATED` against a TEST DOUBLE. |
| Read | `GET /api/v1/bcbcti/submissions/{id}` | `CAP-17-02 read` (ACT-CTI, ACT-AUDITOR) | Tenant- and collection-scoped. |

Writes are off by default. Turning them on needs both `VERITRACE_BCBCTI_WRITE_ENABLED=true` and
`VERITRACE_BCBCTI_WRITE_AUTHORIZATION=<who, when, how many submissions>`. A recorded replay can never write.

## Genuine run (owner's machine)

1. **Write the authorization first.** It covers exactly **one** BCBCTI submission of one synthetic TLP:CLEAR
   indicator. That submission creates one TAR through the BCBCTI laboratory's own Registry and chain.
2. Start the patched BCBCTI laboratory exactly as for P04.02.02. In that run it was at `http://127.0.0.1:18080`
   with collection `1e9a75e0-0a6b-412f-a445-fb050f3523b7`. Set its reconciliation cycle as P04.02.01 did
   (`BCBCTI__Ingestion__ReconciliationFrequency=00:00:05`, [LAB_RUNBOOK](../integrations/runtime/LAB_RUNBOOK.md)).
   See "Reconciliation cycle" below.
3. Create `$LAB_DIR/bcbcti.env`. `lab-up.sh` accepts only `VERITRACE_BCBCTI_*` keys:
   ```
   VERITRACE_BCBCTI_BASE_URL=http://127.0.0.1:18080
   VERITRACE_BCBCTI_UPSTREAM_KIND=GENUINE_LAB
   VERITRACE_BCBCTI_COLLECTIONS=1e9a75e0-0a6b-412f-a445-fb050f3523b7
   VERITRACE_BCBCTI_WRITE_ENABLED=true
   VERITRACE_BCBCTI_WRITE_AUTHORIZATION=<owner text: who, when, ONE submission>
   ```
4. Run `scripts/lab-up.sh start`, or `fresh` with the usual Registry arguments, so that `app.env` picks the file up.
5. Run the submission:
   `PYTHONPATH=src VERITRACE_ENV_FILE=$LAB_DIR/app.env python3 scripts/bcbcti_submission_run.py --credentials $LAB_DIR/credentials.json --upstream-collection 1e9a75e0-0a6b-412f-a445-fb050f3523b7 --out ../docs/evidence/BCBCTI_PRODUCT_SUBMISSION_GENUINE --require-genuine`
   The script never retries a write. If a step fails, report `steps.jsonl` as it is. Keep BCBCTI, its Registry
   and chain running until the script has returned: it tracks status for up to `--track-timeout` seconds
   (default 420).
6. Afterwards, remove the two `WRITE_*` lines from `bcbcti.env` and restart.

## Reconciliation cycle (learned from AUTH-05, 11 Dec)

BCBCTI answers the submission with 202 and a status that stays `pending` (with an
`x_bcbcti_registry_receipt_id`) until its reconciliation pass. Only that pass completes the status and lists the
object in the collection manifest; before it, the manifest can be `{}`. In AUTH-05 BCBCTI ran in Production, whose
`appsettings.json` sets the pass to every 5 minutes (as read by VS Code from the image). The product tracked for
about 70 s and the laboratory was then stopped, so steps 6a and 6b failed without a defect in BCBCTI.

Now:
- `bcbcti_submission_run.py` tracks, read-only, until the status leaves `STATUS_PENDING` or `--track-timeout`
  (default 420 s, longer than the 300 s Production cycle), every `--track-interval` (5 s). Step 6a records the
  rounds and seconds.
- A reconciliation that finds no manifest entry while this tenant's own write-once submission of that exact
  version is still `STATUS_PENDING` reports `INDETERMINATE` / `UPSTREAM_SUBMISSION_PENDING` with the submission's
  intent id, not `MISSING`. Absence from a complete manifest without such a pending submission stays `MISSING`.
- Prefer the 5-second cycle of step 2; the longer timeout covers a BCBCTI left at its Production default.

Rehearse with the TEST DOUBLE's cycle: `python3 lab/bcbcti_double.py --port 18081 --reconcile-after 300`.
Evidence: [CLOUD_OPTIONAL/BCBCTI_RECONCILE_WAIT](../evidence/CLOUD_OPTIONAL/BCBCTI_RECONCILE_WAIT/README.md).

## Where it can run (learned from the WP8 genuine run, 10 Dec)

The P04.02.02 BCBCTI build is the Windows-native, compatibility-patched laboratory. The WP8 harness runs the
product in a Linux fixture with an **unshared network namespace (loopback only)**, so the product there cannot
reach a Windows-native BCBCTI on `127.0.0.1:18080`. Before the genuine submission, the owner and VS Code must
choose one of these:

- **(a)** Run the product where it can reach the native BCBCTI on loopback. This touches the retained native
  laboratory, which AUTH-02 excluded, so it needs a new authorization that says so.
- **(b)** Build and start BCBCTI inside the same fixture namespace.

In both cases BCBCTI writes its own TAR through its own Registry and chain. Count that TAR in the authorization.

## TAR binding (BCB-03 and BCB-04, added for v5)

**Before.** Up to v4, reconciliation stopped at `INDETERMINATE` / `OBSERVED_PENDING_M12_REGISTRY_AND_CHAIN_VERIFICATION`.
It did so even when the manifest named a real TAR (AUTH-06).

**Now.** `veritrace/bcbcti_m12.py` takes the manifest entry's TAR identifier, version and receipt and checks them,
read-only:

1. The TAR must be on the configured chain at version 1. Other chains and later versions are not judged.
2. It reads `GET /api/v1/TAR/version/raw/{tar}:1`. Genuine BCBCTI stores a `stixBundle` wrapper whose one STIX
   `artifact` carries Base64(SHA-256(RFC 8785 object)). That value must be this tenant's stored object digest.
3. It runs the gateway's own MEC04 observation on those raw bytes:
   - Registry version raw, receipt and receipt raw, against the manifest's TAR id, version and receipt;
   - chain: pinned genesis, runtime and creation code, `Updated(0, SHA-256(raw bytes))`, `getChecksum(0)`,
     receipt and transaction.

| Result | When |
|---|---|
| `VERIFIED` | Every check passed, and BCBCTI, the Registry and the chain are genuine |
| `VERIFIED_SIMULATED` | Every check passed against a TEST DOUBLE |
| `FAILED` | The TAR does not reference the object, is not a `stixBundle`, or the Registry or chain contradicts the manifest |
| `INDETERMINATE` | The evidence cannot be completed, with the reason in `binding.m12.reason` |

Both assumptions in step 2 were checked on the genuine P04.02 recording:

- the stored wrapper's SHA-256 is the on-chain checksum `0x4499fa0c…dfe6`;
- the wrapper's artifact hash `62Ecdhc6…` is VERITRACE's RFC 8785 digest of the submitted object.

Step 6b of `bcbcti_submission_run.py` now requires `VERIFIED` on a genuine laboratory, or `VERIFIED_SIMULATED`
against a TEST DOUBLE.

**Rehearsal.** `python3 lab/bcbcti_double.py --port 18091 --reconcile-after 5 --registry http://127.0.0.1:26061`.
With `--registry`, the BCBCTI TEST DOUBLE creates each TAR in the lab's Registry TEST DOUBLE in the genuine wrapper
shape.

Evidence: [CLOUD_OPTIONAL/V5_BCB03_TESTNET](../evidence/CLOUD_OPTIONAL/V5_BCB03_TESTNET/README.md).

## Limits

- The status, manifest and artifact checks are BCBCTI-level evidence. The TAR binding (above) covers version 1 (the
  CREATE) on the configured chain. A later TAR version (BCB-05) is reported `INDETERMINATE`, not judged.
- The genuine laboratory chain is the local Anvil chain 31337 under `LAB_ANVIL_INCLUSION`, not production finality.
- TLP:RED stays `BLOCKED`. No other classification but TLP:CLEAR can be submitted.
