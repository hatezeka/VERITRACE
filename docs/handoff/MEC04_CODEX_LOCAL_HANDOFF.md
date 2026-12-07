# MEC04 handoff to Codex Local: genuine validation of receipt, event, genesis and Registry binding

**Status at publication: all product-side and publication-side preconditions are met.** Codex Local may run
its single authorized **calibration TAR** and its single authorized **workflow TAR**, once it has confirmed
the local preconditions in §0 (authorization, a new disposable lab, a WSL2 or Linux runtime). If any abort
condition in §8 fires, stop.

Nothing in MEC04 has been run against the genuine Registry or Anvil. Every MEC04 result comes from the
labelled TEST DOUBLE. This handoff supersedes §4–§9 of the
[MEC03 handoff](MEC03_CODEX_LOCAL_GENUINE_RUNTIME_HANDOFF.md). The Windows limitations table in §1 of that
handoff still applies.

## 0. Identity and preconditions

| Item | Value |
|---|---|
| Branch | `claude/hopeful-ramanujan-wxxgeb` (published by MEC04.PUBLICATION, non-force) |
| Tested product commit | `70c3303212a12e1db5775e0ab60c2f7714320dfb` |
| Product tree identity | `git rev-parse <commit>:product` = **`520dd4d2f24f355c70e5e7b159a4118aca9f3e07`** |
| Publication commit | the branch head that contains this file; its product tree equals the one above (it is recorded in the publication report and the final publication result) |
| Parent of the MEC04 series | `798bf2bdfc1099ff20f7e0e92a080e30c314ea1c` |

Check the checkout before anything else:

```bash
git fetch origin && git checkout claude/hopeful-ramanujan-wxxgeb && git pull --ff-only
test "$(git rev-parse HEAD:product)" = 520dd4d2f24f355c70e5e7b159a4118aca9f3e07 && echo PRODUCT_TREE_OK
```

**Preconditions (stop if any is unmet):**

1. **Authorization.** The developer's existing local authorization covers exactly **one calibration TAR and
   one product workflow TAR**, on a **newly started disposable** native lab (`lab.py start`). No other
   intended TAR write is authorized.
   - Do not write to the historical block-29 lab.
   - Do not modify original Windows stores.
   - Do not perform shared Docker recovery.
   - Do not run `recovery_demo.py`, the UI walkthrough or `--registry-control` against the genuine lab; each
     of them writes more TARs.
2. **Product tree.** `PRODUCT_TREE_OK` printed (above).
3. **Regression first,** inside WSL2 Ubuntu 24.04 or Linux:
   `sudo -E PYTHONPATH=src python3 -m pytest -q tests` → **217 passed**. This runs against the TEST DOUBLE
   and is regression only.
4. **Single-TAR boundary.** `VERITRACE_BATCH_ANCHORING=false` must be set (§2). Readiness must report
   `registry.batch_anchoring: false` before each write.

## 1. Requirements

**Runtime:**

- Python 3.12 or later (validated: 3.13.18).
- **PostgreSQL 16.** The bootstrap uses PG16 `GRANT … WITH INHERIT FALSE, SET TRUE`. Use a dedicated
  cluster; never the HospitalFlow one.
- Packages, as validated (`product/requirements.lock`): `starlette==1.7.0 uvicorn==0.54.0 pydantic==2.13.5
  cryptography==50.0.1 pytest==9.1.1`. There is no hash-pinned lock: create and record one before installing
  (`pip-compile --generate-hashes`). `rfc8785==0.1.4` is optional and preferred.
- No other dependency. Node 22 and Playwright are needed only for the UI walkthrough, which must not run
  against the genuine lab.

**Database and migrations** (inside WSL2):

```bash
cd product && python3 -m venv /opt/vt && /opt/vt/bin/pip install -r <hash-pinned lock>
export PATH=/opt/vt/bin:$PATH LAB_DIR=/var/tmp/veritrace-lab
sudo -E scripts/lab-postgres.sh init         # loopback cluster on 55432; roles; secrets in $LAB_DIR/secrets.env (0600)
# lab-up.sh fresh runs: python3 -m veritrace db migrate   -> applies 0001, 0002, 0003 on a fresh database
# On an existing MEC03 database:  PYTHONPATH=src VERITRACE_ENV_FILE=$LAB_DIR/app.env python3 -m veritrace db migrate
#   -> applies only 0003. Edited 0001/0002 are refused as drift.
#   Check with: python3 -m veritrace db status   (expect head 3, current true, drift [])
```

## 2. Genuine upstream configuration (`$LAB_DIR/upstream.env`, mode 0600, no secrets)

```
VERITRACE_REGISTRY_BASE_URL=http://127.0.0.1:26060
VERITRACE_RPC_URL=http://127.0.0.1:28545
VERITRACE_CHAIN_ID=31337
VERITRACE_UPSTREAM_KIND=GENUINE_LAB
VERITRACE_REGISTRY_TIMEOUT_SECONDS=60
VERITRACE_GENESIS_HASH=<chain.genesisHash printed by `lab.py start` for THIS disposable run>
VERITRACE_CONFIRMATION_POLICY=LAB_ANVIL_INCLUSION
VERITRACE_MIN_CONFIRMATIONS=1
VERITRACE_BATCH_ANCHORING=false
# Added only after calibration (§4), never before:
# VERITRACE_EXPECTED_TAR_CODE_SHA256=20f41f90c9e8ce400f6a70943af2d304f4ce209772729c8e3ea41df238255d29
# VERITRACE_EXPECTED_CREATION_CODE_SHA256=e3da2f68b7e874d4d86914c579d5f07d2d2d11f3177c95ee80be1eacba736a08
# VERITRACE_CREATION_CODE_LENGTH=8690
```

**Trusted identity references.** Keep these four separate; none may be substituted for another.

| Reference | Value | Basis | Status |
|---|---|---|---|
| Genesis | `chain.genesisHash` from `lab.py start` (`chain_identity()` reads block 0 at provisioning) | provisioning record | must be copied, never learned; `veritrace registry observe-network` only compares |
| **Runtime** (deployed) code | 5,727 bytes, SHA-256 `20f41f90…5d29` | observed 34 times in genuine P04.02 / P04.02.01 | re-observe with `pin-code` before pinning |
| **Creation** code (constructor arguments excluded) | 8,690 bytes, SHA-256 `e3da2f68…6a08` | **source-derived only**, from `DCAPv2Definition.cs` at `compellio/DCAP.Web@341ddd7a9b171c89b0411ce63199cb0b41623379` | NOT_VERIFIED until `observe-creation` confirms it on the calibration TAR |
| Transaction, receipt, event, block | observed per commitment by the gateway and the verifier | runtime observation | never configured |

**Confirmation policy.** `LAB_ANVIL_INCLUSION` holds on chain 31337 only. The containing canonical block
counts as one confirmation, rechecked by block hash. It is **not production finality**. The verifier requires
it to be declared explicitly in trust.

**Key trust (tenant-scoped).** `lab-up.sh` exports one trust file per tenant:
`$LAB_DIR/trust.json` for `lab-alpha` and `$LAB_DIR/trust-lab-bravo.json` for `lab-bravo`. Every key carries
`tenant_scope: [<tenant id>]`. A key outside its scope is UNTRUSTED (`KEY_OUT_OF_SCOPE`); an unscoped key
authorizes nothing (`KEY_SCOPE_NOT_DECLARED`). Validity periods are **not** bound (open finding; PD-04 open).

## 3. Bring-up

```bash
sudo -E scripts/lab-up.sh fresh      # no --double: warns for every MEC04 pin still missing
curl -s -H 'Host: 127.0.0.1' http://127.0.0.1:8780/health/ready
```

Require all of the following:

- `registry.status == "UP"`, `genuine_compellio == true`, `test_double_observed == false`;
- `registry.batch_anchoring == false`;
- `chain_rpc.chain_id == 31337`;
- `chain_trust.genesis_observed == "MATCHES_PIN"` and `chain_trust.pins.genesis_hash == true`.

Before calibration, `runtime_code_sha256` and `creation_code_sha256` are `false`. That is expected.

## 4. Calibration TAR (the one authorized calibration write)

This procedure was rehearsed against the TEST DOUBLE from a clean clone of `70c3303`
(`docs/evidence/MEC04_PUBLICATION/CALIBRATION_REHEARSAL/`). The script used there is the executable form of
steps 1–2.

1. Submit one synthetic item and request its commitment. Run
   `bash docs/evidence/MEC04_PUBLICATION/CALIBRATION_REHEARSAL/calibration_procedure.sh "$PWD"` from
   `product/`, or use the console (`forensic` submits, `custodian` requests).
   - The script reads passwords from `credentials.json` at run time and prints `batch_anchoring` first.
     **Stop if that value is not `False`.**
   - Expected result: `MANUAL_REVIEW INDETERMINATE:UNPINNED`, with the "Network identity" row MISSING.
     **Any VERIFIED here is an abort.**
2. Observe, read-only. `<TAR>` is the `tar_id` in `$LAB_DIR/calibration_intent_before.json`:

   ```bash
   PYTHONPATH=src VERITRACE_ENV_FILE=$LAB_DIR/app.env python3 -m veritrace registry observe-network
   PYTHONPATH=src VERITRACE_ENV_FILE=$LAB_DIR/app.env python3 -m veritrace registry pin-code --tar-id '<TAR>'
   PYTHONPATH=src VERITRACE_ENV_FILE=$LAB_DIR/app.env python3 -m veritrace registry observe-creation --tar-id '<TAR>'
   ```

   Continue only if all of these hold:
   - `matches_configured == true`;
   - `code_size == 5727` and `code_sha256 == 20f41f90…5d29`;
   - `creation_code_sha256 == e3da2f68…6a08` and `decomposition_consistent == true`;
   - `to == null`.
3. Uncomment the three pins in `upstream.env`, then run `sudo -E scripts/lab-up.sh start` **without
   `--double`**. That restarts only the product API and re-exports the tenant trust files. **Do not restart
   or stop the native lab between calibration and re-observation.** In the rehearsal, replacing the
   upstream turned the calibration intent INVALID, which is the correct fail-closed result.
4. Re-observe without writing: `POST /api/v1/registry/intents/<intent_id>/reconcile` (custodian), then poll
   `GET /api/v1/registry/intents/<intent_id>`.
   - Expected: `VERIFIED`, `evidence_profile MEC04_V1`, `genuine_anchor true`, exactly **1** DISPATCH
     attempt, binding `receipt_status SUCCESS`, `chain_index 0`, `confirmation_status CONFIRMED_LAB_POLICY`,
     and all eight assurance rows VALID.
   - If it stays `MANUAL_REVIEW`, record it and do not re-submit.

## 5. Workflow TAR (the one authorized workflow write) and verification

```bash
PYTHONPATH=src VERITRACE_ENV_FILE=$LAB_DIR/app.env python3 scripts/e2e_workflow.py --require-genuine \
  --credentials $LAB_DIR/credentials.json --trust $LAB_DIR/trust.json --out ../docs/evidence/MEC04_GENUINE/E2E
```

With `batch_anchoring false`, this writes **exactly one** manifest TAR. The batch is sealed and packaged
locally, and no batch TAR is written. The same path ran 35/35 on the double (no `--registry-control`;
`docs/evidence/MEC04_PUBLICATION/E2E_NO_BATCH`).

Expected results:

- Step 7: VERIFIED with `genuine_anchor true`.
- Step 7b: all eight dimensions VALID.
- Step 7c: `MEC04_V1/SUCCESS/index 0/CONFIRMED_LAB_POLICY`.
- Step 8: `CONFIRMED_COMMITMENT`.
- Step 9f: v1 package with **1** chain-evidence file.
- Step 10: `VERIFIED`/0 with `genuine_anchoring true`.
- Steps 12a–e: FAILED/1. Step 12f: INCONCLUSIVE/2. Step 13a: INCONCLUSIVE/2.

**Read-only verifier negatives on the genuine package (no writes):**

```bash
PKG=../docs/evidence/MEC04_GENUINE/E2E/package.zip; T=$LAB_DIR/trust.json
mk(){ python3 -c "import json,sys;t=json.load(open(sys.argv[1]));[n.update({sys.argv[2]:json.loads(sys.argv[3])}) for n in t['networks']];json.dump(t,open(sys.argv[4],'w'))" $T "$1" "$2" "$3"; }
v(){ PYTHONPATH=src python3 -m veritrace_verify verify $PKG --trust "$1" --format json --out "$2"; echo "exit=$?"; }
mk genesis_hash '"0x1111111111111111111111111111111111111111111111111111111111111111"' /tmp/g.json; v /tmp/g.json g.json   # 1  WRONG_GENESIS
mk genesis_hash 'null' /tmp/u.json; v /tmp/u.json u.json                     # 2  UNPINNED_TRUST_REFERENCE
mk expected_creation_code_sha256 '"'$(printf 0%.0s {1..64})'"' /tmp/c.json; v /tmp/c.json c.json   # 1  WRONG_CREATION_CODE
mk min_confirmations '1000000' /tmp/m.json; v /tmp/m.json m.json             # 2  INSUFFICIENT_CONFIRMATIONS
mk confirmation_policy 'null' /tmp/p.json; v /tmp/p.json p.json              # 2  CONFIRMATION_POLICY_NOT_APPROVED
mk registry_base_url 'null' /tmp/r.json; v /tmp/r.json r.json                # 2  REGISTRY_ACCESS_NOT_CONFIGURED
mk kind '"TEST_DOUBLE"' /tmp/k.json; v /tmp/k.json k.json                    # 2  not genuine
v $LAB_DIR/trust-lab-bravo.json b.json                                       # 1  KEY_OUT_OF_SCOPE (cross-tenant refused)
```

## 6. Supported scope (creation-only)

| Operation | Supported | Behaviour |
|---|---|---|
| Initial TAR creation (Registry version 1, chain index 0, in the creation transaction) | **Yes** | full binding (contract §2) |
| Later versions pushed to an already-created TAR | Ignored for the creation binding | Version-1/index-0 binding stays intact (test `test_later_version_updates_do_not_disturb_the_creation_binding`) |
| Existing-record version updates as commitments | **No** | The product never issues them. An update commitment fails closed: verifier `WRONG_VERSION`, gateway `REGISTRY_MISMATCH` (test `test_existing_record_update_commitments_are_unsupported_and_fail_closed`) |
| Historical Registry versions | Read only within the bound, to prove uniqueness | — |
| Repeated commitments | Never VERIFIED | `MANUAL_REVIEW INDETERMINATE:NON_UNIQUE` |
| Ambiguous version binding | Never VERIFIED | `WRONG_VERSION` or `NON_UNIQUE` |

There is no mapping from Registry version N to chain index N−1.

## 7. Evidence to return (`docs/evidence/MEC04_GENUINE/`)

- Calibration:
  - the `lab.py start` output (genesis);
  - the `observe-network`, `pin-code` and `observe-creation` JSON;
  - the calibration intent before and after the pins.
- `E2E/`: readiness, steps, intent (with `assurance`), evidence record, `verify_original.json`, the negative
  reports, and package digests in `EXCLUDED_ARTIFACTS.sha256` (`*.zip` is git-ignored).
- The raw `eth_getTransactionReceipt` and `eth_getLogs` responses for the 2 TARs (read-only reads).
- A `SHA256SUMS` manifest.

Never include `credentials.json`, `secrets.env`, `app.env`, key seeds, the Registry signer, or any Registry
log line that could contain it.

**Return verbatim:**

- the readiness `chain_trust` and `batch_anchoring`;
- each intent's `state` and `reason`;
- the DISPATCH count per intent;
- the eight assurance statuses;
- the verifier disposition and exit code;
- whether the creation digest matched.

## 8. Abort conditions (stop, report, never retry a write)

- Readiness reports `UP_TEST_DOUBLE`, `test_double_observed true`, `UPSTREAM_IDENTITY_CONFLICT`,
  `genesis_observed != MATCHES_PIN`, or `batch_anchoring != false`.
- The calibration intent is VERIFIED before the code pins are set.
- A runtime or creation digest differs from §2, or `decomposition_consistent` is false.
- An intent is AMBIGUOUS. Run reconciliation only, which is read-only and never re-posts. Report a
  `MANUAL_REVIEW` result as it stands.
- The Registry returns 201 but no `Updated(0, c)` event appears: this is D-REG-01/02, expected to end in
  MANUAL_REVIEW. Report it; it is not a product failure.
- Any step would need a third TAR write, or the native lab would need a restart.

**Do not compensate for a product decision manually.** Record the observation and the binding `checks`
list, and return them for an engineering fix.

## 9. Known limitations after a successful run

- `LAB_ANVIL_INCLUSION` is a laboratory rule; no production finality policy exists.
- Upstream defects D-REG-01/02/03 are detected and contained, not fixed.
- Creation-only scope (§6).
- Key trust is tenant-scoped but not validity-bound, and the gateway and verifier carry identical Keccak
  copies. PD-04 is open, and there is no production key-management approval.
- The administrative `vt.admin_tenant_by_slug` function is not executable by `veritrace_owner`
  (DEF-PUB-01, pre-existing since MEC03). `export-trust` does not depend on it.
- One genuine workflow does not formally accept P22, P23 or P24.
- The DEV-MEC03-1..6 substitutions remain. Native Windows is unsupported.
