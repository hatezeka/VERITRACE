# MEC04 handoff to Codex Local: genuine validation of receipt, event, genesis and Registry binding

**Decision: Codex Local may proceed** with its single authorized **calibration TAR** and single authorized
**workflow TAR**. Proceed only if every §0 precondition holds and no §7 abort condition fires.

Nothing in MEC04 has run against the genuine Registry or Anvil. Every MEC04 result so far comes from the
labelled TEST DOUBLE. This handoff **supersedes** §4–§9 of the
[MEC03 handoff](MEC03_CODEX_LOCAL_GENUINE_RUNTIME_HANDOFF.md). Its §1–§3 (Windows limitations, WSL2 path,
requirements, database setup) still apply, with the test count changed to 208.

## 0. Preconditions (stop if any is unmet)

1. **Authorization.** This handoff uses Codex Local's existing authorization: one calibration TAR and one
   workflow TAR on a **newly started disposable** native lab (`lab.py start`). It neither consumes nor
   extends that authorization.
   - Do not write to the historical block-29 lab.
   - Do not modify original Windows stores.
   - Do not authorize or perform shared Docker recovery.
   - Run no other state-changing experiment (E2, E3, E5, E6, concurrent writers, interruption).
2. **Candidate.**
   - Branch `claude/hopeful-ramanujan-wxxgeb`. Product code is as at **`78eabe4298b744458793a2689ccfb2edbe7da08c`**.
   - This candidate is a **local checkpoint**; publication needs separate developer authorization.
   - Until it is published, Codex Local can obtain it only from an authorized push or a bundle. If neither
     exists, stop and report: **BLOCKED — candidate not published**.
   - After checkout, `git diff --stat 78eabe4 HEAD -- product` must print nothing.
3. **Regression first** (inside WSL2): `sudo -E PYTHONPATH=src python3 -m pytest -q tests` → **208 passed**.
   This runs against the TEST DOUBLE and is regression only.
4. **Migration.** `lab-up.sh fresh` applies 0001, 0002 and 0003 to a fresh database. On an existing MEC03
   database, `python -m veritrace db migrate` applies only 0003. Drift in 0001/0002 is refused by design.

## 1. Changed files (798bf2b → 78eabe4)

**Gateway (`product/src/veritrace/registry/`):**

- `binding.py` (new): CREATE binding rule.
- `assurance.py` (new): the eight dimensions.
- `gateway.py`: Registry cross-check, observation, reconciliation envelope.
- `transport.py`: read-only receipt, log, transaction and owner calls.
- `commitment.py`: classifications.

**Product core:**

- `config.py`: genesis, creation pins, confirmation policy, `batch_anchoring`.
- `migrations/0003_chain_binding.sql` (new).
- `evidence.py`: `LEGACY_UNBOUND_NOT_CONFIRMED`.
- `packages.py`: package v1 with `chain-evidence.json`.
- `api.py`: readiness `chain_trust` and `registry.batch_anchoring`.
- `cli.py`: trust v1 export, `registry observe-network`, `registry observe-creation`.

**Verifier (`product/src/veritrace_verify/`):**

- `chainbind.py` and `mec04.py` (new).
- `core.py`: v1 package, profiles `legacy-v0` and exit 5.
- `cli.py`.

**Console:** `product/web/app.js` (assurance rows, binding evidence, no green for simulated, pending or legacy).

**Lab and scripts:**

- `product/lab/registry_double.py` (TEST DOUBLE only).
- `scripts/lab-up.sh`: pin warnings for genuine runs.
- `scripts/e2e_workflow.py`: steps 7b, 7c, 9f, 13c–13f.
- `scripts/engine_ck_differential.py`.

**Tests:** `tests/test_mec04_binding.py` and others.

The [verification contract](../reports/MEC04_VERIFICATION_CONTRACT.md) states the rules.

## 2. Trusted configuration to provision (`$LAB_DIR/upstream.env`, mode 0600, no secrets)

```
VERITRACE_REGISTRY_BASE_URL=http://127.0.0.1:26060
VERITRACE_RPC_URL=http://127.0.0.1:28545
VERITRACE_CHAIN_ID=31337
VERITRACE_UPSTREAM_KIND=GENUINE_LAB
VERITRACE_REGISTRY_TIMEOUT_SECONDS=60
VERITRACE_GENESIS_HASH=<genesisHash printed by lab.py start for THIS disposable run>
VERITRACE_CONFIRMATION_POLICY=LAB_ANVIL_INCLUSION
VERITRACE_MIN_CONFIRMATIONS=1
VERITRACE_BATCH_ANCHORING=false      # exactly one TAR per calibration/workflow item (no automatic batch TAR)
# added after calibration (§4), never before:
# VERITRACE_EXPECTED_TAR_CODE_SHA256=20f41f90c9e8ce400f6a70943af2d304f4ce209772729c8e3ea41df238255d29
# VERITRACE_EXPECTED_CREATION_CODE_SHA256=e3da2f68b7e874d4d86914c579d5f07d2d2d11f3177c95ee80be1eacba736a08
# VERITRACE_CREATION_CODE_LENGTH=8690
```

- **Genesis provisioning.** `lab.py start` reads `eth_getBlockByNumber("0x0")` at provisioning and prints it
  as `chain.genesisHash` (the `chain_identity()` function). Copy that recorded value.
- Then run `python -m veritrace registry observe-network`. It must report `matches_configured: true`. This
  command compares; it never writes configuration.
- Never take the genesis from a later endpoint read alone.

**Code digests** (verification contract F10, F11):

- **Runtime** (5,727 bytes, `20f41f90…5d29`): observed 34 times in genuine P04.02 evidence.
- **Creation** (8,690 bytes, `e3da2f68…6a08`): source-derived only, from `DCAPv2Definition.cs` at
  `compellio/DCAP.Web@341ddd7a9b171c89b0411ce63199cb0b41623379`. Recompute it independently from that
  pinned file if possible. The calibration TAR must confirm it at runtime.

## 3. Bring-up

```bash
sudo -E scripts/lab-up.sh fresh     # no --double; warns for every MEC04 pin still missing
curl -s -H 'Host: 127.0.0.1' http://127.0.0.1:8780/health/ready
```

Require all of the following:

- `registry.status == "UP"`, `genuine_compellio == true`, `test_double_observed == false`;
- `chain_rpc.chain_id == 31337`;
- `chain_trust.genesis_observed == "MATCHES_PIN"`;
- `chain_trust.pins.genesis_hash == true`.

Before calibration, `runtime_code_sha256` and `creation_code_sha256` are `false`. That is expected.

## 4. Calibration TAR (the one authorized calibration write)

1. Submit one synthetic item and request its commitment (console: `forensic` submits, `custodian` requests).
2. Expected result: `MANUAL_REVIEW` with reason `INDETERMINATE:UNPINNED`. The assurance row
   "Network identity" shows MISSING, and nothing is green beyond local integrity and signature. **Any
   VERIFIED here is an abort (§7).**
3. Observe and compare, read-only:

   ```bash
   PYTHONPATH=src VERITRACE_ENV_FILE=$LAB_DIR/app.env python3 -m veritrace registry pin-code --tar-id '<TAR>'
   PYTHONPATH=src VERITRACE_ENV_FILE=$LAB_DIR/app.env python3 -m veritrace registry observe-creation --tar-id '<TAR>'
   ```

   Continue only if all of these hold:
   - `code_size == 5727` and `code_sha256 == 20f41f90…5d29`;
   - `creation_code_sha256 == e3da2f68…6a08`;
   - `decomposition_consistent == true`;
   - `to == null`.

4. Uncomment the three pins in `upstream.env`, then run `sudo -E scripts/lab-up.sh start`. This regenerates
   trust v1 with `"kind": "GENUINE"` and the pins.
5. **Re-observe the calibration intent without writing:** `POST /api/v1/registry/intents/{id}/reconcile`
   (custodian; read-only re-observation, tested in
   `test_calibration_intent_verifies_after_pinning_without_a_second_write`), then wait. Expected: `VERIFIED`, `evidence_profile MEC04_V1`, binding
   `receipt_status SUCCESS`, `chain_index 0`, `confirmation_status CONFIRMED_LAB_POLICY`, and all eight
   assurance rows VALID. If it stays MANUAL_REVIEW, record it, do not retry the write, and continue to §5;
   the workflow TAR then carries the acceptance.

## 5. Workflow TAR (the one authorized workflow write) and verification

```bash
PYTHONPATH=src VERITRACE_ENV_FILE=$LAB_DIR/app.env python3 scripts/e2e_workflow.py --require-genuine \
  --credentials $LAB_DIR/credentials.json --trust $LAB_DIR/trust.json --out ../docs/evidence/MEC04_GENUINE/E2E
```

With `VERITRACE_BATCH_ANCHORING=false` (§2) the script writes **exactly one** manifest TAR. The Merkle
batch is still sealed and its inclusion proof packaged, but no batch TAR is written. Readiness reports
`registry.batch_anchoring: false`; check it before running, and if it is `true`, stop (a second write would
exceed the authorization). This path ran 33/33 against the TEST DOUBLE (regression R9). Do not run
`--registry-control` against the genuine lab: the fault steps 13b–13f are TEST DOUBLE only and are skipped
without it.

Expected results:

- Step 7: VERIFIED, `genuine_anchor true`.
- Step 7b: all eight dimensions VALID.
- Step 7c: `MEC04_V1/SUCCESS/index 0/CONFIRMED_LAB_POLICY`.
- Step 8: `CONFIRMED_COMMITMENT`.
- Step 9f: package v1 with **1** chain-evidence file (batch anchoring disabled).
- Step 10: `VERIFIED`/0 with `genuine_anchoring true`.
- Steps 12a–d: FAILED/1. Step 13a: INCONCLUSIVE/2.

**Read-only negatives on the genuine package (no writes):**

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
```

Do **not** run `recovery_demo.py` against the genuine lab: it writes two more TARs, which are not covered by
this authorization.

## 6. Evidence to return (`docs/evidence/MEC04_GENUINE/`)

- Calibration:
  - the `lab.py start` output (genesis);
  - the `observe-network`, `pin-code` and `observe-creation` JSON;
  - the calibration intent detail before and after the pins.
- `E2E/`: readiness, steps, intent (with `assurance`), evidence record, `verify_original.json`, the
  negative reports, and package digests in `EXCLUDED_ARTIFACTS.sha256` (`*.zip` is git-ignored).
- The raw `eth_getTransactionReceipt` and `eth_getLogs` responses for each written TAR (read-only reads).
- A `SHA256SUMS` manifest.

Never include `credentials.json`, `secrets.env`, `app.env`, key seeds, the Registry signer or any Registry
log line that could contain it.

**Return verbatim:**

- the readiness `chain_trust`;
- each intent's `state` and `reason`;
- the eight assurance statuses;
- the verifier disposition and exit code;
- whether the creation digest matched.

## 7. Abort conditions (stop, report, do not retry a write)

- Readiness reports `UP_TEST_DOUBLE`, `test_double_observed true`, `UPSTREAM_IDENTITY_CONFLICT` or
  `genesis_observed != MATCHES_PIN`.
- The calibration intent is VERIFIED before the code pins are set.
- A runtime or creation digest differs from §2, or `decomposition_consistent` is false.
- Any intent is AMBIGUOUS after dispatch. Run reconciliation only, which is read-only and never re-posts.
  Report a `MANUAL_REVIEW` outcome as-is; do not resubmit.
- The Registry returns 201 but no `Updated(0, c)` event appears: this is D-REG-01/02, expected to end in
  MANUAL_REVIEW. Report it; it is not a product failure.
- Any step would need a third TAR write.

**Do not compensate for a product decision manually.** If the product classifies a genuine commitment in a
way that looks wrong, record the observation and the binding `checks` list, and return it for an engineering
fix.

## 8. Limitations that remain after a successful run

- `LAB_ANVIL_INCLUSION` is a laboratory rule, not production finality. No production policy exists.
- Upstream defects D-REG-01/02/03 are detected and contained, not fixed.
- One genuine workflow does not formally accept P22, P23 or P24.
- The DEV-MEC03-1..6 substitutions remain.
- Native Windows remains unsupported; run in WSL2 or on Linux.
- The verifier's Registry cross-check needs `registry_base_url` reachable from wherever the verifier runs.
