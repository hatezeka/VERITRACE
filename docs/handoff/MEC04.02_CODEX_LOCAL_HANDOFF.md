# MEC04.02 handoff to Codex Local: in-place requalification of the genuine calibration, then the workflow TAR

**Decision: READY for in-place execution.** The product now reads both Registry raw routes as
`text/plain` exact bytes. It can also re-observe the INVALID calibration of CODEX.LOCAL.GENUINE.03 strictly
read-only, without touching the original verdict.

**Write authorization (unchanged):**

| TAR | Authorized | Executed | Still authorized |
|---|---|---|---|
| Calibration | 1 | 1 | 0 |
| Product workflow | 1 | 0 | 1 |

**No replacement calibration write is authorized.** Nothing in this handoff has run against genuine Compellio.
The procedure was rehearsed against the TEST DOUBLE (`docs/evidence/MEC04.02/UPGRADE_REHEARSAL/`).

This handoff supersedes the [MEC04.01 handoff](MEC04.01_CODEX_LOCAL_HANDOFF.md) where they differ. These
parts of the MEC04 and MEC04.01 handoffs still apply:

- configuration and pins;
- the workflow TAR procedure (MEC04 handoff §5);
- the read-only negatives;
- the abort conditions.

## 0. Identity

| Item | Value |
|---|---|
| Branch | `claude/hopeful-ramanujan-wxxgeb` |
| Tested product commit | `08d656715e6772f99fa12e0f68c663b1799d2b64` |
| Product tree | **`dfb7b9c4973a6e4ac2344c5374614d3c76848a21`** |
| Previous product tree | `92dfcb99c52a85c0d50bffd798a3c2e55cea3de8` (MEC04.01) |
| Your calibration ran on | MEC04 `3e4b344` (database at migration 0003) |
| Migrations | 0001–0004 unchanged; **0005** added (`vt.reg_requalification`) |
| Version string | still `0.4.0.dev0+mec04`; identify the build by its product tree |

There are no new dependencies. Requirements are as in the MEC04.01 handoff §0.

## 1. Stop rules (read first)

Stop and report the blocker if any of these hold. Do not initialize a fresh chain, restart into a different
state, or write a replacement calibration.

- The native Registry or Anvil that served the calibration has been restarted onto a different state. The
  same process is not required, but the same chain must be. Check that genesis still MATCHES_PIN.
- The calibration TAR, its receipt or its transaction is no longer readable.
- The intent inventory differs from **exactly one** intent: the calibration, INVALID / REGISTRY_MISMATCH,
  with exactly **one** DISPATCH attempt.
- `db migrate` reports anything other than `[4, 5]`, or `[5]` if 0004 was already applied. Drift is also a
  stop.
- Readiness does not show all of the following:
  - `migrations CURRENT`;
  - `registry.batch_anchoring false`;
  - `registry.status UP` with `genuine_compellio true`;
  - `chain_trust PINNED`;
  - `genesis_observed MATCHES_PIN`.
- The requalification returns anything other than `REQUALIFIED_BOUND`, or the independent
  `verify-commitment` returns anything other than `VERIFIED` (exit 0). In that case **do not run the workflow
  TAR.** Report the full outputs.

## 2. Procedure (in place; the native Registry and Anvil are never restarted)

Run from `product/`, with `LAB_DIR` set as before.

```bash
# 1. Read-only inventory BEFORE any change (save every output)
pgrep -fa "DCAP.Web|anvil" | tee /tmp/upstream_pids_before.txt
TOK_C=$(curl -s -H 'Host: 127.0.0.1' -H 'Content-Type: application/json' http://127.0.0.1:8780/api/v1/auth/login \
  -d "{\"tenant\":\"lab-alpha\",\"username\":\"custodian\",\"password\":\"$(python3 -c 'import json,os;print(json.load(open(os.environ["LAB_DIR"]+"/credentials.json"))["tenants"]["lab-alpha"]["principals"]["custodian"]["password"])')\"}" \
  | python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])')
curl -s -H 'Host: 127.0.0.1' -H "Authorization: Bearer $TOK_C" http://127.0.0.1:8780/api/v1/registry/intents \
  | tee /tmp/intents_before.json      # expect exactly one intent: INVALID / REGISTRY_MISMATCH
IID=<that intent_id>
curl -s -H 'Host: 127.0.0.1' -H "Authorization: Bearer $TOK_C" http://127.0.0.1:8780/api/v1/registry/intents/$IID \
  | tee /tmp/calibration_intent_before.json   # expect exactly 1 DISPATCH attempt

# 2. Stop the product API only
pkill -f "veritrace serve"

# 3. Update the checkout and confirm the product tree
git fetch origin && git checkout claude/hopeful-ramanujan-wxxgeb && git pull --ff-only
test "$(git rev-parse HEAD:product)" = dfb7b9c4973a6e4ac2344c5374614d3c76848a21 && echo PRODUCT_TREE_OK

# 4. Migrate the existing database forward (never recreate it)
PYTHONPATH=src VERITRACE_ENV_FILE=$LAB_DIR/app.env python3 -m veritrace db migrate   # expect "applied": [4, 5]
PYTHONPATH=src VERITRACE_ENV_FILE=$LAB_DIR/app.env python3 -m veritrace db status    # head 5, current true, drift []

# 5. upstream.env must contain VERITRACE_UPSTREAM_KIND=GENUINE_LAB, VERITRACE_BATCH_ANCHORING=false and the pins.
#    `start` (NO --double, never `fresh`) re-exports tenant-scoped trust with key_state and restarts the API only.
sudo -E scripts/lab-up.sh start
curl -s -H 'Host: 127.0.0.1' http://127.0.0.1:8780/health/ready | tee /tmp/ready_after.json   # check §1 readiness rule

# 6. Read-only requalification of the calibration intent (custodian; a reason is mandatory)
curl -s -X POST -H 'Host: 127.0.0.1' -H "Authorization: Bearer $TOK_C" -H 'Content-Type: application/json' \
  http://127.0.0.1:8780/api/v1/registry/intents/$IID/requalifications \
  -d '{"reason":"MEC04.02: read-only re-observation after the raw-route Accept correction (CODEX.LOCAL.GENUINE.03)"}' \
  | tee /tmp/requalification.json
#   (re-login first if the token from step 1 expired across the restart)

# 7. Confirm the original verdict is retained and the new record is linked
curl -s -H 'Host: 127.0.0.1' -H "Authorization: Bearer $TOK_C" http://127.0.0.1:8780/api/v1/registry/intents/$IID \
  | tee /tmp/calibration_intent_after.json

# 8. Independent verification of the same commitment, without the gateway
TID=$(python3 -c 'import json,os;print(json.load(open(os.environ["LAB_DIR"]+"/credentials.json"))["tenants"]["lab-alpha"]["tenant_id"])')
PYTHONPATH=src VERITRACE_ENV_FILE=$LAB_DIR/app.env python3 -m veritrace registry export-commitment \
  --tenant-id $TID --intent-id $IID --out /tmp/calib_export
PYTHONPATH=src python3 -s -m veritrace_verify verify-commitment --trust $LAB_DIR/trust.json \
  --tar-id "$(python3 -c 'import json;print(json.load(open("/tmp/calib_export/intent.json"))["tar_id"])')" \
  --registry-version 1 --payload /tmp/calib_export/payload.bin --write-response /tmp/calib_export/write-response.json \
  --profile anchored --format json --out /tmp/verify_commitment.json; echo "exit=$?"   # expect exit=0

# 9. Only if steps 6-8 meet the expectations below: the single product workflow TAR
#    (MEC04 handoff §5, unchanged; no upstream restart in between), then the package verification.
pgrep -fa "DCAP.Web|anvil" | tee /tmp/upstream_pids_after.txt
```

## 3. Expected results

| Step | Expected |
|---|---|
| 4 | `applied: [4, 5]`, then head 5, current, no drift |
| 6 | HTTP 201 |
| 6 | `outcome REQUALIFIED_BOUND` and `classification VERIFIED_INTEGRITY` |
| 6 | `dispatches_before = dispatches_after = 1` |
| 6 | `original_state INVALID` and `original_reason REGISTRY_MISMATCH` |
| 6 | `observations.registry.outcome MATCH` |
| 6 | both `raw_routes` entries: `accept text/plain`, `content_type text/plain; charset=utf-8`, `sha256` equal to the payload SHA-256 |
| 6 | `observations.reference_conflicts []` |
| 7 | intent `state INVALID` and `reason REGISTRY_MISMATCH` (unchanged) |
| 7 | `disposition.product_disposition REQUALIFIED_BOUND_ORIGINAL_INVALID_RETAINED` and `disposition.genuine true` |
| 7 | attempts unchanged: 1 DISPATCH |
| 8 | `DISPOSITION VERIFIED`, `exit 0`, `genuine_anchoring true` |
| 8 | every check VALID: receipt, event, bytecode, genesis, confirmation, and both raw routes compared as exact bytes |
| 9 | one more intent only, VERIFIED with `genuine_anchor true` |
| 9 | upstream PIDs identical to step 1 |
| 9 | total Registry writes = 2 (1 calibration + 1 workflow) |

**Other outcomes:**

- `REQUALIFIED_SIMULATED` means the upstream was not recognised as `GENUINE_LAB`: stop.
- `REFERENCE_CONFLICT` means the chain or Registry contradicts the retained references: stop.
- `UNRESOLVED` or `STILL_INVALID`: stop.
- `REGISTRY_REPRESENTATION_UNSUPPORTED` means the Registry still did not return `text/plain` under
  `Accept: text/plain`: stop, and send the raw-route `content_type` and `sha256`.

A requalification can be retried read-only. Each retry is a new record, and none of them writes.

**Disposition note.** The canonical state machine keeps INVALID terminal. The product reports the combined
disposition `REQUALIFIED_BOUND_ORIGINAL_INVALID_RETAINED`. Treating the calibration as accepted for
competition purposes needs the developer's approval of that disposition. The handoff does not change it.

## 4. What MEC04.02 needs back from CODEX.LOCAL.GENUINE.03 (redacted is fine)

The Codex Local artifacts are not available in Cloud:

- `CODEX.LOCAL.GENUINE.03_ENGINEERING_REPORT.md`
- `CALIBRATION_RESULT.json`
- `MEC04_01_SOURCE_REVIEW.json`
- `SHA256SUMS`

The root cause above is established from the upstream source, the genuine P04 reads and the reproduction on
the double. To confirm it against your observation, return:

1. the calibration `intent_id`, `tar_id`, Registry version, payload SHA-256 and payload length;
2. for each raw route, under the original JSON-first header and under `Accept: text/plain`:
   - HTTP status;
   - `Content-Type`;
   - body length and SHA-256;
   - the first and last byte (hex);
3. the receipt id, transaction hash, block number and block hash;
4. `SHA256SUMS` of the four files above.

Leave out secrets, key material, tokens and credentials.

## 5. Evidence to return

Return the outputs saved in steps 1–9, plus:

- `git rev-parse HEAD HEAD:product`;
- `db migrate` and `db status` output;
- `/tmp/calib_export/intent.json`. The exact payload may be withheld; give its SHA-256.

Label every item GENUINE or TEST DOUBLE. Do not classify any TEST DOUBLE artifact as genuine.

## 6. Limitations

- The console UI does not yet render requalification records. They are available through the API (`GET` on
  the intent, field `requalifications` and `disposition`).
- The canonical terminal disposition of a requalified intent is not changed (pending approval).
- Key validity periods remain BLOCKED on PD-04.
- `LAB_ANVIL_INCLUSION` is laboratory-only.
- Scope is creation-only.
- Upstream D-REG-01, 02 and 03 are contained, not fixed.
- P22, P23 and P24 are not complete.
