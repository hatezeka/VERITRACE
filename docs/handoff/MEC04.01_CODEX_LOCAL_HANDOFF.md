# MEC04.01 handoff to Codex Local: corrected product for the genuine workflow

**Decision: READY.** The product side is ready for Codex Local's single **calibration TAR** and single
**product workflow TAR**. No further TAR, STIX submission or upstream restart is authorized or needed.

This handoff supersedes the [MEC04 handoff](MEC04_CODEX_LOCAL_HANDOFF.md) where they differ. That handoff's
§2 (configuration), §5 (workflow and read-only negatives), §6 (scope) and §8 (abort conditions) still apply,
except for the changes listed below. Nothing here has been run against genuine Compellio.

## 0. Identity

| Item | Value |
|---|---|
| Branch | `claude/hopeful-ramanujan-wxxgeb` |
| Tested product commit | `f27124413e21372132764d27dccc2417a1f4990f` |
| Product tree | **`92dfcb99c52a85c0d50bffd798a3c2e55cea3de8`** |
| Previous published product tree | `520dd4d2f24f355c70e5e7b159a4118aca9f3e07` (MEC04) |
| Migrations | 0001–0003 unchanged; **0004** added (EXECUTE grant only) |
| Version string | still `0.4.0.dev0+mec04`; identify the build by its product tree |

```bash
git fetch origin && git checkout claude/hopeful-ramanujan-wxxgeb && git pull --ff-only
test "$(git rev-parse HEAD:product)" = 92dfcb99c52a85c0d50bffd798a3c2e55cea3de8 && echo PRODUCT_TREE_OK
sudo -E PYTHONPATH=src python3 -m pytest -q tests     # from product/: expect 244 passed (TEST DOUBLE regression only)
```

**Requirements are unchanged:**

- Python 3.12 or later;
- PostgreSQL 16 (Codex Local: 16.15);
- `starlette==1.7.0 uvicorn==0.54.0 pydantic==2.13.5 cryptography==50.0.1 pytest==9.1.1`;
- no new dependency.

Go is **not** required. It is used only by the optional live leg of the Keccak qualification test, which
skips when Go is absent.

## 1. What changed for the workflow

1. **Migration 0004** restores the owner-role administrative lookup (DEF-PUB-01).
   - Workflow commands never use the lookup.
   - Operator commands that do (`audit verify --tenant`, `principal … --tenant`) now work.
2. **Trust files carry `key_state`.** `export-trust` reads it from `vt.keyref` and refuses keys that are
   registered inconsistently.
   - The verifier requires an ACTIVE, tenant-scoped key and rejects retired or revoked keys.
   - Time-bounded keys are INDETERMINATE.
   - **Trust files exported by the MEC04 product lack `key_state` and now give INCONCLUSIVE
     (`KEY_STATE_NOT_DECLARED`). Re-export after upgrading.** `lab-up.sh start` does this automatically.
3. **Creation-code digest.** `e3da2f68…` (8,690 bytes) is now corroborated by 22 preserved genuine creation
   transactions. Still confirm it on the calibration TAR with `observe-creation`, as before.
4. **Keccak** is qualified against independent sources (published constants, genuine Anvil `web3_sha3`,
   Anvil-derived addresses and transaction hashes, Go stdlib Keccak-f, and OpenSSL SHA3-256 for the
   permutation). No runtime change.

## 2. Path A — no calibration TAR written yet

Follow MEC04 handoff §2–§5 with this checkout:

- `upstream.env` includes `VERITRACE_BATCH_ANCHORING=false` and the provisioned genesis.
- `sudo -E scripts/lab-up.sh fresh` (no `--double`). It applies migrations `[1, 2, 3, 4]` and exports
  `trust.json` and `trust-lab-bravo.json` with `tenant_scope` and `key_state`.
- Before each write, readiness must show `registry.batch_anchoring false`, `migrations CURRENT` and
  `chain_trust.genesis_observed MATCHES_PIN`.
- Then run calibration (MEC04 handoff §4), the pins, an API-only restart, the read-only reconcile, and the
  workflow TAR (§5).

## 3. Path B — calibration TAR already written by the published MEC04 product

Do not assume either write is still outstanding. First read the existing intents:
`GET /api/v1/registry/intents` as custodian. Record how many intents and DISPATCH attempts exist. Do not
re-submit anything that already has a DISPATCH.

Upgrade in place. This keeps the calibration chain identity and **never restarts the native Registry or
Anvil**:

```bash
cd product
pkill -f "veritrace serve"                                        # product API only
git pull --ff-only && test "$(git rev-parse HEAD:product)" = 92dfcb99c52a85c0d50bffd798a3c2e55cea3de8
PYTHONPATH=src VERITRACE_ENV_FILE=$LAB_DIR/app.env python3 -m veritrace db migrate    # expect {"applied": [4], ...}
PYTHONPATH=src VERITRACE_ENV_FILE=$LAB_DIR/app.env python3 -m veritrace db status     # head 4, current true, drift []
# if the pins were not yet added: run pin-code / observe-creation (MEC04 handoff §4 step 2) now, then add them
sudo -E scripts/lab-up.sh start          # NO --double: re-exports tenant-scoped trust with key_state, restarts the API only
curl -s -H 'Host: 127.0.0.1' http://127.0.0.1:8780/health/ready   # migrations CURRENT, batch_anchoring false, genesis MATCHES_PIN
```

Then re-observe the calibration intent read-only:
`POST /api/v1/registry/intents/<id>/reconcile`, then poll. Expected:

- `VERIFIED`, `evidence_profile MEC04_V1`, `genuine_anchor true`;
- exactly **1** DISPATCH;
- all eight assurance rows VALID.

Only then run the workflow TAR (MEC04 handoff §5), if it has not already been written.

This path was rehearsed against the TEST DOUBLE
(`docs/evidence/MEC04.01/UPGRADE_REHEARSAL/`): `migrate [4]`, then VERIFIED with 1 DISPATCH, and the upstream
PID unchanged.

## 4. Additional read-only verifier negatives (no writes)

These are in addition to MEC04 handoff §5:

```bash
PKG=../docs/evidence/MEC04_GENUINE/E2E/package.zip; T=$LAB_DIR/trust.json
km(){ python3 -c "import json,sys;t=json.load(open(sys.argv[1]));[k.update({sys.argv[2]:json.loads(sys.argv[3])}) for k in t['signing_keys'] if k['purpose']=='MANIFEST'];json.dump(t,open(sys.argv[4],'w'))" $T "$1" "$2" "$3"; }
v(){ PYTHONPATH=src python3 -m veritrace_verify verify $PKG --trust "$1" --format json --out "$2"; echo "exit=$?"; }
km key_state '"REVOKED"' /tmp/kr.json; v /tmp/kr.json kr.json                       # 1  KEY_NOT_ACTIVE
km valid_until '"2026-01-01T00:00:00Z"' /tmp/kv.json; v /tmp/kv.json kv.json       # 2  TRUSTED_TIME_UNAVAILABLE
km key_state 'null' /tmp/ks.json; v /tmp/ks.json ks.json                           # 2  KEY_STATE_NOT_DECLARED
km purpose '"PACKAGE"' /tmp/kp.json; v /tmp/kp.json kp.json                        # 1  KEY_PURPOSE_MISMATCH
PYTHONPATH=src VERITRACE_ENV_FILE=$LAB_DIR/app.env python3 -m veritrace audit verify --tenant lab-alpha   # DEF-PUB-01: exit 0
```

## 5. Abort conditions

The MEC04 handoff §8 conditions apply, plus the following:

- `db migrate` reports anything other than `[4]` on an existing MEC04 database, or reports drift.
- Readiness shows migrations other than CURRENT.
- Trust is not re-exported, so the verifier reports `KEY_STATE_NOT_DECLARED`. Re-export it; do not edit trust
  by hand to pass.
- The upgrade would require restarting the native lab.
- Any step would write a third TAR, or an additional Merkle-batch TAR (`batch_anchoring` must be `false`).

## 6. Evidence to return

The same evidence as MEC04 handoff §7, plus:

- the `db migrate` and `db status` output;
- the product tree printed by `git rev-parse HEAD:product`;
- the intent and DISPATCH inventory recorded before any action in Path B.

Do not classify any TEST DOUBLE artifact as genuine.

## 7. Limitations

- Key validity periods are BLOCKED on PD-04 (no trusted signing time; no production lifecycle policy).
- The producer does not check `vt.keyref` state when signing.
- The two Keccak copies are duplicated, though now qualified.
- `LAB_ANVIL_INCLUSION` is laboratory-only and not production finality.
- Scope is creation-only.
- Upstream defects D-REG-01, 02 and 03 are contained, not fixed.
- P22, P23 and P24 are not complete.
