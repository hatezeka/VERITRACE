# MEC03 handoff to Codex Local: product against the genuine Registry and Anvil

**Purpose:** run the MEC03 product end to end against the **genuine pinned Compellio Registry and Anvil**, to close MEC03 §18 steps 1, 6 and 7. Nothing here has been run against genuine services yet. This runbook is untested on Windows; its limitations are stated below.

## 0. Preconditions (stop if any is unmet)

1. **Authorization.** State-changing product validation needs a **newly authorized isolated laboratory or a verified disposable copy**. Do not write to the historical native lab (the run holding the block-29 P04 chain), and do not modify original Windows stores. The native `lab.py start` creates a fresh run directory with a random-mnemonic Anvil from genesis and empty Registry storage. Use it only after the developer authorizes a new disposable run. `lab.py` refuses to start while a recorded lab is active. **Never stop the historical lab without explicit authorization.**
2. **Product commit.** Branch `claude/hopeful-ramanujan-wxxgeb`. Product code is exactly as at `0eb8b656724b10df7af573ae8a16b76353ec4261`; later commits change documentation and evidence only. Check with `git diff --stat 0eb8b65 HEAD -- product`, which must be empty.
3. **No shared Docker recovery** is implied or authorized by this handoff.

## 1. Runtime choice and Windows limitations

The product has been validated only on Linux (Python 3.13.18, PostgreSQL 16). **Native Windows is not supported at this commit:**

| Limitation | Location | Effect on Windows |
|---|---|---|
| Directory fsync after commit | `product/src/veritrace/storage.py`, `ObjectStore.commit` (`os.open(dir, O_RDONLY)` then `os.fsync`) | Raises PermissionError, so evidence ingestion fails |
| Key-file permission check | `product/src/veritrace/keys.py`, `load_key` (`st_mode & 0o077`) | Windows reports 0o666 or 0o444, so the keys are refused |
| `SIGKILL` | `product/scripts/recovery_demo.py` | Not available on Windows |
| Bash plus `su postgres` | `scripts/lab-postgres.sh`, `scripts/lab-up.sh` | Not available natively |
| Unix-socket DB host | `veritrace.db.pgwire` (`AF_UNIX` when host starts with `/`) | Use TCP `127.0.0.1` instead (that is the default) |

**Recommended path:** run the product in **WSL2 Ubuntu 24.04** with `networkingMode=mirrored` in `%UserProfile%\.wslconfig`. WSL then shares `127.0.0.1` with Windows, so the product reaches the native Registry (26060) and Anvil (28545) over loopback, which is what the `isolated-laboratory` profile requires. Installing WSL2 or Ubuntu packages is a toolchain intake the developer must approve. Do **not** use the existing HospitalFlow PostgreSQL; the product needs its own PostgreSQL 16 cluster.

## 2. Requirements

- Python **3.12 or later** (validated: 3.13.18). PostgreSQL **16** (the bootstrap uses PG16 `GRANT ... WITH INHERIT FALSE, SET TRUE`).
- Python packages, exact versions validated: `starlette==1.7.0 uvicorn==0.54.0 pydantic==2.13.5 cryptography==50.0.1 pytest==9.1.1` (`product/requirements.lock`). There is **no hash-pinned lock yet**; create one before install (`pip-compile --generate-hashes`) and record it. Node 22 and Playwright with Chrome are needed only for the UI walkthrough. `rfc8785==0.1.4` is optional and preferred when present.

## 3. Database and application setup (inside WSL)

```bash
sudo apt-get install -y postgresql-16 python3-venv
git clone https://github.com/hatezeka/VERITRACE && cd VERITRACE && git checkout claude/hopeful-ramanujan-wxxgeb
git diff --stat 0eb8b656724b10df7af573ae8a16b76353ec4261 HEAD -- product     # must print nothing
cd product && python3 -m venv /opt/vt && /opt/vt/bin/pip install starlette==1.7.0 uvicorn==0.54.0 pydantic==2.13.5 cryptography==50.0.1 pytest==9.1.1
export PATH=/opt/vt/bin:$PATH LAB_DIR=/var/tmp/veritrace-lab
sudo -E scripts/lab-postgres.sh init      # loopback cluster on 55432, roles, secrets in $LAB_DIR/secrets.env (0600)
sudo -E PYTHONPATH=src python3 -m pytest -q tests     # expect 153 passed (uses the TEST DOUBLE; regression only)
```

## 4. Genuine upstream configuration

Start the **new disposable** native lab on Windows only after authorization (`python infrastructure\compellio\native-lab\lab.py start`). Then record:

```bash
curl -s -X POST -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' http://127.0.0.1:28545   # expect 0x7a69 (31337)
curl -s -X POST -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["0x0",false]}' http://127.0.0.1:28545  # record genesis hash
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:26060/swagger/v1/swagger.json     # expect 200 and NO X-Test-Double header
```

Write `$LAB_DIR/upstream.env` (mode 0600; contains no secrets):

```
VERITRACE_REGISTRY_BASE_URL=http://127.0.0.1:26060
VERITRACE_RPC_URL=http://127.0.0.1:28545
VERITRACE_CHAIN_ID=31337
VERITRACE_UPSTREAM_KIND=GENUINE_LAB
VERITRACE_REGISTRY_TIMEOUT_SECONDS=60
```

**Required identities:**

| Identity | Required value |
|---|---|
| Registry source | `compellio/DCAP.Web@341ddd7a9b171c89b0411ce63199cb0b41623379`, verified by `lab.py` against `publish-artifacts.json` |
| Chain | Anvil 1.5.1, chain ID 31337, genesis hash as recorded above for this disposable run |
| TAR runtime code | expected 5,727 bytes with SHA-256 `20f41f90c9e8ce400f6a70943af2d304f4ce209772729c8e3ea41df238255d29` (observed 34 times in P04.02 and P04.02.01 genuine native evidence). **Pin only after re-observing it** (step 5). |

## 5. Start and pin the contract code (calibration)

```bash
sudo -E scripts/lab-up.sh fresh       # no --double: refuses unless upstream.env declares GENUINE_LAB
curl -s -H 'Host: 127.0.0.1' http://127.0.0.1:8780/health/ready
# require: registry.status == "UP", genuine_compellio == true, test_double_observed == false
```

Submit one calibration item and request its commitment, either with the console as `forensic` then `custodian`, or with the E2E script below. Before pinning, the intent **must** end in `MANUAL_REVIEW` with `INDETERMINATE:UNPINNED`. Then run:

```bash
PYTHONPATH=src VERITRACE_ENV_FILE=$LAB_DIR/app.env python3 -m veritrace registry pin-code --tar-id '<TAR id from the intent>'
```

Continue **only if** `code_size == 5727` and `code_sha256 == 20f41f90…5d29`; otherwise stop and report the divergence. Add `VERITRACE_EXPECTED_TAR_CODE_SHA256=<hash>` to `upstream.env`, then run `sudo -E scripts/lab-up.sh start` (this regenerates the trust file with `"kind": "GENUINE"`).

## 6. Genuine end-to-end and negative tests

```bash
PYTHONPATH=src VERITRACE_ENV_FILE=$LAB_DIR/app.env python3 scripts/e2e_workflow.py --require-genuine \
  --credentials $LAB_DIR/credentials.json --trust $LAB_DIR/trust.json --out ../docs/evidence/MEC03_GENUINE/E2E
```

`--require-genuine` exits 3 before any write unless readiness reports the declared genuine upstream. Expected results: step 7 VERIFIED with `genuine_anchor=true`; step 8 `CONFIRMED_COMMITMENT`; step 10 `VERIFIED`/exit 0 with `genuine_anchoring=true`. Steps 12a–d (tampering, untrusted signer, traversal) give FAILED/1, and 13a (RPC unreachable at the verifier) gives INCONCLUSIVE/2.

Additional negatives that are read-only toward the upstream:

```bash
PKG=../docs/evidence/MEC03_GENUINE/E2E/package.zip
python3 -c "import json,sys;t=json.load(open(sys.argv[1]));[n.update(kind='TEST_DOUBLE') for n in t['networks']];json.dump(t,open('/tmp/t_kind.json','w'))" $LAB_DIR/trust.json
PYTHONPATH=src python3 -m veritrace_verify verify $PKG --trust /tmp/t_kind.json; echo "exit=$?"    # expect 2 (INCONCLUSIVE: not genuine)
python3 -c "import json,sys;t=json.load(open(sys.argv[1]));[n.update(expected_code_sha256='0'*64) for n in t['networks']];json.dump(t,open('/tmp/t_code.json','w'))" $LAB_DIR/trust.json
PYTHONPATH=src python3 -m veritrace_verify verify $PKG --trust /tmp/t_code.json; echo "exit=$?"    # expect 1 (FAILED: WRONG_CONTRACT)
PYTHONPATH=src python3 scripts/recovery_demo.py --credentials $LAB_DIR/credentials.json --out ../docs/evidence/MEC03_GENUINE/RECOVERY   # 2 genuine writes; expect 14/14
```

Do **not** run interruption, shared-writer, oversize or string-root experiments (E2, E3, E5, E6): they need their own protocol and approval.

## 7. Preventing test-double fallback

- Never start `product/lab/registry_double.py`. It listens on 26061/28546, never on the genuine 26060/28545.
- `lab-up.sh` without `--double` refuses to start unless `upstream.env` declares `VERITRACE_UPSTREAM_KIND=GENUINE_LAB`.
- The application refuses a Registry configuration with no declared upstream kind. If a self-identified double sits behind a `GENUINE_LAB` declaration, intents end in `UPSTREAM_IDENTITY_CONFLICT` (never VERIFIED) and readiness reports `UPSTREAM_IDENTITY_CONFLICT`.
- The verifier needs `"kind": "GENUINE"` to anchor, and a self-identified double behind that declaration is UNTRUSTED.

## 8. Expected evidence artifacts (`docs/evidence/MEC03_GENUINE/`)

`E2E/readiness.json` (`genuine_compellio: true`), `E2E/steps.jsonl`, `E2E/intent.json` (`upstream_kind: GENUINE_LAB`, `genuine_anchor: true`, chain observations), `E2E/evidence_record.json`, `E2E/package.zip`, `E2E/verify_original.json` (`genuine_anchoring: true`), the negative-test reports, `RECOVERY/steps.jsonl`, the `lab.py health` JSON, the genesis hash, the `pin-code` output, and a `SHA256SUMS` manifest of tracked files. The repository `.gitignore` excludes `*.zip`, so record package digests in `EXCLUDED_ARTIFACTS.sha256`, or obtain an explicit developer decision before force-adding the synthetic packages. Never include `credentials.json`, `secrets.env`, `app.env`, key seeds, or any line from the Registry log that could contain the signer.

## 9. Known gaps that remain after a successful genuine run

A green run does **not** close these; they are recorded in `docs/reports/MEC03_PUBLICATION_REPORT.md` (REGISTRY_EVENT_BINDING_GAPS):
- transaction receipt status and update-event binding are not checked;
- genesis identity is not pinned in config or trust;
- the Registry receipt routes are not cross-checked;
- `min_confirmations` defaults to 0 and there is no reorg recheck;
- Registry readback is optional in the verifier.

Record the genesis hash and receipts **manually** as evidence for this run.

## 10. Safe shutdown

```bash
sudo -E scripts/lab-up.sh stop          # stops the product API (and a double, if one was ever started)
sudo -E scripts/lab-postgres.sh stop
```

On Windows, stop only the disposable run that this session started (`lab.py stop`), and keep its run directory as evidence. Never delete or modify earlier run directories.
