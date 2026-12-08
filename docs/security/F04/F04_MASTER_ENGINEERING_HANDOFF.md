# F04 → Master Engineering integration handoff

| | |
|---|---|
| Published branch | `feature/veritrace-security-hardening` (dedicated; not merged; no pull request) |
| F04 source commit | `66d9f7f1d3068dad971ac3494d10de98473467ac` (security/f04: code, tests, tools, probes, patch, deployment candidates) |
| F04 evidence commit | `cc6435dfde7cd7ed17b047cc4a20908db8ee71d1` (docs/security/F04, docs/evidence/F04) |
| Publication commit | The branch head that contains this file (reported in `F04_PUBLICATION_RECORD.md` and the publication report) |
| Tested baseline | `b70c1af0ba56bfada13df6faade7bfa9e3a850ef` (MEC04.02); product tree `dfb7b9c4973a6e4ac2344c5374614d3c76848a21` |
| Patch | `security/f04/patches/F04-INT-01_product_hardening.patch` |
| Patch SHA-256 | `ec9b6225c894660d95697f103476f2af850fcbb29d764ba9a6082da443db63b0` |
| Patched product tree | `645fd3c4ab9010e516e1a8c1a5f939c4bf9b6f45` (fresh clone of b70c1af + patch, 2026-12-08) |
| Status | **Not integrated, not deployed.** The product today is b70c1af without these corrections. |

## 1. Exact changed files (+262 / −37)

| File | +/− | Change | Closes |
|---|---|---|---|
| `product/src/veritrace/identity.py` | +90 / −20 | `_Throttle.acquire`/`release`: in-flight attempts counted under the failure-read lock. Fixed-size SHA-256 keys with a length prefix. Window pruning; LRU cap 65,536. `_bounded_verify`: at most 4 concurrent scrypt verifications, 429 after a 10 s wait. Dependency faults are not counted as failures. | F04-APP-01, -02, -03 |
| `product/src/veritrace/strictjson.py` (new) | +122 | Strict JSON object parser: duplicate keys, NaN/Infinity, non-finite floats, integers over 20 digits, BOM, invalid UTF-8, lone surrogates, depth over 32 → `StrictJSONError(reason)`. Also `is_json_media_type`. | F04-APP-04 |
| `product/src/veritrace/api.py` | +20 / −12 | `json_body`: early Content-Length check (413), streaming bound, 415 for a media type other than `application/json` (charset utf-8 only), strict parse, `detail.reason`. | F04-APP-04, -05 |
| `product/src/veritrace/errors.py` | +4 | `UnsupportedMediaType` (415) | F04-APP-05 |
| `product/src/veritrace/storage.py` | +26 / −5 | `_open_regular`: `O_NOFOLLOW` and `O_NONBLOCK`, `S_ISREG`, then blocking. Staging is created with `O_EXCL`, `O_NOFOLLOW` and mode 0600. | F04-VLT-01, -02 |

Not changed: migrations 0001–0005 (byte-identical), the Registry gateway, the verifier, the engines, the web console and every original test. The patch adds no migration.

## 2. Integration sequencing (required)

MEC04.03 and MEC05 may have changed these files since b70c1af. **A clean apply on MEC04.02 does not guarantee a clean integration on newer candidates.**

1. On your integration branch, run `git apply --check` with the patch. If it does not apply cleanly, **do not force it**.
2. For each of the five files, inspect your changes against the F04 hunks and keep **both** implementations. The required behaviours are:
   - in-flight counting under the failure-read lock;
   - `_bounded_verify` on every login verification;
   - outage faults not counted as failures;
   - every JSON body through `strictjson.loads_object` and `is_json_media_type`;
   - every vault read through `_open_regular`.
3. Run the full integrated regression (§3) on your tree. Use `VT_PRODUCT_ROOT` so the F04 suite tests *your* product.
4. Only then update PROGRESS and BLOCKERS. Proposed text is in §7.

Do not merge `feature/veritrace-security-hardening` wholesale. It also carries F04 documentation and evidence that belong in `docs/`, not in a product merge.

## 3. Commands (verbatim, as used in F04)

```bash
P=security/f04/patches/F04-INT-01_product_hardening.patch
sha256sum $P    # must print ec9b6225c894660d95697f103476f2af850fcbb29d764ba9a6082da443db63b0
git apply --check $P && git apply $P

export LAB_DIR=/var/tmp/veritrace-lab
product/scripts/lab-postgres.sh init      # or: start (isolated loopback cluster; never a shared DB)
( cd product && PYTHONPATH=src python3 -m pytest -q -p no:cacheprovider tests )                   # F04: 315 passed, exit 0
( cd security/f04 && VT_PRODUCT_ROOT=$PWD/../../product python3 -m pytest -q -p no:cacheprovider tests )  # F04: 44 passed, exit 0
( cd security/f04 && python3 tools/mutate.py --product $PWD/../../product --out /tmp/mut.json )    # F04: 34 KILLED, 1 KILLED_TIMEOUT, 1 SURVIVED (M19, test gap)
product/scripts/lab-up.sh fresh --double                                                          # labelled TEST DOUBLE only
python3 product/scripts/e2e_workflow.py --credentials $LAB_DIR/credentials.json --trust $LAB_DIR/trust.json \
  --out /tmp/e2e --registry-control http://127.0.0.1:26061                                       # F04: 42/42
VERITRACE_ENV_FILE=$LAB_DIR/app.env python3 product/scripts/recovery_demo.py \
  --credentials $LAB_DIR/credentials.json --out /tmp/rec                                          # F04: 14/14
node product/tests/ui/console_walkthrough.mjs $LAB_DIR/credentials.json /tmp/ui                   # F04: 20/20
```

All state-changing checks use the isolated PostgreSQL cluster and the labelled TEST DOUBLE. **No genuine Registry TAR, STIX submission or chain transaction is created**; both genuine TAR allowances are already consumed.

## 4. Client-visible behaviour changes

- A JSON body sent with another media type gets 415. The console already sends `application/json` (UI 20/20).
- Ambiguous or invalid JSON gets 400 with `error.detail.reason`.
- Concurrent attempts beyond the failure limit, or a wait of more than 10 s for a verification slot, get 429.

## 5. Deployment configuration requirements

| ID | Requirement |
|---|---|
| ENV-REQ-01 | PostgreSQL **≥ 16.16** everywhere. CVE-2026-120154 was observed on 16.15 via the app role; see `F04_CODEX_LOCAL_POSTGRESQL_UPGRADE_HANDOFF.md`. **The F04 patch does not fix this.** |
| ENV-REQ-02 | `MALLOC_ARENA_MAX=2` for the API process. In the 2×2 factorial, the bound alone gave 545 MiB at 32 concurrent; bound plus setting gave 129–161 MiB; the setting alone had no effect. |
| ENV-REQ-03 | **One API process per limiter scope.** The throttle and verification bounds are in-process. N processes allow N × `login_max_failures` per window and N × 4 concurrent verifications. Add a shared limiter (database or proxy) before scaling out. |
| MIG-REQ-01 | None; the patch needs no migration. |
| MIG-REQ-02 (optional) | Forward-only 0006: `ALTER ROLE veritrace_app SET statement_timeout='30s'`, `lock_timeout='10s'`, `CONNECTION LIMIT 32`. Not tested by F04 as a migration. |

## 6. Known limitations and follow-ups

- **M19 test gap.** Add a test where a client declares a Content-Length over the limit and sends a short body; it must get 413 immediately. F04's probe shows the candidate does this, while the baseline and the mutant hold the connection (`docs/evidence/F04/m19_declared_length_probe.txt`).
- **F04-GW-01.** Parse Registry envelopes with `strictjson` in `registry/gateway.py`. This was left to MEC05.
- **DEP-REQ-01/02/03.** Drop the unused PyJWT and python-multipart; produce a hash-pinned lock in an isolated venv; move to cryptography 51.0.1 (bundled OpenSSL 4.1.1) once it can be installed and verified.
- **KEY-REQ-01.** The producer must refuse to sign with a non-ACTIVE or wrong-purpose `vt.keyref`. PD-04 still blocks validity periods, rotation, revocation and encryption at rest.
- **Not assessed.** npm (562), NuGet (69) and container images (6): no advisory route was available.
- The `vt_f04` reusable components are **not activated**. See `F04_COMPONENT_INTEGRATION_CONTRACTS.md`.

## 7. Proposed PROGRESS and BLOCKERS entries (for you to apply on integration)

> **F04** prepared tested security corrections for the MEC04.02 candidate (patch `ec9b6225…`): race-free bounded login throttling, bounded password verification, strict JSON admission with media-type checks, and vault reads refusing links and special files. Regression on the patched candidate: 315/315, F04 44/44, E2E 42/42, recovery 14/14, UI 20/20; mutation 35/36. SC01–SC20 on the patched candidate: 6 PASS, 9 PARTIAL, 0 FAIL, 4 BLOCKED, 1 NOT_VERIFIED. P35 is not passed.
>
> **Blocker (F04-DEP-01):** PostgreSQL 16.15 is affected by CVE-2026-120154. Reachable with raw SQL as the runtime role; not through the API. Closure: ≥ 16.16 and the F04 DB qualification passing.
