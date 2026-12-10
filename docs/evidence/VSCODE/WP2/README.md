# WP2: PRB-CL-30 laboratory vault hardening

**Branch:** `feature/vscode-wp2-vault-hardening`, from base `89182dd264ca0de735746c98a05c89a930bd5db1`.

**Commits:**

| Commit | Content |
|---|---|
| `67d67ce` | Five tests, written first (steps 1–4 and a control) |
| `8c940c7` | Fix, steps 1–5 |
| `2a75fa8` | Frontend drift pin for `veritrace/api.py` re-recorded (see "Frontend") |
| `b785961` | A sixth test, for step 5, which had none (see "Step 5 test") |

**Product tree after WP2:** `aa7a89cf8d063ea8e86b41ba70d4a819c1c5b5c2`. Frontend tree
`f014cd2e80035c6451f7d106ef4d8e78fcea74fb`; it differs from the base only in the drift manifest. No migration was
added.

Scope: SC-06 laboratory encryption at rest (`LAB_ONLY_NOT_PD04`). PD-04 stays lab-only. Nothing here is a
production key-lifecycle policy.

## Defects and fixes

| Step | Defect reproduced before the fix | Fix (`8c940c7`) |
|---|---|---|
| 1 | The key file was read through a symbolic link. | `VaultCipher.from_file` opens with `O_NOFOLLOW` and refuses a link (`ELOOP`). |
| 2 | A key file owned by another user, or one that is group/world accessible, was accepted. | After opening, `fstat` must show a regular file owned by the effective user with no permission bits beyond owner read and write (`mode & 0o177 == 0`). The test runs as root and changes the owner to 65534; otherwise it substitutes the effective UID. |
| 3 | When encryption was required, a stored object replaced by plaintext was still served. | `configure(cipher, require_encrypted=True)`. An object without the `VTVAULT1` header is refused with `PLAINTEXT_WHERE_ENCRYPTION_REQUIRED`. `ObjectStore.verify` returns false, `read_verified` raises, and `open_plain` raises. The reason is an authentication failure in `storage.AUTHENTICATION_FAILURES`. |
| 4 | Registration recorded the process encryption state instead of the stored object's state. | `vault_io.inspect_beneath` returns digest, size and the stored object's status. `VaultService.register_original` records that status in the row, the audit detail and the response. |
| 5 | Nothing switched the requirement on. | `Settings.vault_require_encrypted` (needs `vault_key_file`), passed by `Services` to `vault_crypt.configure`. `scripts/lab-up.sh` writes `VERITRACE_VAULT_REQUIRE_ENCRYPTED=1` only for a store created with the key: it creates the marker `vault.require-encrypted` only when the data directory holds no stored object, and `fresh` removes it with the data directory. Stores that may hold legacy plaintext keep working. |

## Step 5 test

The five tests specified for PRB-CL-30 cover steps 1–4 and a control. Step 5 had no test. `b785961` adds
`test_prb_cl_30_require_encrypted_is_switched_on_only_for_a_store_created_with_the_key`. It runs the unchanged
`write_env` function of `scripts/lab-up.sh` against a synthetic laboratory directory, then checks:

- a fresh store gets the marker and the requirement, and `load_settings` reads it from the written `app.env`;
- the marker is kept once objects exist;
- a store that holds objects but has no marker gets neither the marker nor the requirement;
- the plaintext profile gets neither key nor requirement;
- `fresh` removes the marker;
- the requirement without a key file is refused;
- `Services` passes the flag to the vault in both directions.

It was written after the fix. Its before-state is the probe run `WP2_STEP5_BEFORE_TARGETED.json`: the probe
`d01e4ab` is the tests-first commit `67d67ce` plus this test, is local and is not published.

## Evidence

All runs are in the private synthetic fixture: PostgreSQL 16.16, Python 3.12.3, unshared network namespace,
loopback only, labelled TEST DOUBLE, no genuine or external operation.

| Record | Commit | Profile | Result |
|---|---|---|---|
| `WP2_BEFORE_TARGETED.json` | `67d67ce` (tests only) | default | 1 passed (the control case), **4 failed** |
| `WP2_AFTER_DEFAULT.json` | `8c940c7` | default | **656/656 passed** (651 base + 5 new) |
| `WP2_AFTER_ENCRYPTED.json` | `8c940c7` | `VT_TEST_VAULT_ENCRYPTION=1` | **656/656 passed** |
| `WP2_E2E_BUNDLED_DOUBLE.json` | `8c940c7` | `lab-up.sh fresh --double` | **42/42 passed**; readiness `vault_encryption: LAB_AES256GCM_NOT_PD04` |
| `WP2_STEP5_BEFORE_TARGETED.json` | probe `d01e4ab` | default | **1 failed**: `write_env` wrote `app.env` without `VERITRACE_VAULT_REQUIRE_ENCRYPTED=1` (first assertion) |
| `WP2_STEP5_AFTER_DEFAULT.json` | `b785961` | default | **657/657 passed** (651 base + 6 new) |
| `WP2_STEP5_AFTER_ENCRYPTED.json` | `b785961` | `VT_TEST_VAULT_ENCRYPTION=1` | **657/657 passed** |
| `WP2_E2E_REQUIRE_ENCRYPTED.json` | `b785961` | `lab-up.sh fresh --double` | **42/42 passed**; `vaultProfile`: key-file line 1, require-encrypted line 1, marker 1 |
| `WP2_FRONTEND_AFTER/` | `b785961` | host frontend gates | ESLint 207 files 0 findings, build passed, **Vitest 661/661**, Playwright incidents 4 and standard 461 passed + 279 opt-in skips, 0 unexpected |

Before the fix, the four failures show the defects:

- the symbolic link and the foreign owner did not raise;
- `configure()` had no `require_encrypted`;
- registration recorded `LAB_AES256GCM_NOT_PD04` for a plaintext object.

The control case, `test_prb_cl_30_control_private_regular_key_file_of_the_service_user_loads`, passed before and
after.

`WP2_E2E_BUNDLED_DOUBLE.json` shows that the key file was in use (readiness), but readiness does not report the
requirement. For `WP2_E2E_REQUIRE_ENCRYPTED.json`, the harness records three non-secret facts from the
laboratory directory after `lab-up.sh fresh --double` (field `vaultProfile`): whether `app.env` has the key-file
line, whether it has `VERITRACE_VAULT_REQUIRE_ENCRYPTED=1`, and whether the marker file exists. No value is
copied.

## Frontend

PRB-CL-30 changes `veritrace/api.py`: the `vault_crypt.configure` call now passes `require_encrypted`. The frontend
drift guard (`product/frontend/src/live/domain/inventory.test.ts`) pins the digest of `api.py`, which is already an
integration override. The change affects no route, response or permission that the console consumes. `2a75fa8`
therefore re-records only that digest (`47101b5c…` to `1e5131cb…`), as Codex did for earlier integration changes;
`qualifiedBackend` is unchanged. The guard fails when a pinned backend file changes without a re-pin. WP1 observed
this (Vitest 660/661 before its re-pin); WP2 was not run without its re-pin.

## Limitations

- `read_original` metadata and the `X-Encryption-Status` response header still report the process encryption
  state, not the stored object's state. Registration (step 4) records the object state. This residual is outside
  the five PRB-CL-30 steps and is left open.
- Laboratory scope only (`LAB_ONLY_NOT_PD04`). Key rotation, escrow and the production key lifecycle are not
  defined here.
- Results are synthetic-fixture results. They are not formal acceptance and set no gate.
