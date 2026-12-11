# Vault read path reports the stored object's encryption state

**Problem.** Reproduced on the submission tag `c4bc920`, and recorded by VS Code as a WP2 residual:
`VaultService.read_original`, and therefore the `X-Encryption-Status` header of
`GET /api/v1/evidence/{id}/content`, reported `vault_crypt.status()`. That is the key state of the reading process,
not the state of the object. A legacy plaintext original read by a keyed process was labelled
`LAB_AES256GCM_NOT_PD04`.

**Before.** `before.txt`: `test_read_original_reports_the_stored_object_state_not_the_process_state` fails with
`LAB_AES256GCM_NOT_PD04`; the encrypted control passes.

**Fix.**
- `vault_io.read_beneath_with_status` reads the 8-byte header from the same link-refusing descriptor that is
  decrypted and returned.
- `read_original` reports that header's state.
- `read_beneath` keeps its signature by delegating.
- The now-unused `vault_crypt` import is removed from `vault.py`.

**After.** `after.txt`: `test_vault_hardening.py` passes 8/8. The full-suite runs, both vault profiles, are in
`../REGRESSION`.
