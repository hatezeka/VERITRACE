# Evidence requests

Only artifacts that are needed for a named criterion and are not available in any published branch. Nothing here asks for new writes; every item is an existing record or a read-only observation. Return items **sanitized**: no credentials (`credentials.json`, `secrets.env`, `app.env`), bearer tokens, private keys, wallet material, database dumps or LAB_DIR copies. Label every item GENUINE or TEST DOUBLE.

## ER-01 Codex Local genuine runtime records (CODEX.LOCAL.GENUINE.03 and the block-2 workflow)

**Why.** The genuine block-2 workflow run is referenced (F03 demonstration readiness: "not published") but absent from every branch. It is the only genuine evidence of VERITRACE's own gateway writing to the pinned Registry and Anvil, and it bears on P04 "real registration" and on the media-negotiation scope of REG07.1 and REG10.1 (MEC04.02 root cause). P04 and the ledger dispositions above do not depend on it, but V0-09 and the ledger notes do.

**From CODEX.LOCAL.GENUINE.03 (calibration, block 1)** — the minimum the MEC04.02 handoff §4 already lists:

1. `intent_id`, `tar_id`, Registry version, payload SHA-256 and length.
2. For each raw route, under the original JSON-first `Accept` and under `Accept: text/plain`: HTTP status, `Content-Type`, body length, body SHA-256, first and last byte in hex.
3. Receipt id, transaction hash, block number and block hash.
4. `SHA256SUMS` covering `CODEX.LOCAL.GENUINE.03_ENGINEERING_REPORT.md`, `CALIBRATION_RESULT.json`, `MEC04_01_SOURCE_REVIEW.json`.

**From the MEC04.02 requalification and the block-2 workflow TAR** — MEC04.02 handoff §5 and MEC04 handoff §7:

5. `git rev-parse HEAD HEAD:product` (expected product tree `dfb7b9c4973a6e4ac2344c5374614d3c76848a21`).
6. `db migrate` and `db status` output.
7. Saved step outputs 1–9: intents before and after, readiness, requalification record, independent `verify-commitment` JSON and exit code, upstream process list before and after (process names and PIDs only).
8. Workflow evidence directory `docs/evidence/MEC04_GENUINE/E2E` without `package.zip` payload bytes if they are sensitive: step summary, intent and receipt records, transaction hash, block number and hash, `Updated` event log, genesis hash, raw-route SHA-256 values, package verification JSON with exit code, and the eight read-only verifier negatives.
9. A statement of total Registry writes (expected 2: one calibration, one workflow) and confirmation that the native Registry and Anvil were not restarted onto a different state.
10. `SHA256SUMS` over everything returned and a secret-scan result.

**Owner of the return.** Codex Local, on the developer's instruction. **Use.** Mapped to REG04.1, REG07.1, REG10.1, AC-P03-19/20 (reinforcement only) and V0-09; the requalified disposition `REQUALIFIED_BOUND_ORIGINAL_INVALID_RETAINED` still needs the separate developer approval noted in the MEC04.02 handoff.

## ER-02 Official artifacts for the clean-checkout hash check

**Why.** `docs/official/` is git-ignored because redistribution rights are unverified, so SRC-01 reports NOT_PRESENT in every clean checkout. Supply C, T and G out of band to the qualification runner (not to Git) so SRC-01 can compare them against the source register (`9335B52C…`, `E822DE6B…`, `A19211EA…`).

## ER-03 Withheld P04 screenshots and logs (optional)

Eleven report links point at deliberately ignored files (`EXPLORER_*.jpg`, `automated-tests*.log`). Structured evidence already exists, so these are not needed for acceptance. List them only if a reviewer asks for visual confirmation.

## Not requested

- No vendor contact (Axon or others) and no Compellio contact. Both need owner authorization (V0-14, V0-08).
- No new Windows-host measurements: those follow V0-11.
