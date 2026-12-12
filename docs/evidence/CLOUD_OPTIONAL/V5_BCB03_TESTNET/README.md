# CLOUD_OPTIONAL / V5_BCB03_TESTNET: candidate v5 changes

## Scope

- **Branch:** `cloud/v5-bcb03-testnet`, based on `cloud/checklist-fixes` (`e6ab267`, itself on integration
  `80a6450`).
- **Where and when:** run in the Cloud workspace on 2026-12-12.
- **Upstreams:** TEST DOUBLEs and offline recordings only. No genuine Registry, BCBCTI or chain write was made.
- **Owner decision:** Hata Zeka, 12 Dec 2026, 11:54 CET, "mire fillo", in reply to the plan for BCB-03, the testnet
  receipt race and a reviewer quickstart.

## Summary

| Change | Before | After | Files |
|---|---|---|---|
| **BCB-03 / BCB-04**: BCBCTI manifest TAR resolved via the Registry and bound to the chain | Tests, before the fix: **5 failed**. The binding stayed `INDETERMINATE OBSERVED_PENDING_M12_REGISTRY_AND_CHAIN_VERIFICATION` even for a real TAR. Driver on the v4 tree against a TAR-creating double: 10/0 with 6b `INDETERMINATE`. | Tests: **6 passed**: verified, wrong object `FAILED`, receipt not confirmed `FAILED`, unknown TAR `INDETERMINATE`, other chain or later version not judged, and a check on recorded genuine data. Related BCBCTI tests: 22 passed. Driver on the v5 tree: **10/0**, with 6b `VERIFIED_SIMULATED M12_REGISTRY_AND_CHAIN_VERIFIED`. | `BCB03/` |
| **Testnet**: the Registry's `DeployAsync` receipt race (AUTH-07 HTTP 500) | The Registry's call sequence against a slow-mining chain throws `NullReferenceException` at `TARContract.cs:130` after 2.0 s, although the deployment was sent. | Through the loopback receipt relay, the same sequence returns the contract after 5.0 s. The write was sent once. The relay log shows the receipt held 3.0 s and polled 6 times. Relay and helper tests: **11 passed**. | `RELAY/` |
| **Reviewer quickstart** | REVIEWERS.md section 1 was run by hand, step by step. | `product/scripts/reviewer-quickstart.sh`: **PASSED**, 42/0. Verifier outputs: VERIFIED_SIMULATED (exit 4), FAILED (exit 1) and INCONCLUSIVE (exit 2). With `--with-tests`: **743 passed** (`quickstart-no-install-with-tests.txt`, the committed script). Without PyPI it stops cleanly, with pip's error and rc 1. `…r1-before-quoting-fix.txt` is an earlier run of an uncommitted draft whose verifier-summary lines raised a Python SyntaxError (fixed before the commit); its counts are the same. | `QUICKSTART/` |
| **Regression** | v4: 737 per vault profile | **743 passed** with the vault plain and **743 passed** with `VT_TEST_VAULT_ENCRYPTION=1`. e2e with `--tar-profile`: **46/0**. Frontend contract pins: all 12 match. | `REGRESSION/` |

## BCB-03: what is checked

Before v5, reconciliation stopped at the manifest entry. Now `veritrace/bcbcti_m12.py` takes the entry's TAR
identifier, version and receipt. Every read is GET-only (`read_only()`).

1. **TAR scope.** The TAR must be on the configured chain at Registry version 1, the CREATE.
2. **Stored bytes.** `GET /api/v1/TAR/version/raw/{tar}:1` returns the stored bytes. They must be a strict-JSON
   `stixBundle` whose STIX `artifact` carries Base64(SHA-256(RFC 8785 object)) equal to this tenant's stored digest.
3. **Registry and chain.** The gateway's own `observe` then runs, the same code that verifies VERITRACE's own
   commitments:
   - Registry version raw, receipt and receipt raw, against the manifest's TAR id, version and receipt;
   - SHA-256 of the raw bytes bound to the chain: pinned genesis, runtime and creation code, `Updated(0, …)`,
     `getChecksum(0)`, receipt and transaction.

The **receipt check is the independent one**. The `checksum` passed in the envelope is SHA-256 of the bytes just
read, so the envelope's checksum comparison adds nothing on its own. The independent check is that the Registry's
receipt route, reached with the receipt id from BCBCTI's manifest, reports the same TAR, version and checksum.

**Results.**

- `VERIFIED` needs a genuine BCBCTI, Registry and chain. Against any TEST DOUBLE the best result is
  `VERIFIED_SIMULATED`.
- `FAILED` covers a wrapper that does not reference the object, a non-`stixBundle` profile, and Registry or chain
  contradictions.
- Anything that cannot be completed stays `INDETERMINATE` with `binding.m12.reason`.

**Both assumptions hold on genuine data** (`BCB03/recorded-genuine-check.txt`). This is the P04.02 recording:
genuine BCBCTI, Registry and Anvil, block 18.

- SHA-256 of the stored wrapper is the on-chain `getChecksum(0)` `0x4499fa0c…dfe6`.
- The wrapper's artifact hash `62Ecdhc6…7c=` equals VERITRACE's RFC 8785 digest of the submitted object.

**Other changes.**

- The BCBCTI TEST DOUBLE takes `--registry URL`. With it, the double creates each TAR in the lab's Registry TEST
  DOUBLE in that wrapper shape; without it, the old placeholder TAR stays.
- Step 6b of `bcbcti_submission_run.py` now requires `VERIFIED` on a genuine laboratory, or `VERIFIED_SIMULATED`
  against a TEST DOUBLE.

## Testnet relay: what it does and does not do

`infrastructure/compellio/testnet/receipt_relay.py` forwards every request to the node once and returns the node's
bytes unchanged. Its only exception is a `null` answer to `eth_getTransactionReceipt`: that one it repeats as a read,
for up to 120 s.

It never sends, signs, changes or resends a transaction, and it listens on 127.0.0.1 only. VERITRACE's gateway and
verifier read the public node directly, not through the relay.

`registry_testnet.py --via-relay http://127.0.0.1:PORT/` points the Registry at it, and accepts 127.0.0.1 only. Root
cause and source lines: [PUBLIC_TESTNET_RUNBOOK.md](../../../competition/PUBLIC_TESTNET_RUNBOOK.md#registry-receipt-race-learned-from-auth-07-12-dec).

## Not shown here (needs the owner's machine and new authorizations)

- **AUTH-08**, a genuine BCBCTI submission on v5. This is the only way to show `VERIFIED` for BCB-03. If the
  genuine Registry's raw route or receipt route behaves differently from the recording, the result is
  `INDETERMINATE` or `FAILED`, and it is published as such.
- **AUTH-09**, a genuine Shadownet run on v5 through the relay. This is one write. Another upstream defect can still
  stop it, and then the run stays PARTIAL.
- **Later TAR versions (BCB-05)** are not judged.
- **The genuine BCBCTI laboratory chain** is local Anvil 31337 under `LAB_ANVIL_INCLUSION`, which is not production
  finality.
- **Frontend.** The console shows the new binding values through the existing reconciliation fields; no screen was
  changed. Vitest and Playwright were not rerun in Cloud. The contract pin of `bcbcti_observation.py` was re-recorded,
  and all 12 pins match.
