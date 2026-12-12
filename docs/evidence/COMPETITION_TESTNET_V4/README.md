# Etherlink Shadownet, genuine run C again (AUTH-07): PARTIAL result

**Result: PARTIAL.** The run made one genuine contract creation on the public Etherlink Shadownet testnet (chain
127823). It was a TAR carrying VERITRACE's profile payload, but the genuine Registry did not record it. The run
then stopped, fail-closed, at the profile TAR's binding.

The run used VERITRACE's guarded genuine run (`product/scripts/competition_genuine_run.sh`,
`VERITRACE_GENUINE_TAR_PROFILE=1`). It was made on tag `veritrace-challenge3-submission-v4` (commit `ae97db9`, product
tree `7f7398a`) on 12 December 2026 at 09:28 UTC, once, with no retry. `genuine_run_record.py` wrote no record, so
this directory holds no generator output. The context is in [`run-context/`](run-context/README.md).

## What happened

1. **The Registry wrote the TAR, then failed.** The genuine Compellio Registry sent the deployment transaction, which
   succeeded on chain. It then failed with `NullReferenceException` in `TARContract.DeployAsync` (line 130) and
   answered HTTP 500 "Contract deployment failed ... enough funds". The wallet had 4.86 XTZ. The cause inside the
   Registry is not confirmed. The same call succeeded in AUTH-04.
2. **The orphan TAR holds VERITRACE's payload.** It commits exactly VERITRACE's profile payload, but the Registry did
   not record it. `getChecksum(0)` on the contract, read at the latest block, is
   `0xfeb4947a77bb1962ce18320a77ede9c411ad86212eb9c7f83f8852a43da08f95`. That equals the profile intent's
   `payload_sha256`.
3. **VERITRACE did not resend.** It looked the TAR up in the Registry five times: 404 each time, 0 matches. It then
   stopped at `MANUAL_REVIEW` / `EFFECT_NOT_LOCATED_NONEXECUTION_UNPROVEN`, because the Registry holds no record to
   bind. This is the designed fail-closed path: the product claims neither success nor absence.
4. **The guarded script stopped.** There is no manifest TAR, no record and no independent verifier run.

This is not a VERITRACE defect. The v4 bounded `eth_getLogs` scan was not reached, so this run neither confirms nor
refutes it on the public node.

| Item | Value |
|---|---|
| Orphan TAR contract | `0xaf3b6b9b41c13c1c39028e6d7a4843451e2ad908`: 5,727 bytes of code, code identity `20f41f90…255d29` (the pinned Registry TAR contract, the same as AUTH-04's profile TAR) |
| Transaction | `0x192689dd47259bc87f4469b0b2258d38aab2a52afcc30d6407947f1bce5b943d`, block 7801841, receipt status 1. A contract creation from the run's wallet, nonce 1 |
| `getChecksum(0)` | `0xfeb4947a…8f95`, equal to the profile payload's SHA-256 |
| Wallet | `0x6a974aa27ffb3979649d6dae3534ce42d5585a3f`: nonce 1 → 2; balance 4.8624 → 4.8248 testnet XTZ (fee 0.037579268 XTZ, the same as AUTH-04's) |
| Registry response | HTTP 500 after 6.0 s. The Registry has no TAR for this intent (lookups 404) |
| Product outcome | 5d `MANUAL_REVIEW` / `EFFECT_NOT_LOCATED_NONEXECUTION_UNPROVEN`, `tar_id` null, no resend |

## Explorer

Each link was opened once, on 12 December 2026:

| Link | HTTP |
|---|---|
| [Transaction](https://shadownet.explorer.etherlink.com/tx/0x192689dd47259bc87f4469b0b2258d38aab2a52afcc30d6407947f1bce5b943d) | 200 (`text/html`, 09:38:28 UTC) |
| [Contract (the orphan TAR)](https://shadownet.explorer.etherlink.com/address/0xaf3b6b9b41c13c1c39028e6d7a4843451e2ad908) | 200 (`text/html`, 09:38:28 UTC) |

**AUTH-07 balance.** At most 2 contract creations were allowed, and 1 was used. There was no retry; a new run needs
a new owner decision.

This run follows the PARTIAL AUTH-04 run in [`../COMPETITION_TESTNET/`](../COMPETITION_TESTNET/README.md), which is
unchanged. That run stopped on a product defect (an unbounded `eth_getLogs`), which v4 fixes.

| File | Content |
|---|---|
| [`run-context/`](run-context/README.md) | The AUTH-07 text, the preflight JSON, the wallet nonce and balance before and after, the run context and its README |
| `SHA256SUMS` | SHA-256 of `README.md` |
