# Etherlink Shadownet, genuine run C (AUTH-04): PARTIAL result

**Result: PARTIAL.** The run made one genuine write on the public Etherlink Shadownet testnet (chain 127823): one
VERITRACE profile TAR, written by the pinned Compellio Registry for VERITRACE's guarded genuine run
(`product/scripts/competition_genuine_run.sh`, `VERITRACE_GENUINE_TAR_PROFILE=1`). The run then stopped at the
profile TAR's binding.

The run was made on tag `veritrace-challenge3-submission-v3` (commit `afda8e2`, product tree `4d2a7ba`) on
12 December 2026 at 07:44 UTC, once, with no retry. `genuine_run_record.py` wrote no record, so this directory
holds no generator output. The context is in [`run-context/`](run-context/README.md).

| Item | Value |
|---|---|
| Profile TAR | `urn:tar:eip155.127823:0xf2e45e8bc6882a9b5cbf074ed28ff6f85e8c9dc3`, version 1 |
| Transaction | `0x184bf8690e5bef93216158e50f1e7acc079d7f87c774b70f471d9fd503274f92`, block 7800786, receipt status 1, a contract creation from the run's wallet with nonce 0 |
| Wallet | `0x6a974aa27ffb3979649d6dae3534ce42d5585a3f`: nonce 0 → 1, balance 4.9 → 4.8624 testnet XTZ |
| Binding checks that passed | chain ID 127823; genesis `0x65709dcc…ac8c5f3c`; contract code present (5,727 bytes); code identity `20f41f90…255d29`, the pinned Registry TAR contract |
| Registry check | MATCH: the raw version and the receipt route return the payload bytes (sha256 `58d6a8ad…`) |

## Explorer

Each link was opened once, on 12 December 2026:

| Link | HTTP |
|---|---|
| [Transaction](https://shadownet.explorer.etherlink.com/tx/0x184bf8690e5bef93216158e50f1e7acc079d7f87c774b70f471d9fd503274f92) | 200 (`text/html`, 08:39:59 UTC) |
| [Contract (the profile TAR)](https://shadownet.explorer.etherlink.com/address/0xf2e45e8bc6882a9b5cbf074ed28ff6f85e8c9dc3) | 200 (`text/html`, 08:40:01 UTC) |

## Where it stopped

- **Step 5d** ("TAR profile anchored") observed `MANUAL_REVIEW` with reason `BLOCKCHAIN_UNAVAILABLE`, where
  `VERIFIED` was expected.
- **Cause.** The binding's `eth_getLogs` query from block 0 was refused by the public node:
  `-32062 Block range is too large`.
- **Consequence.** The guarded script stopped. There is no manifest TAR, no record, and no independent verifier run.

**Root cause: a product defect, confirmed in code.** Both of these query `eth_getLogs` from `fromBlock: 0x0` to the
head:
- the gateway, `product/src/veritrace/registry/transport.py:195`;
- the independent verifier, `product/src/veritrace_verify/chainbind.py:67`.

Anvil and the TEST DOUBLE accept that range. The public Shadownet node, at about 7.8 million blocks, does not. The
simulated-Shadownet runs could not show it.

**AUTH-04 balance.** At most 2 contract creations were allowed, and 1 was used. There was no retry; a new run needs
a new owner decision.

| File | Content |
|---|---|
| [`run-context/`](run-context/README.md) | The AUTH-04 text, the preflight JSON, the wallet nonce and balance before and after, the run context and its README |
| `SHA256SUMS` | SHA-256 of `README.md` |
