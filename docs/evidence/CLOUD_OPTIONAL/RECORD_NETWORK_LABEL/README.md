# CLOUD_OPTIONAL / RECORD_NETWORK_LABEL: the genuine-run record names the network it ran on

**Reproduced.** `scripts/genuine_run_record.py` labelled every genuine record
`GENUINE_COMPELLIO_REGISTRY_LOCAL_LAB_CHAIN`, with the statement "… and a local Anvil chain". It did so even when
readiness reported the approved public testnet, `PUBLIC_TESTNET_DEPTH` on Etherlink Shadownet (chain 127823). A
testnet run (C) would therefore have published a false description.

It also accepted a binding on a chain other than the one readiness reported.

**Fix.** The label and statement now follow the readiness chain trust:
- for the testnet, the label is `GENUINE_COMPELLIO_REGISTRY_PUBLIC_TESTNET`, and the statement names the
  network, the minimum depth, and "not finality, not mainnet";
- the laboratory chain is unchanged;
- a binding on a different chain refuses the genuine label.

| File | Result |
|---|---|
| `before.txt` | 2 failed, 11 passed |
| `after.txt` | 13 passed |

This is a record tool only. No runtime or verifier code changed.
