# Run context of genuine run C (AUTH-04, Etherlink Shadownet, TAR Profile): PARTIAL

`competition_genuine_run.sh` stopped before `genuine_run_record.py` ran, so the parent directory has no record
files. This directory holds the context. Every value in [RUN_CONTEXT.json](RUN_CONTEXT.json) is copied from the
harness record
[`docs/evidence/VSCODE/AUTH04/AUTH04_SHADOWNET_GENUINE.json`](../../VSCODE/AUTH04/AUTH04_SHADOWNET_GENUINE.json), from its
private archive (the product's profile intent and workflow steps), or from read-only queries to the public node.
[AUTHORIZATION.txt](AUTHORIZATION.txt) is the owner's AUTH-04 text, verbatim.
[PREFLIGHT.json](PREFLIGHT.json) is the output of
`registry_testnet.py preflight --key-file …`, run on the host before the run.
[NONCE.json](NONCE.json) holds the wallet nonce and balance before and after.

| Item | Value |
|---|---|
| Authorization | AUTH-04, decided by the owner on 11 December 2026. The wallet was funded from the faucet and confirmed by the owner on 12 December. Publication as a partial result was decided by the owner after the run |
| Code | Tag `veritrace-challenge3-submission-v3` (object `445c5ba`) → commit `afda8e251f307017cf877fd81fe086673dca7727`, product tree `4d2a7bab2d009e5d36e7e999570aa5854712fe7b` (IO3 in [INTEGRATION_OPTIONAL](../../INTEGRATION_OPTIONAL/README.md)) |
| Network | Etherlink Shadownet, chain 127823, `https://node.shadownet.etherlink.com` (BlockJump Getting Started Guide v1.1, p.1 step 6 and p.3). Policy `PUBLIC_TESTNET_DEPTH`, minimum 3 confirmations: not finality, not mainnet |
| Genesis | `0x65709dcc615e0b4de1a0534d3975974b0db7f66c77e20db7ecdaf537ac8c5f3c`. Trust on first use: `lab-up.sh` ran without `--expect-genesis` |
| Registry | `ghcr.io/compellio/dcap-web@sha256:3784b77c…69b7`, from its digest-verified image rootfs as image user 1654, on `127.0.0.1:26060`. Environment from `registry_testnet.py` `registry_environment`: Development, `DCAP__BlockchainUrl https://node.shadownet.etherlink.com/`, `DCAP__BlockchainId 127823`. The image has no `/etc/resolv.conf`, so the distro's was copied into the rootfs |
| Key | The key file is outside the repository. It was staged into the run's tmpfs with no digest entry and passed to the Registry only through its process environment. `log_leaks_key` on the Registry log returned False, and the file was then deleted. The harness also scanned the fixture output and the private archive: no occurrence |
| Isolation | Outbound variant: VERITRACE-MEC06-TEST, `unshare --pid --fork --mount`, tmpfs, **no `--net`**. AUTH-04 is a public-testnet run: the Registry writes to `node.shadownet.etherlink.com`, and the product and verifier read it, which a loopback-only namespace cannot reach. Links `lo`, `eth0`. VERITRACE-LAB was Stopped before and after |
| Egress | Observed: `152.236.9.75:443` (node.shadownet.etherlink.com) from `python3` and `dotnet`, and nothing else. This is a **lower bound**: a 0.5 s sampler of established TCP connections of the run's own processes, which can miss short connections |
| lab-up | `lab-up.sh fresh --registry http://127.0.0.1:26060 --rpc https://node.shadownet.etherlink.com --testnet --single-tar` printed `Network Etherlink Shadownet … [PUBLIC_TESTNET_DEPTH, min 3]` and `Upstream GENUINE_LAB declared - no TEST DOUBLE signal observed` |
| Preflight | registry UP, genuine_compellio true, batch_anchoring false, migrations CURRENT, chain_trust PINNED, genesis MATCHES_PIN: all OK |
| Workflow | Steps 1 to 5c passed (14 recorded). 5c: profile registration 202 at 07:44:13Z; the Registry answered 201 after 6.3 s. 5d: FAIL |
| Profile TAR | `urn:tar:eip155.127823:0xf2e45e8bc6882a9b5cbf074ed28ff6f85e8c9dc3` v1. Receipt `02471ce9-2797-41cb-9bab-c4a05d24981b`. Transaction `0x184bf8690e5bef93216158e50f1e7acc079d7f87c774b70f471d9fd503274f92`, block 7800786, receipt status 1, from the wallet with nonce 0 (read afterwards with `eth_getBlockByNumber` and `eth_getTransactionReceipt`) |
| Binding checks | Passed: chain_id 127823; genesis_identity; contract_code_present (5,727 bytes); contract_code_identity `20f41f90c9e8ce400f6a70943af2d304f4ce209772729c8e3ea41df238255d29`. Failed: rpc_available, `eth_getLogs: -32062 Block range is too large` |
| Registry check | MATCH: `version/raw` and `receipt/raw` both return the payload (sha256 `58d6a8ad…5cc0`, 1,341 bytes), no TEST DOUBLE signal |
| Stop | Step 5d: `MANUAL_REVIEW`, reason `BLOCKCHAIN_UNAVAILABLE`, after 5 observations. The guarded script stopped: no manifest TAR, no record, no independent verifier run |
| Wallet | `0x6a974aa27ffb3979649d6dae3534ce42d5585a3f`: nonce 0 → 1; balance 4,900,000,000,000,000,000 → 4,862,420,732,000,000,000 wei (4.9 → 4.8624 XTZ) |
| AUTH-04 balance | At most 2 contract creations; **1 used**. No retry |
| Explorer | Transaction page and contract page: each opened once, both HTTP 200 (see the parent README) |
| Rehearsal | `AUTH04_REHEARSAL`, the same variant: a read-only `eth_chainId` from the public node returned 127823; the Registry rootfs started against Shadownet with a throwaway, never-funded key (no key in its log); `lab/registry_double.py --chain-id 127823 --block-interval 1` as the upstream; the guarded script refused at its preflight with 0 TAR posts; the procedure with `--tar-profile` ran 39 steps with 0 failures. The double accepts any `eth_getLogs` range, so it could not show the stop |

## Root cause (product defect, confirmed in code)

`product/src/veritrace/registry/transport.py:195` (the gateway's binding) and
`product/src/veritrace_verify/chainbind.py:67` (the independent verifier) both call `eth_getLogs` with
`fromBlock: 0x0` and `toBlock: <head>`. A local Anvil chain and the TEST DOUBLE serve that range. The public
Shadownet node, at about 7.8 million blocks, refuses it with `-32062 Block range is too large`. The product correctly
classified this as `BLOCKCHAIN_UNAVAILABLE` and did not claim a binding. Cloud is bounding the log scan. A new run
needs a new owner decision.

## Limitations

- **Binding.** The profile TAR's binding was not completed. It is not VERIFIED by the product, and no independent
  verifier ran.
- **Record.** There is no manifest TAR and no `genuine_run_record.py` record for this run.
- **Genesis** was pinned by trust on first use.
- **Depth.** `PUBLIC_TESTNET_DEPTH` is a minimum confirmation depth on a testnet, not finality.
- **Egress.** The egress list is a lower bound.
- **Raw outputs** stay in a private archive (`privateArchiveSha256` in the harness record) and are not published.
- **Status.** This is laboratory evidence. It is not formal acceptance, and no gate is set.

`SHA256SUMS` in this directory covers every other file in it.
