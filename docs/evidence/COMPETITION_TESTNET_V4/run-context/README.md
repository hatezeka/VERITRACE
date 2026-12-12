# Run context of genuine run C again (AUTH-07, Etherlink Shadownet, TAR Profile): PARTIAL

`competition_genuine_run.sh` stopped before `genuine_run_record.py` ran, so the parent directory has no record
files. This directory holds the context. Every value in [RUN_CONTEXT.json](RUN_CONTEXT.json) comes from one of:
- the harness record
  [`docs/evidence/VSCODE/AUTH07/AUTH07_SHADOWNET_GENUINE.json`](../../VSCODE/AUTH07/AUTH07_SHADOWNET_GENUINE.json);
- its private archive: the product's profile intent and workflow steps, and the Registry log;
- read-only queries to the public node after the run.

The other files:
- [AUTHORIZATION.txt](AUTHORIZATION.txt) is the owner's AUTH-07 text, verbatim, followed by the owner's decision
  line. The text names where the key file is kept. It does not contain the key.
- [PREFLIGHT.json](PREFLIGHT.json) is the harness's read-only preflight of the wallet (`registry_testnet.preflight`),
  run on the host before staging.
- [NONCE.json](NONCE.json) holds the wallet nonce and balance before and after.

| Item | Value |
|---|---|
| Authorization | AUTH-07, decided by the owner on 12 December 2026 (decision line: "Owner decision (Hata Zeka, 12 December 2026, 09:44 CET): "mire opsioni 1"."). Publication as a partial result was decided by the owner after the run |
| Code | Tag `veritrace-challenge3-submission-v4` (object `2479f8d`) → commit `ae97db9c98094c4f6dabc9945940d943d66050f7`, product tree `7f7398a26fe663cdd526a3c17b481db8268e1761` (IO4 in [INTEGRATION_OPTIONAL](../../INTEGRATION_OPTIONAL/README.md)) |
| Network | Etherlink Shadownet, chain 127823, `https://node.shadownet.etherlink.com` (BlockJump Getting Started Guide v1.1, p.1 step 6 and p.3). Policy `PUBLIC_TESTNET_DEPTH`, minimum 3 confirmations: not finality, not mainnet |
| Genesis | `0x65709dcc615e0b4de1a0534d3975974b0db7f66c77e20db7ecdaf537ac8c5f3c`, the same as in AUTH-04. Trust on first use: `lab-up.sh` ran without `--expect-genesis`. The preflight reported `genesis MATCHES_PIN` |
| Registry | `ghcr.io/compellio/dcap-web@sha256:3784b77c…69b7`, from its digest-verified image rootfs, as image user 1654, on `127.0.0.1:26060`. Environment from `registry_testnet.py` `registry_environment`: Development, `DCAP__BlockchainUrl https://node.shadownet.etherlink.com/`, `DCAP__BlockchainId 127823`. The image has no `/etc/resolv.conf`, so the distro's was copied into the rootfs. This is the same launch as AUTH-04 |
| Key | The key file is outside the repository. It was staged into the run's tmpfs with no digest entry and passed to the Registry only through its process environment. `log_leaks_key` on the Registry log returned False, and the file was then deleted. The harness also scanned the fixture output and the private archive and found no occurrence. The harness refuses any key that is not wallet `0x6a97…5a3f`, and any nonce other than 1 |
| Isolation | Outbound variant: VERITRACE-MEC06-TEST, `unshare --pid --fork --mount`, tmpfs, **no `--net`**, links `lo` and `eth0`. VERITRACE-LAB was Stopped before and after |
| Egress | Observed: `152.236.9.75:443` (node.shadownet.etherlink.com) from `python3` and `dotnet`, and nothing else. This is a **lower bound**: a 0.5 s sampler of established TCP connections of the run's own processes, which can miss short connections |
| lab-up | `lab-up.sh fresh --registry http://127.0.0.1:26060 --rpc https://node.shadownet.etherlink.com --testnet --single-tar` printed `Network Etherlink Shadownet … [PUBLIC_TESTNET_DEPTH, min 3]` and `Upstream GENUINE_LAB declared - no TEST DOUBLE signal observed` |
| Preflight | registry UP, genuine_compellio true, batch_anchoring false, migrations CURRENT, chain_trust PINNED, genesis MATCHES_PIN: all OK |
| Workflow | Steps 1 to 5c passed (14 recorded). 5c: profile registration 202 at 09:28:24Z, intent `fa4a3c37-c5d5-47b9-80c2-09742ea4177b`, payload sha256 `feb4947a…8f95`. 5d: FAIL |
| Registry call | The Registry answered HTTP 500 after 6.0 s. Its log: `System.Exception: Contract deployment failed, please check that there are enough funds in the wallet corresponding to the provided private key in the configuration. ---> System.NullReferenceException … at Compellio.DCAP.SmartContracts.DCAPv2.TARContract.DeployAsync(…) in /source/Contracts/TARContract.cs:line 130`. The wallet held 4.862420732 XTZ at the call |
| On chain | Transaction `0x192689dd47259bc87f4469b0b2258d38aab2a52afcc30d6407947f1bce5b943d`, block 7801841, receipt status 1, from the wallet with nonce 1. Contract `0xaf3b6b9b41c13c1c39028e6d7a4843451e2ad908`: 5,727 bytes, code sha256 `20f41f90c9e8ce400f6a70943af2d304f4ce209772729c8e3ea41df238255d29`, the same as AUTH-04's profile TAR. Gas 37,579,268 × 1 gwei = 0.037579268 XTZ. Found afterwards, read-only, with `eth_getBlockByNumber` over blocks 7801830–7801846, then `eth_getTransactionReceipt` and `eth_getCode` |
| Payload check | `eth_call getChecksum(0)` (selector `0x4c9c2757`) at the latest block (head 7801938) returned `0xfeb4947a77bb1962ce18320a77ede9c411ad86212eb9c7f83f8852a43da08f95`. The profile intent's `payload_sha256` is `feb4947a77bb1962ce18320a77ede9c411ad86212eb9c7f83f8852a43da08f95`. **They are equal: the orphan TAR commits exactly VERITRACE's profile payload, and the Registry did not record it** |
| Product behaviour | No resend. Five Registry lookups (attempts 2–6): 404 each time, 0 matches. The intent ended at `MANUAL_REVIEW` / `EFFECT_NOT_LOCATED_NONEXECUTION_UNPROVEN`, with `tar_id` null, because the Registry holds no record to bind. This is the designed fail-closed path |
| Stop | Step 5d: `MANUAL_REVIEW`, reason `EFFECT_NOT_LOCATED_NONEXECUTION_UNPROVEN`. The guarded script stopped: no manifest TAR, no record, no independent verifier run |
| Wallet | `0x6a974aa27ffb3979649d6dae3534ce42d5585a3f`: nonce 1 → 2; balance 4,862,420,732,000,000,000 → 4,824,841,464,000,000,000 wei (4.8624 → 4.8248 XTZ) |
| AUTH-07 balance | At most 2 contract creations; **1 used**. No retry |
| Explorer | Transaction page and contract page: each opened once, both HTTP 200 (see the parent README) |
| Rehearsal | `AUTH07_REHEARSAL`, in the same variant. A read-only `eth_chainId` from the public node returned 127823. The Registry rootfs started against Shadownet with a throwaway, never-funded key, and its log held no key. The upstream was `lab/registry_double.py --chain-id 127823 --block-interval 1 --log-range-cap 500 --premine 1200`. The guarded script refused at its preflight with 0 TAR posts. The procedure with `--tar-profile` ran 39 steps with 0 failures, 5d and 7 `VERIFIED` |
| Protected state | The WP8, AUTH-03, AUTH-04, AUTH-05 and AUTH-06 records and markers were hashed before and after the run and are unchanged |

## Cause (upstream Registry error, not confirmed inside the Registry)

The genuine Compellio Registry sent the deployment transaction, which succeeded on chain. It then failed with
`NullReferenceException` in `TARContract.DeployAsync` (line 130) and answered HTTP 500 "Contract deployment failed
... enough funds". The wallet had 4.86 XTZ. The cause inside the Registry is not confirmed. The same call succeeded
in AUTH-04. This is not a VERITRACE defect.

## Limitations

- **Binding.** The orphan TAR is not bound by the product and not verified by the independent verifier. The
  Registry has no record of it.
- **Record.** There is no manifest TAR and no `genuine_run_record.py` record for this run.
- **Bounded log scan.** The run stopped before any log scan, so the v4 fix was not exercised on the public node.
- **Genesis** was pinned by trust on first use.
- **Depth.** `PUBLIC_TESTNET_DEPTH` is a minimum confirmation depth on a testnet, not finality.
- **Egress.** The egress list is a lower bound.
- **Raw outputs** stay in a private archive (`privateArchiveSha256` in the harness record) and are not published.
- **Status.** This is laboratory evidence. It is not formal acceptance, and no gate is set.

`SHA256SUMS` in this directory covers every other file in it.
