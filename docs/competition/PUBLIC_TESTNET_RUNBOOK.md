# Public testnet run: Etherlink Shadownet (optional; owner decision C6)

Status: **code path implemented and tested against the labelled TEST DOUBLE only.** No public network has been
contacted from the Cloud workspace. A genuine testnet run happens only on the owner's machine, after the owner
authorizes it.

## Official basis

BlockJump *Getting Started Guide* v1.1:

- p.1, step 6, "Test on a live network": `DCAP__BlockchainUrl: "https://node.shadownet.etherlink.com"` and
  `DCAP__BlockchainId: "127823"`.
- p.3: a testnet is all the challenge needs for live tests. The faucet is `shadownet.faucet.etherlink.com` and
  the explorer is `shadownet.explorer.etherlink.com`. The guide says to use a new wallet and to keep the private
  key out of the repository.

## What changed in the product

| Area | Behaviour |
|---|---|
| `veritrace_verify/networks.py` | This is the single definition of the approved networks. `LAB_ANVIL_INCLUSION` is allowed on chain 31337 only. `PUBLIC_TESTNET_DEPTH` is allowed on chain 127823 (Etherlink Shadownet) only, with at least 3 confirmations. No mainnet is approved. |
| Configuration | Shadownet is accepted only with `PUBLIC_TESTNET_DEPTH` and a depth of at least 3. Only the RPC may be remote, and only over https. The Registry stays a local loopback instance. `allow_non_loopback_dependencies` no longer bypasses the network rules (a bug found while doing this work: on the tag, it skipped them). |
| Gateway and readiness | Readiness names the policy, its scope ("not finality and not mainnet") and the network. Binding waits for the configured depth. |
| Independent verifier | Reads an https RPC with certificate and host-name verification. It applies the same network rules, so other chains give `CONFIRMATION_POLICY_NOT_APPROVED`. |
| Reviewer observer / `lab-up.sh --testnet` | Accepts chain 127823 only. A plain-http remote RPC is refused, the lab chain is refused, and a mainnet is refused. Pins carry the policy and the depth. |
| `infrastructure/compellio/testnet/registry_testnet.py` | Starts the pinned, locally built Registry against Shadownet. The key comes from a file outside the repository. Preflight is read-only: it checks the chain ID, the head and that the wallet is funded. The Registry log is checked for a key leak. |

The confirmation status stays `CONFIRMED_LAB_POLICY`. The policy that produced it is recorded beside it in the
binding, the readiness report, the trust file and the run record.

## Evidence (Cloud, TEST DOUBLE)

All evidence is in `docs/evidence/CLOUD_OPTIONAL/TESTNET/`.

| File | Result |
|---|---|
| `before.txt` | Base `ce8298d`: 10 of 10 testnet tests fail, including the bypass bug. |
| `after.txt` | 10 of 10 pass. |
| `e2e-simulated-shadownet.txt` | The double was run as chain 127823 with 1-second blocks: 42 steps, 0 failures. |
| `e2e-simulated-shadownet-tar-profile.txt` | Same setup with the TAR Profile: 46 steps, 0 failures. |
| `registry-testnet-helper.txt` | The helper's offline tests: 6 of 6 pass. |

These runs are **SIMULATED**. They show the product logic, not a public-network result.

## Owner steps (on the owner's machine)

1. **Decide C6** and write the authorization down: who, when, and how many TARs. That is 1 TAR, or 2 with
   `VERITRACE_GENUINE_TAR_PROFILE=1`. Every TAR is a public, permanent testnet write.
2. **Create a new wallet** used only for this. Do not reuse the Anvil keys or any other wallet. Save the private
   key in a file **outside** the repository, for example `C:\Users\<you>\veritrace-shadownet.key`, holding one
   line of hex.
3. **Fund the wallet** at `shadownet.faucet.etherlink.com`.
4. Run the read-only preflight:
   `python infrastructure/compellio/testnet/registry_testnet.py preflight --key-file C:\Users\<you>\veritrace-shadownet.key`
   It prints the wallet address and balance and changes nothing.
5. Start the Registry against Shadownet. It listens on 127.0.0.1:26060:
   `python infrastructure/compellio/testnet/registry_testnet.py start --key-file ...`
6. Bring up the product with the testnet profile, in the bash shell the lab already uses:
   `LAB_DIR=<new dir> scripts/lab-up.sh fresh --registry http://127.0.0.1:26060 --rpc https://node.shadownet.etherlink.com --testnet --single-tar`
   The printed `Network` line must read `Etherlink Shadownet ... [PUBLIC_TESTNET_DEPTH, min 3]`, and
   `Upstream` must read `GENUINE_LAB declared`.
7. Run the guarded genuine run into a **new** record directory:
   `RECORD_DIR=../docs/evidence/COMPETITION_TESTNET VERITRACE_GENUINE_WRITE_AUTHORIZATION="..." [VERITRACE_GENUINE_TAR_PROFILE=1] scripts/competition_genuine_run.sh`
8. Check the TAR's transaction on `shadownet.explorer.etherlink.com`, add the explorer link to the record's
   README, and stop the Registry.

## Where it can run (learned from the WP8 genuine run, 10 Dec)

The WP8 harness runs the product inside the VERITRACE-MEC06-TEST fixture with an **unshared network namespace
(loopback only)**. A process there cannot reach `https://node.shadownet.etherlink.com`. The testnet run therefore
needs a laboratory that has outbound HTTPS, with the Registry and the product in the same network namespace. For
example, it can use a fixture variant without `unshare --net` that is used only for this run, or the
VERITRACE-LAB distro if the owner allows that. This choice is part of the owner's C6 decision. Record it in
`AUTHORIZATION.txt`.

The Registry can be started in either of two ways:

- `registry_testnet.py`, with the native-lab .NET build;
- the WP8 method: the digest-verified image rootfs, run as user 1654, with `DCAP__BlockchainUrl` and
  `DCAP__BlockchainId` set to the Shadownet values and the key read from a file outside the repository.

Never pass the key on a command line, because it would end up in the shell history or the harness record.

## Public-node log range (learned from AUTH-04, 12 Dec)

The genuine run created the profile TAR on Shadownet (block 7,800,786), then stopped: the binding asked the public
node for the contract's `Updated` logs from block 0 to the head, and the node refused with `-32062 Block range is too
large`. The public Etherlink nodes cap `eth_getLogs` at 500 blocks. Anvil and the TEST DOUBLE accepted any range, so
no laboratory run showed it.

Now the gateway (`registry/transport.py`, `Rpc.logs`) and the independent verifier (`veritrace_verify/chainbind.py`,
written separately) read the logs backwards from the head in windows of at most 500 blocks, down to the window that
holds the contract's creation event (`Updated` index 0). A contract has no logs before it exists, so the scan is
complete there. On a laboratory chain shorter than 500 blocks this is the same single query from block 0 as before.
The scan stops after 2,000 windows (1,000,000 blocks, about 11 days of Shadownet blocks): beyond that the gateway
reports the chain unavailable and the verifier `INDETERMINATE` / `LOG_SCAN_BOUND_REACHED`, never an absence.

Rehearse with the node's cap: `lab/registry_double.py --chain-id 127823 --block-interval 1 --log-range-cap 500
--premine 1200`. Evidence: [CLOUD_OPTIONAL/BOUNDED_GETLOGS](../evidence/CLOUD_OPTIONAL/BOUNDED_GETLOGS/README.md).

## Registry receipt race (learned from AUTH-07, 12 Dec)

**What happened.** The genuine Registry created the profile contract on Shadownet (block 7,801,841), then answered
HTTP 500 after 6.0 s and kept no record.

**Cause.** The cause is in the pinned Registry, compellio/DCAP.Web@341ddd7a, `Contracts/TARContract.cs`
`DeployAsync`. It sends the deployment (line 116), sleeps 2 s, reads the transaction (line 119) and sleeps 2 s.
Then it reads the receipt once (line 129) and dereferences it (line 130). If the transaction is not mined after
those 4 s, the node returns `null`, and line 130 throws `NullReferenceException`.

On Anvil the receipt exists at once, so no laboratory run showed it. In AUTH-04 the transaction happened to be
mined in time.

**Workaround.** VERITRACE cannot change the Registry, so the Registry's chain URL can point at a loopback relay,
`infrastructure/compellio/testnet/receipt_relay.py`.

- The relay forwards every request to the Shadownet node once and returns the node's bytes unchanged.
- It has one exception. When the node answers `eth_getTransactionReceipt` with `null`, the relay asks again, as a
  read only, every second for up to 120 s, and returns the first non-null answer.
- It never sends, signs, changes or resends a transaction.
- It logs one line per request (method, seconds held, polls) and never logs parameters other than a receipt's
  transaction hash.
- VERITRACE's gateway and verifier do not use the relay: they read the node directly, so the relay cannot change
  what VERITRACE verifies.

Start it, then start the Registry with `--via-relay`:

```bash
python3 infrastructure/compellio/testnet/receipt_relay.py --port 26545 --log "$RUN/relay.jsonl" &
python3 infrastructure/compellio/testnet/registry_testnet.py start --key-file <outside the repo> \
  --via-relay http://127.0.0.1:26545/
```

`registry_environment(..., blockchain_url=...)` accepts only `127.0.0.1` for the relay.

**Evidence.** Offline, with a slow-mining loopback chain and the Registry's call sequence followed line by line:
[CLOUD_OPTIONAL/V5_BCB03_TESTNET](../evidence/CLOUD_OPTIONAL/V5_BCB03_TESTNET/README.md).

The defect should be reported to Compellio. A genuine run through the relay is a deployment workaround, and its
record says so.

## Limits

- With the relay, the Registry waits for its receipt. Any other upstream defect can still stop a run: one write and
  no retry still applies, so such a run stays PARTIAL.
- `PUBLIC_TESTNET_DEPTH` is a minimum depth on a testnet. It is not finality, and it does not approve any
  mainnet.
- A testnet run does not replace the laboratory genuine evidence. It adds a public-network observation of the
  same product path.
- The Registry, the database and the console remain local, loopback-only services.
- A recipient who verifies more than about 1,000,000 blocks after the TAR's creation gets `INDETERMINATE`
  (`LOG_SCAN_BOUND_REACHED`), not a verdict.
