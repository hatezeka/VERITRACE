# Run context of the AUTH-09 Shadownet run on v5 (through the receipt relay)

The parent directory holds the record exactly as `product/scripts/genuine_run_record.py` wrote it: `README.md`,
`RECORD.json` and `SHA256SUMS` (check with `sha256sum -c SHA256SUMS` there). This directory adds what the record tool
does not capture:

| File | Content |
|---|---|
| [AUTHORIZATION.txt](AUTHORIZATION.txt) | The AUTH-09 text from `VSCODE_V5_PROMPT.md`, verbatim, followed by the owner's reply line |
| [RUN_CONTEXT.json](RUN_CONTEXT.json) | Every value is copied from the harness record [`docs/evidence/VSCODE/AUTH09/AUTH09_SHADOWNET_GENUINE.json`](../../VSCODE/AUTH09/AUTH09_SHADOWNET_GENUINE.json), from its private archive, or from the files below |
| [relay.jsonl](relay.jsonl) | The receipt relay's own log, unmodified: one line per relayed request, with method, seconds held, polls and upstream status. No parameter is logged except a receipt's transaction hash |
| [PREFLIGHT.json](PREFLIGHT.json), [NONCE.json](NONCE.json) | The wallet before and after, read-only |
| [ONCHAIN.json](ONCHAIN.json) | A read-only check of both TARs on the public node after the run |

## Result

**The run is complete.**
- **Registry writes.** The genuine pinned Compellio Registry created VERITRACE's profile TAR and manifest TAR on
  Etherlink Shadownet. Its chain URL pointed at the loopback receipt relay. Both Registry calls answered HTTP 201.
- **Product binding.** Both TARs are `VERIFIED` / `INDEPENDENTLY_VERIFIED_ON_CHAIN`, with 3 confirmations under
  `PUBLIC_TESTNET_DEPTH`.
- **Independent verifier.** `VERIFIED`, exit 0, genuine anchoring.
- **Workflow.** 38 steps, 0 failures. `genuine_label_supported` is true.

### TARs

| | Profile TAR | Manifest TAR |
|---|---|---|
| TAR ID | `urn:tar:eip155.127823:0xcb987799801a06ef91e7fc51577d357b10680555` v1 | `urn:tar:eip155.127823:0x0c365ef360374f6649b7695e1efd7f069e085b59` v1 |
| Intent | `c4ed458e-023d-4482-b4f6-8c4483869fbd` (`TAR_PROFILE`) | `509151c6-9816-46d0-a773-ed8f8adc0a0e` (`EVIDENCE_MANIFEST`) |
| Registry call | HTTP **201** after 7.0 s | HTTP **201** after 6.7 s |
| Transaction | `0xf96c48f7…c484`, wallet nonce 2 | `0x007edaf1…71d9`, wallet nonce 3 |
| Block | 7,805,125 | 7,805,128 |
| Binding | `VERIFIED`, receipt `SUCCESS`, 3 confirmations, `MATCHES` pinned code `20f41f90…5d29`, log index 0 | Same |
| `getChecksum(0)`, read after the run | `0x7aa57401…02ecf` = the intent's `payload_sha256` | `0xb9966cf1…eb335` = the intent's `payload_sha256` |

Each intent has three attempts:
1. the dispatch, `RESPONDED` 201;
2. an observation, `INDETERMINATE`, because the TAR was not yet deep enough;
3. an observation, `RESOLVED_MATCHED_EFFECT`.

There was no resend.

### The receipt relay

`infrastructure/compellio/testnet/receipt_relay.py` (sha256 `60945295…`) ran on 127.0.0.1:26545 and was started
before the Registry. The Registry's `DCAP__BlockchainUrl` was `http://127.0.0.1:26545/`. VERITRACE's own reads went
directly to `https://node.shadownet.etherlink.com`: `lab-up.sh --rpc` and the verifier did not use the relay.

[relay.jsonl](relay.jsonl) shows 12 requests, all answered 200 by the node, each forwarded once. For each TAR the
Registry sent the same six calls, in this order:

1. `eth_estimateGas`
2. `eth_getTransactionCount`
3. `eth_gasPrice`
4. `eth_sendRawTransaction`
5. `eth_getTransactionByHash`
6. `eth_getTransactionReceipt`

There were 2 `eth_sendRawTransaction`, one per TAR.

**The relay held nothing.** Both receipts were non-null on the Registry's first read, with 0 polls and 0.0 s held.
The race that stopped AUTH-07 (a `null` receipt about 4 s after sending) did not occur in this run. So this run shows
a complete genuine run with the relay in the path. It does not show the relay curing the race. That was shown
offline in [CLOUD_OPTIONAL/V5_BCB03_TESTNET](../../CLOUD_OPTIONAL/V5_BCB03_TESTNET/README.md), and the rehearsal
showed the bounded hold against the public node.

## Context

| Item | Value |
|---|---|
| Authorization | AUTH-09. The owner replied "po" in the VS Code chat on 12 December 2026 at 15:53 CET, in answer to the exact text. At most 2 TAR contract creations from wallet `0x6a974aa2…5a3f`, through the relay, no retry |
| Code | Tag `veritrace-challenge3-submission-v5` (object `7563b6e`) → commit `6ed1c4e1411846271fe24874f62095b020c2d3a1`, product tree `c7abf8c3a03fa63374d283c0a229e90ad6d77201`, regression-tested in [INTEGRATION_V5](../../INTEGRATION_V5/README.md). The record, the harness and the provenance clone agree |
| Network | Etherlink Shadownet, chain 127823, `https://node.shadownet.etherlink.com`, `PUBLIC_TESTNET_DEPTH` with a minimum of 3. The genesis `0x65709dcc…5f3c` was pinned by trust on first use, and the preflight reported `MATCHES_PIN` |
| Registry | `ghcr.io/compellio/dcap-web@sha256:3784b77c…69b7`, from its digest-verified image rootfs, image user 1654, `127.0.0.1:26060`. The environment came from `registry_environment(..., blockchain_url="http://127.0.0.1:26545/")` |
| Key | The key file stays outside the repository. It was staged into the run's tmpfs without a digest entry and passed to the Registry only through its process environment, then deleted. The Registry log has no key (`log_leaks_key: False`), and the harness found no occurrence of the key in the fixture output or the private archive |
| Isolation | Outbound fixture variant: VERITRACE-MEC06-TEST, `unshare --pid --fork --mount`, tmpfs, without `--net`. The observed egress was `152.236.9.75:443` only (node.shadownet.etherlink.com), from `python` and `python3`. This list is a lower bound. VERITRACE-LAB was Stopped before and after |
| Wallet | Nonce **2 → 4**. Balance 4.824841464 → 4.749682940 XTZ (−0.075158524, which equals the two transactions' fees). The harness required nonce 2 (`--expect-nonce 2`, observed in the read-only preflight before the authorization; AUTH-07's harness had a fixed guard of 1) |
| AUTH-09 balance | At most 2 contract creations; **2 used** (profile and manifest). **0 remain.** No retry |
| Rehearsal | `AUTH09_REHEARSAL`, with no key and no write: direct `eth_chainId` 127823; relay probes (`eth_chainId` through the relay; the AUTH-07 receipt through the relay at once; an unknown receipt held 4.1 s over 3 polls by a `--hold 3` relay, then `null`); the Registry with a throwaway key through the relay (no key in its log); the guarded script refused at its preflight with 0 posts; the procedure against the simulated capped double ran 39/0 |
| Protected state | The WP8 and AUTH-03 to AUTH-08 records and markers were hashed before and after the run and are unchanged |

`disposition.genuine` in `RECORD.json` is `false`. That field is true only when the intent's latest requalification
is `REQUALIFIED_BOUND` (`registry/gateway.py`). This intent has none (`latest_requalification: null`), as in AUTH-03.
The genuine-anchor flag is `genuine_anchor: true`.

## Limitations

- **The relay's hold was not exercised** (see above).
- **Depth.** `PUBLIC_TESTNET_DEPTH` is a minimum confirmation depth on a testnet. It is not finality, and it approves
  no mainnet.
- **Genesis** pinned by trust on first use.
- **Pins.** The runtime and creation code pins are reference pins from DCAP.Web `341ddd7a`. The observed TAR code
  matches them.
- **Egress.** The egress list is a lower bound.
- **Host path.** The verbatim AUTH-09 text names the location of the key file (`C:\Users\…\veritrace-shadownet.key`),
  as AUTH-07's did. The key itself appears nowhere.
- **Raw outputs** stay in a private archive (`privateArchiveSha256`) and are not published.
- **Status.** This is laboratory evidence. It is not formal acceptance, and no gate is set.

`SHA256SUMS` in this directory covers every file in it except itself.
