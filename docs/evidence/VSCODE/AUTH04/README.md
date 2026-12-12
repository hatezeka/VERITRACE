# AUTH-04: harness records of run C (Etherlink Shadownet, TAR Profile)

The published result is [`../../COMPETITION_TESTNET/`](../../COMPETITION_TESTNET/README.md). It is **PARTIAL**:
- one profile TAR was written on Shadownet (block 7800786, nonce 0 → 1);
- the run stopped at step 5d, because the public node refused `eth_getLogs` from block 0.

## Records

| Record | Run | Result |
|---|---|---|
| `AUTH04_REHEARSAL.json` | Rehearsal on tag v3 in the outbound variant | PASS: <ul><li>public node `eth_chainId` returned 127823 (read-only);</li><li>the Registry rootfs started with a throwaway unfunded key, and its log contained no key;</li><li>`registry_double.py --chain-id 127823 --block-interval 1`: the guarded script refused with 0 TAR posts;</li><li>`--tar-profile` procedure: 39/0.</li></ul> |
| `AUTH04_SHADOWNET_GENUINE.json` | The one genuine run under AUTH-04. Marker `GENUINE_RUN_ATTEMPTED_AUTH04` | FAIL (exit 50), published as PARTIAL: <ul><li>preflight all OK;</li><li>profile TAR written;</li><li>5d `MANUAL_REVIEW` / `BLOCKCHAIN_UNAVAILABLE`;</li><li>wallet nonce 0 → 1;</li><li>no key in the output or the private archive.</li></ul> |

Both records name:
- the candidate (`afda8e2`, product tree `4d2a7ba`), the provenance clone, and the input and tool digests;
- the WSL states before and after;
- the earlier records and markers (WP8, AUTH-03, AUTH-05), hashed before and after (`protectedUnchanged: true`).

The genuine record also holds the wallet's preflight and its nonce and balance before and after. The private archive
of raw outputs is not published, and the key is in no record.

## Tools

| File | sha256 | Role |
|---|---|---|
| `tools/auth04_run.py` | raw `593deb36…`, used by both runs | The harness. One host path in its usage docstring is replaced by `<HOST_HOME>`; see `tools/SANITIZATION.json`. It imports `auth03_run.py` (`333bce53`, [`../AUTH03/tools/`](../AUTH03/tools/auth03_run.py)) |
| `tools/outbound.py` | `4939b08b…` | The outbound fixture variant: no `--net`, the loopback assertions replaced, and an egress sampler. Also used for [`../VIDEO_KIT/`](../VIDEO_KIT/README.md) |

## Known limits of the harness

- **Egress.** The egress sampler takes a sample every 0.5 s and can miss short connections. The rehearsal's single
  `eth_chainId` read was not sampled, so the egress list is a lower bound.
- **Genesis.** The genesis is trust on first use (no `--expect-genesis`), as the prompt states.
