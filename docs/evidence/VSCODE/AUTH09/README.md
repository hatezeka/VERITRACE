# AUTH-09: harness records of the Shadownet run on v5 (through the receipt relay)

The published record is [`../../COMPETITION_TESTNET_V5/`](../../COMPETITION_TESTNET_V5/README.md). The run is
complete:
- the genuine Registry, with its chain URL on the loopback receipt relay, created the profile TAR and the manifest TAR
  on Etherlink Shadownet. Each call answered HTTP 201;
- both TARs are bound `VERIFIED` under `PUBLIC_TESTNET_DEPTH`;
- the independent verifier returned `VERIFIED`;
- the workflow ran 38 steps with 0 failures;
- the wallet nonce went from 2 to 4.

The relay forwarded every request once and held nothing, because both receipts were already mined.

## Records

| Record | Run | Result |
|---|---|---|
| `AUTH09_REHEARSAL.json` | Rehearsal on tag v5 in the outbound variant, with no key and no write. It reads the public node directly and through the relay: `eth_chainId`, the AUTH-07 receipt, and an unknown receipt through a `--hold 3` relay. It starts the Registry with a throwaway key through the relay. The upstream is `lab/registry_double.py --chain-id 127823 --block-interval 1 --log-range-cap 500 --premine 1200` | PASS. The relay probes passed (the unknown receipt was held 4.1 s over 3 polls, then `null`). No key appeared in the Registry log. The guarded script refused at its preflight with 0 posts. The procedure ran 39 steps with 0 failures |
| `AUTH09_SHADOWNET_GENUINE.json` | The one genuine run under AUTH-09. The marker `GENUINE_RUN_ATTEMPTED_AUTH09` refuses a second invocation | PASS (exit 0). The record is complete and its provenance matches `6ed1c4e` / `c7abf8c3`. Wallet nonce 2 → 4. The key leak scan found no occurrence. `protectedUnchanged: true` |

The genuine record contains the AUTH-09 text verbatim. That text names the location of the key file, as AUTH-07's
did; the key itself appears nowhere.

The private archive of raw outputs (`privateArchiveSha256`) is not published.

## Tools

| File | sha256 | Role |
|---|---|---|
| `tools/auth09_run.py` | `fe17517c…` | The harness of the rehearsal and the genuine run. It is derived from `auth07_run.py` (`517d9d08`, [`../AUTH07/tools/`](../AUTH07/tools/auth07_run.py), unchanged). It imports `auth03_run.py` (`333bce53`) and `outbound.py` (`4939b08b`, [`../AUTH07/tools/outbound.py`](../AUTH07/tools/outbound.py), unchanged) |

`tools/SANITIZATION.json` records the host-home replacement check (0 replacements).

`auth09_run.py` differs from `auth07_run.py` in these points:
- it requires tag v5 and the IO5-tested product tree;
- it writes the record to `../docs/evidence/COMPETITION_TESTNET_V5` and uses the marker `GENUINE_RUN_ATTEMPTED_AUTH09`;
- it checks the AUTH-09 text, including the relay path and the owner's reply line;
- it replaces the fixed nonce guard (1) with `--expect-nonce`, set to the nonce observed in the read-only preflight
  before the authorization (2). The value is recorded;
- it stages `infrastructure/compellio/testnet/receipt_relay.py` from the candidate commit and starts it first, on
  127.0.0.1:26545, with `--log` in the run's tmpfs;
- it launches the Registry with `registry_environment(..., blockchain_url="http://127.0.0.1:26545/")`, and asserts the
  resulting `DCAP__BlockchainUrl` and chain ID 127823;
- it leaves `lab-up.sh --rpc` on the public node, so VERITRACE's own reads do not use the relay;
- it returns `relay.jsonl` and a summary of it;
- in the rehearsal, it adds the read-only relay probes;
- it adds the AUTH-07 and AUTH-08 records and markers to the protected state.
