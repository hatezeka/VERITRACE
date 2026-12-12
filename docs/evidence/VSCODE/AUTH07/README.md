# AUTH-07: harness records of run C again (Etherlink Shadownet, TAR Profile)

The published result is [`../../COMPETITION_TESTNET_V4/`](../../COMPETITION_TESTNET_V4/README.md). It is **PARTIAL**:
- one contract creation on Shadownet (block 7801841, nonce 1 → 2): the profile TAR, which the genuine Registry sent
  and then reported as failed (HTTP 500);
- the run stopped fail-closed at step 5d (`MANUAL_REVIEW` / `EFFECT_NOT_LOCATED_NONEXECUTION_UNPROVEN`).

## Records

| Record | Run | Result |
|---|---|---|
| `AUTH07_REHEARSAL.json` | Rehearsal on tag v4 in the outbound variant | PASS: <ul><li>the public node's `eth_chainId` returned 127823 (read-only);</li><li>the Registry rootfs started with a throwaway, unfunded key, and its log contained no key;</li><li>against `registry_double.py --chain-id 127823 --block-interval 1 --log-range-cap 500 --premine 1200`, the guarded script refused with 0 TAR posts;</li><li>the `--tar-profile` procedure ran 39/0, with 5d and 7 `VERIFIED`.</li></ul> |
| `AUTH07_SHADOWNET_GENUINE.json` | The one genuine run under AUTH-07. The marker `GENUINE_RUN_ATTEMPTED_AUTH07` refuses a second invocation | FAIL (exit 50), published as PARTIAL: <ul><li>preflight all OK;</li><li>the Registry answered 500 after sending the deployment;</li><li>5d `MANUAL_REVIEW` / `EFFECT_NOT_LOCATED_NONEXECUTION_UNPROVEN`;</li><li>wallet nonce 1 → 2;</li><li>no key in the output or the private archive.</li></ul> |

Both records name:
- the candidate (`ae97db9`, product tree `7f7398a`), the provenance clone, and the input and tool digests;
- the WSL states before and after;
- the earlier records and markers (WP8, AUTH-03, AUTH-04, AUTH-05, AUTH-06), hashed before and after
  (`protectedUnchanged: true`).

The genuine record also holds the wallet's preflight, and its nonce and balance before and after. Its `authorization`
field is the AUTH-07 text verbatim. That text names where the key file is kept, not the key. The private archive of
raw outputs is not published, and the key is in no record.

The transaction, the contract, `getChecksum(0)` and the explorer status were read after the run, read-only, from
the Windows host. They are in the run context, not in these records.

## Tools

| File | sha256 | Role |
|---|---|---|
| `tools/auth07_run.py` | `517d9d08…`, used by both runs (no host path; see `tools/SANITIZATION.json`) | The harness. It is derived from `auth04_run.py` ([`../AUTH04/tools/`](../AUTH04/tools/auth04_run.py), unchanged) and changes only the points listed below. It imports `auth03_run.py` (`333bce53`, [`../AUTH03/tools/`](../AUTH03/tools/auth03_run.py)) |
| `tools/outbound.py` | `4939b08b…` | The outbound fixture variant, unchanged since AUTH-04 |

How `auth07_run.py` differs from `auth04_run.py`:
- it requires tag v4 and the IO4-tested product tree;
- it writes the record to `RECORD_DIR=../docs/evidence/COMPETITION_TESTNET_V4`;
- it uses the marker `GENUINE_RUN_ATTEMPTED_AUTH07`;
- the rehearsal double runs with `--log-range-cap 500 --premine 1200`;
- it checks the AUTH-07 text, including the wallet address and the owner's decision line;
- it refuses a key that is not wallet `0x6a97…5a3f`, and a nonce other than 1;
- AUTH-04, AUTH-05 and AUTH-06 join the protected state.

## Known limits of the harness

- **Egress.** The egress sampler takes a sample every 0.5 s and can miss short connections, so the egress list is a
  lower bound.
- **Genesis.** The genesis is trust on first use (no `--expect-genesis`), as in AUTH-04.
