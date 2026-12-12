# Bounded eth_getLogs scans: gateway binding and independent verifier (12 December 2026)

**Problem (from the genuine AUTH-04 run on Etherlink Shadownet, reported by VS Code).**
- The profile TAR was created: contract `0xf2e45e8bc6882a9b5cbf074ed28ff6f85e8c9dc3`, block 7,800,786, transaction
  `0x184bf869…4f92`, status 1.
- The gateway binding then asked the public node for the contract's `Updated` logs from block 0 to the head. The node
  refused: `-32062 Block range is too large`.
- Step 5d became `MANUAL_REVIEW` / `BLOCKCHAIN_UNAVAILABLE`, and the guarded run stopped before the manifest TAR.
- The independent verifier makes the same query from block 0 (`veritrace_verify/chainbind.py:67`), so it could not
  have verified a Shadownet TAR either.
- The public Etherlink nodes cap `eth_getLogs` at 500 blocks. Anvil and the TEST DOUBLE accepted any range.

**Reproduction.** `lab/registry_double.py` gains `--log-range-cap N` (wider ranges get the same `-32062` error,
and `fromBlock` is honoured) and `--premine N`.
- `before/e2e-simulated-shadownet-capped.txt`: unchanged product code (`3ddaa7e`) against the double as chain
  127823, 1-second blocks, cap 500, 1,200 premined blocks, with `--tar-profile`. Result: 29 PASS. **5d FAIL
  `MANUAL_REVIEW`**, as in the genuine run, then 7, 7a, 7b and 7c fail.
- `before/pytest.txt`: the new `tests/test_log_range_cap.py` on unchanged code, 4 failed of 5:
  - the gateway reports `('SUBMITTED', 'BLOCKCHAIN_UNAVAILABLE')`;
  - the verifier returns `(2, 'INCONCLUSIVE')`;
  - the two bound tests find no bound.

**Change.**
- `src/veritrace/registry/transport.py` (`Rpc.logs`): reads backwards from the head in windows of at most 500
  blocks, down to the window that holds the contract's creation event (`Updated` index 0). A contract has no logs
  before it exists. Logs are de-duplicated and returned oldest first. After 2,000 windows it raises
  `RpcUnavailable`, so a partial scan never concludes absence.
- `src/veritrace_verify/chainbind.py`: the same rule, written separately (the verifier shares no code with the
  gateway). Reaching the bound is `INDETERMINATE` / `LOG_SCAN_BOUND_REACHED`.
- On a chain shorter than 500 blocks, both still make one query from block 0, as before (test).
- `docs/competition/PUBLIC_TESTNET_RUNBOOK.md`: section "Public-node log range".

**After.**

| Check | Result | File |
|---|---|---|
| New tests | 5 passed | `after/pytest.txt` |
| Simulated Shadownet with the 500-block cap, `--tar-profile` | 39 steps, 0 failures | `after/e2e-simulated-shadownet-capped.txt` |
| Default laboratory, bundled double, `--registry-control` | 42 steps, 0 failures | `after/e2e-lab-bundled-double.txt` |
| Backend suite, default vault | 734 passed (729 + 5) | `after/full-plain.txt` |
| Backend suite, `VT_TEST_VAULT_ENCRYPTION=1` | 734 passed | `after/full-enc.txt` |
| Frontend drift-guard pins | no pinned file changed (12 of 12 match) | not stored |

Before each backend run, the leftover cluster role `vt_ml_qualification_worker` was removed (see
`../BCBCTI_RECONCILE_WAIT/README.md`; that test does not drop it).

**Limits.**
- A recipient who verifies more than about 1,000,000 blocks (about 11 days on Shadownet) after the TAR's creation
  gets `INDETERMINATE`, not a verdict.
- These are TEST DOUBLE results. The cap is simulated with the value documented for the public Etherlink nodes;
  only a new genuine run shows the public node's behaviour.
- `e2e_shadow.sh` is the Cloud script that produced the two e2e runs.
