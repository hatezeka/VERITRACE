# CLOUD_OPTIONAL / REGRESSION: branch `cloud/optional-completion` at `d262ee8`

The product tree is `ba39980384f3f63a5706dbdbe5fd8f3f2d2dd632`. The base is integration `67fefad`, and the
submission tag `c4bc920` is untouched. Everything was run on the Cloud workspace, 2026-12-11, against TEST
DOUBLEs only.

| Check | Result | File |
|---|---|---|
| Backend suite, plain vault | **717 passed** | `full-plain.txt` |
| Backend suite, `VT_TEST_VAULT_ENCRYPTION=1` | **717 passed** | `full-enc.txt` |
| First plain run on `40b282a`, before the fix | 1 failed / 716 passed (`test_definer_functions_are_not_public`; fixed in `d262ee8`) | `full-plain-40b282a-before-fix.txt` |
| F04 v1.0 | 42/44. The 2 failures are the known `_Throttle` ImportError, the same as on the tag. | `f04-v1.0.txt` |
| F04 v1.1 | **44/44** | `f04-v1.1.txt` |
| e2e on `lab-up.sh fresh --double` | **42 steps, 0 failures** | `e2e-double-default.txt` |
| e2e with `--tar-profile` | **46 steps, 0 failures** | `e2e-double-tar-profile.txt` |
| e2e on simulated Shadownet (chain 127823), plain and `--tar-profile` | 42/0 and 46/0 | `../TESTNET/` |
| BCBCTI submission run (BCBCTI double), plus the gateway e2e in the same lab | 10/0 and 42/0 | `../BCBCTI_SUBMISSION/` |
| Testnet Registry helper (offline) | 6/6 | `../TESTNET/registry-testnet-helper.txt` |
| F05 integrated run, F04 v1.1 suite | 1,457 cases: 1,442 PASS, 0 FAIL, 14 BLOCKED, 1 NOT_VERIFIED, identical to the tag run. All 18 scenarios have the same status. Of the 20 controls, all match the tag run except SC-20 (FAIL → PASS, from the F04 v1.1 suite). | `F05-F-opt-d262ee8/` |

## F05 harness limitation, reported as found

The harness wrote `summary.json` and `cases.jsonl`, and then crashed while writing `performance.json`
(`run-console.txt`, `TypeError ... 'str' and 'NoneType'`). Because of the crash, `performance.json`,
`recovery.json`, `security-probes.json`, `f04-suite.json` and `run-log.json` were not written for this run.

The cause is in the harness. `perf.py` counts the serial commitment outcomes in a dict keyed by state. A
commitment requested before its evidence is PUBLISHED returns no state, so the dict key is `None`. The other keys
are strings, and `json.dumps(sort_keys=True)` cannot sort `None` against strings.

On the tag run, all 10 serial commitments happened to be requested before publication, so every key was `None`
and the dump did not crash. Here, some evidence was already published, so the keys were mixed. That timing
depends on the host.

The product code path is unchanged: `request_evidence_commitment` has the same preconditions as on `67fefad`. The
F05 instrument was not modified.
