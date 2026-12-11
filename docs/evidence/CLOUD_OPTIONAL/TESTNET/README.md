# CLOUD_OPTIONAL / TESTNET — Etherlink Shadownet path (TEST DOUBLE only)

Branch `cloud/optional-completion`, base `ce8298d`. Runbook: `docs/competition/PUBLIC_TESTNET_RUNBOOK.md`.

| File | What it shows |
|---|---|
| `before.txt` | `tests/test_public_testnet.py` on `ce8298d`: 10 failed. This includes the found defect: `allow_non_loopback_dependencies=True` accepted chain 1 under LAB_ANVIL_INCLUSION. |
| `after.txt` | The same tests on this branch: 10 passed. |
| `after-targeted.txt` | Neighbouring modules: 129 passed. |
| `registry-testnet-helper.txt` | Offline tests of `infrastructure/compellio/testnet/registry_testnet.py`: 6 passed. |
| `lab-up-testnet-simulated.txt`, `upstream-pins-simulated-shadownet.json` | `lab-up.sh fresh --testnet` against the double started as chain 127823 with 1-second blocks. |
| `e2e-simulated-shadownet.txt` / `-summary.json` | 42 steps, 0 failures. |
| `e2e-simulated-shadownet-tar-profile.txt` | 46 steps, 0 failures. |

During the first simulated e2e, step 13h failed (41/42). The requalification was requested right after
inclusion and was correctly `CONFIRMATION_PENDING` under the depth-3 rule. The fix: `e2e_workflow.py` now waits
for the configured depth before requesting the requalification. This is a no-op for LAB_ANVIL_INCLUSION.

Every outcome here is SIMULATED. No public network was contacted.
