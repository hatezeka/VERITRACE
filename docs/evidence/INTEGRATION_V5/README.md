# INTEGRATION_V5: IO5 regression of the v5 candidate

## Scope

- **Prompt:** `VSCODE_V5_PROMPT.md`, step 2 (IO5), run by the VS Code integration owner on 12 December 2026.
- **Candidate:** `origin/cloud/v5-bcb03-testnet` at `9773233`, a fast-forward of integration `80a6450` through
  `e6ab267` (checklist fixes). Product tree `c7abf8c3a03fa63374d283c0a229e90ad6d77201`.
- **Later commits:** Cloud's `fbebf5a` and `103fa4f` follow it. They change docs and evidence only:
  `git diff 9773233 103fa4f -- product/ infrastructure/` is empty, and the product tree stays `c7abf8c3`.
- **Upstreams:** TEST DOUBLEs only. There was no genuine Registry, BCBCTI or chain operation.
  - Every run except the clean install ran in the network-isolated fixture: VERITRACE-MEC06-TEST,
    `unshare --net --pid --mount`, loopback only, tmpfs, a fresh PostgreSQL cluster per run.
  - The clean install used the outbound variant (no `--net`) for PyPI. Its egress was recorded.
- **Frontend:** run on the Windows host from the worktree at `9773233`.

## Results

| Prompt step | Run | Expected | Observed |
|---|---|---|---|
| 2.1 | `IO5_BACKEND_DEFAULT` (first run) | 743/743 | **742 passed, 1 failed**: harness input gap (below) |
| 2.1 | `IO5_BACKEND_ENCRYPTED` (first run, `VT_TEST_VAULT_ENCRYPTION=1`) | 743/743 | **742 passed, 1 failed**: same test, same cause |
| 2.1 | `IO5_BACKEND_DEFAULT_R2` | 743/743 | **743/743** |
| 2.1 | `IO5_BACKEND_ENCRYPTED_R2` | 743/743 | **743/743** |
| 2.2 | `IO5_E2E_BUNDLED_DOUBLE` (`--double`) | 42/0 | **42/0** |
| 2.2 | `IO5_E2E_TAR_PROFILE` (`--double --tar-profile`) | 46/0 | **46/0** |
| 2.3 | `IO5_FRONTEND` | Vitest 663/663, IO4 browser counts | ESLint 208 files, 0 errors, 0 warnings; build 0; **Vitest 663/663**; Playwright incidents **4/4**; standard **461 passed, 279 skipped, 0 unexpected, 0 flaky** (as IO4) |
| 2.4 | `IO5_BCBCTI_M12` (`--reconcile-after 5 --registry http://127.0.0.1:26061`) | 10/0, 6b `VERIFIED_SIMULATED M12_REGISTRY_AND_CHAIN_VERIFIED` | **10/0**, 6b `VERIFIED_SIMULATED M12_REGISTRY_AND_CHAIN_VERIFIED`: M12 classification `VERIFIED_INTEGRITY`, Registry `MATCH`, chain `BOUND` |
| 2.4 | `IO5_BCBCTI_M12_DELAYED` (`--reconcile-after 300`, driver `--track-timeout 420`) | 10/0 | **10/0** in 301 s, with the same 6b result |
| 2.5 | `IO5_INFRA_TESTNET` (`test_receipt_relay.py`, `test_registry_testnet.py`) | 11 passed | **11 passed** |
| 2.6 | `IO5_REHEARSAL_CAPPED_SHADOWNET` | 39/0 | **39/0**: 5d and 7 `VERIFIED`. The cap probe was refused from block 0 (`-32062`) and accepted on the 500-block window, which holds the creation event. |
| 2.7 | `IO5_QUICKSTART_CLEAN_INSTALL` | `PASSED`, workflow 42/0, 743 passed | **`REVIEWER QUICKSTART: PASSED`**, workflow **42/0**, suite **740 passed, 3 skipped** (below) |

In every TEST DOUBLE run, the BCBCTI double, the Registry double and its simulated chain are labelled
`TEST_DOUBLE`; none of them is genuine. `VERIFIED_SIMULATED` is the best result a TEST DOUBLE can give.

## The first backend runs: a harness input gap, not a product failure

In both profiles the one failure was the new v5 test
`tests/test_bcb03_m12_binding.py::test_bcb03_wrapper_check_on_the_recorded_genuine_bcbcti_tar`:

```text
FileNotFoundError: [Errno 2] No such file or directory: '/srv/mec06/vscode.<id>/docs/evidence/P04.02/RESULTS.json'
```

The test reads two recorded genuine P04.02 files from the repository:
- `docs/evidence/P04.02/RESULTS.json`;
- `docs/evidence/P04.02/SYNTHETIC_FIXTURES.json`.

The fixture stages `product/` and a fixed list of canonical repository inputs. These two were not on that list. The
EXP-05 pilot inputs had the same gap, which was fixed the same way.

**Fix.** `harness/vscode_run.py` changed from `2f3d0df7` (kept as `harness/history/vscode_run.io4.py`) to `9b7178e2`.
The only change adds the two files to `fixture.CANONICAL_INPUTS` (`BCB03_INPUTS`). The product, the tests and the
other inputs are unchanged.

**Reruns.** Both profiles were rerun with that harness (`harness/chain9b_io5.sh`), and both gave 743/743. The two
first runs stay here unchanged as records.

The owner accepted IO5 as green on this basis on 12 December 2026.

## Clean install (step 2.7)

`harness/io5_quickstart.py` (`46d5a236`) ran the install as follows:

1. It made a git bundle of `refs/heads/local/io5` at `9773233`, with the full history: 26,073,989 bytes, sha256
   `d97b8ae4…a630`.
2. It piped the bundle into the distro on stdin. The distro has no `/mnt/c`, and no GitHub credential entered it.
3. Inside, it ran `git clone --branch local/io5 v5.bundle repo`. HEAD was `9773233` and the working tree was clean.
4. It ran `sudo product/scripts/reviewer-quickstart.sh --with-tests` as root.

**Environment.**
- Ubuntu 24.04.5 LTS with WSL2 kernel 6.18.58.1, git 2.43.0, CPython 3.12.3 and PostgreSQL 16.16.
- PATH was `/usr/sbin:/usr/bin:/bin`. The fixture's `/srv/mec06/venv`, Node and Go were not on it.
- HOME and TMPDIR pointed into the tmpfs. In the published console they appear as `<HOME>` and `<RUN>`.

**What the run did.**
- **Install.** The quickstart created `product/.venv` with CPython 3.12.3. It installed `requirements.lock` and
  `requirements-test.lock` from PyPI with `--require-hashes --only-binary :all:`: 19 packages. This is the first
  real install of the hash-locked files from PyPI; in Cloud, DNS was unavailable.
- **Workflow.** 42/0. The verifier outputs were `VERIFIED_SIMULATED` (exit 4), `FAILED` (exit 1) and `INCONCLUSIVE`
  (exit 2).
- **Suite.** 740 passed, 3 skipped, in 260.86 s. The run took 315 s in all.
- **Egress.** 151.101.128.223:443 and 151.101.64.223:443 (PyPI's CDN), both from `python`, which means pip.
- **Cleanup.** No listener was left beyond the baseline.

**The 3 skips** are the optional independent oracles. They skip when their tool is not on PATH:
- the two JCS tests that use the Node.js ECMAScript oracle (`tests/engines/test_jcs_serializer.py`);
- the Go standard-library Keccak test (`tests/engines/test_keccak_qualification.py`).

**How the skips were identified.** The quickstart prints `-q` output, which does not name skipped tests. VS Code
matched them by count and by position in that output. Cloud then reproduced them by name in
`CLOUD_OPTIONAL/V5_BCB03_TESTNET/QUICKSTART/oracle-skips-without-node-go.txt`.

**In the fixture.** Node and Go are on PATH there, and all three tests pass in the 743/743 runs.

REVIEWERS.md (`103fa4f`) now says "743, or 740 + 3 skipped without Node.js and Go".

## Files

**Run records.** `IO5_*.json` is one record per run, copied byte-for-byte. None contains a host path.

**`IO5_FRONTEND/`.** This is the `frontend_run.sh` output. The host home prefix is replaced by `<HOST_HOME>`, and
its `SANITIZATION.json` records the raw and published hashes.

**`harness/`.** The tools as run. Host home prefixes are replaced by `<HOST_HOME>`, with the raw and published hashes
in `harness/SANITIZATION.json`.

| File | What it is |
|---|---|
| `chain9_io5.sh` | First chain |
| `chain9b_io5.sh` | Backend reruns |
| `vscode_run.py` | Fixture harness (r-IO5) |
| `history/vscode_run.io4.py` | Fixture harness before the input fix |
| `io5_runs.py` | BCBCTI and capped-Shadownet suites, derived from `io4_rehearsals.py` |
| `io5_quickstart.py` | Clean install |
| `outbound.py` | Outbound variant |
| `frontend_run.sh` | Frontend runner |
| `publish_evidence.py` | Publisher |

**Summary and checksums.** `SUMMARY.json` holds the per-run counts. `SHA256SUMS` covers every file except itself.

## Not shown here

- Any genuine behaviour. AUTH-08 (BCBCTI on v5) and AUTH-09 (Shadownet through the relay) are separate,
  separately authorized runs.
- A clean install on a machine other than this WSL distro, or with a Python other than 3.12.3.
