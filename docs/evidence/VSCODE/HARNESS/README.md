# VS Code evidence harness

These are the tools that produced every record under `docs/evidence/VSCODE/`. Each fixture record names the harness
files it used, by SHA-256, in `harnessDigests`. The files here let a reviewer match those digests and read exactly
what ran.

## How the runs work

`vscode_run.py` exports the committed product tree of the named commit (`git archive`). It stages the pinned
canonical inputs and wheels, and runs pytest in the private WSL fixture distribution `VERITRACE-MEC06-TEST`
(PostgreSQL 16.16, Python 3.12.3). The run is inside `unshare --net --pid --mount` on a tmpfs, loopback only. It
reuses Codex's fixture runner (`codex/run_fixture.py`) and the script builder of `codex/codex_backend_qa.reference.py`
unchanged, and adds four suites:

| Suite | What runs |
|---|---|
| `f04` | The F04 companion tests of a named F04 commit, against the product |
| `e2e` | `lab-up.sh fresh --double` and `scripts/e2e_workflow.py --registry-control` (labelled TEST DOUBLE) |
| `e2e-external` | The same, with the double started as an external endpoint and `lab-up.sh fresh --registry --rpc` |
| `reference` | The P26/P27/P28 reference tests of `SOC_REFERENCE_TEST_INTAKE.json`, in the fixture's `soc` scope |

`publish_evidence.py` copies records into `docs/evidence/VSCODE/<WP>/` and writes `SUMMARY.json` and
`SHA256SUMS`. Host frontend outputs are published with the host home prefix replaced. `frontend_run.sh` runs the
host frontend gates: ESLint on the tracked files with Codex's pinned configuration, build, Vitest, and Playwright
incidents and standard with host Chrome. The `chain*.sh` scripts are the sequential run lists.

## Files

| File | sha256 (prefix) | Role |
|---|---|---|
| `vscode_run.py` | `22b5ee09` | Current harness (WP7 freeze; reference suite; `vaultProfile` field in e2e records) |
| `history/vscode_run.959f54e7.py` | `959f54e7` | Chain 2 version (adds `e2e-external`) |
| `history/vscode_run.dea1e00c.py` | `dea1e00c` | Chain 1 version (stages the EXP05 pilot inputs) |
| `publish_evidence.py` | `6d5bb116` | Current publisher (frontend sanitization, recursive `SHA256SUMS`) |
| `history/publish_evidence.58088d2e.py` | `58088d2e` | First publisher |
| `codex/run_fixture.py` | `4f126b1f` | Codex Local fixture runner, used unchanged |
| `codex/codex_backend_qa.reference.py` | `d42b81bb` | Codex Local `backend_qa.py`, used unchanged (script builder only) |
| `codex/F04_02_SOURCE_INTAKE.json`, `codex/MEC06_SOURCE_INTAKE.json`, `codex/SOC_REFERENCE_TEST_INTAKE.json` | `6f84dee4`, `b6e2757e`, `6c0510c6` | Codex intake records: digests the fixture checks before staging |
| `frontend_run.sh`, `chain2.sh` … `chain5_wp7.sh` | see `SANITIZATION.json` | Host runners, published with the host home prefix replaced |

The `codex/` files are unchanged copies from Codex Local's working tree
(`docs/evidence/CODEX.LOCAL.TOTAL.REMEDIATION/`, and `…REMEDIATION.02/backend_qa.py`). They are copied here
because the VS Code records depend on them. They are Codex's work.

**Not retained.** Harness version `64b4598c…` was used by two WP0 records: `WP0_README_E2E_DOUBLE` and the
superseded `WP0_BACKEND_DEFAULT_HARNESS_STAGING_GAP`. It was overwritten when the EXP05 staging fix produced
`dea1e00c`, and its exact bytes were not kept. The two records stay as they were produced.

**Not published.** These inputs are large or not ours to redistribute; each record pins them by digest
(`otherInputDigests`, `canonicalInputs`):

- the pinned wheel cache;
- the F04.02 deployment reference sources;
- the SOC reference test sources.

## Reproducing

A reviewer with a comparable WSL distribution can run, for example:

```text
py -3.14 -B vscode_run.py LABEL --wp WP7 --commit <commit> [--suite f04|e2e|e2e-external|reference] [--env VT_TEST_VAULT_ENCRYPTION=1]
```

The fixture distribution, its PostgreSQL 16.16 build and the wheel cache are environment-specific. The product's
own reviewer path does not need any of this: see `REVIEWERS.md` and `product/README.md`.
