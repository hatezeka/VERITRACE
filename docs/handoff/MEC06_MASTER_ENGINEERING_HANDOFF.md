# MEC06 Master Engineering handoff (executable)

**Component:** `MEC06.COLLECTORS-VAULT.01` on branch `feature/veritrace-mec06-collectors-vault`.

**Bases:**

- MEC05 `ce489385145c542d5632a876d0c9be9d9988379d` (branch base);
- F04 `8dd8114a4f86de2c3372a22775e127b529de1d2e` (contract only; not merged).

**Not assumed:** MEC06.INTEGRATION.01, which is local and unpublished.

## 0. Preconditions

1. Use a Linux host with PostgreSQL 16 binaries at `/usr/lib/postgresql/16/bin`, Python 3.12 or later, `cryptography`, `starlette`, `uvicorn` and `pytest`. The same toolchain runs the MEC05 product tests.
2. Run `product/scripts/lab-postgres.sh init`. This creates an isolated loopback cluster on port 55432 under `/var/tmp/veritrace-lab`. Do not reuse a shared or production cluster.
3. Check out the integration tree you intend to extend: published MEC05, or the integrated MEC05+F04 candidate once that is published.

## 1. Verify the component as delivered

```bash
git fetch origin feature/veritrace-mec06-collectors-vault && git checkout FETCH_HEAD
sha256sum -c docs/evidence/MEC06/SHA256SUMS
git diff --quiet ce489385145c542d5632a876d0c9be9d9988379d -- product && echo "product untouched"
( cd components/mec06 && python3 -m pytest -q -p no:cacheprovider tests )        # expect 149 passed
```

## 2. Stage the integration candidate (isolated copy)

```bash
python3 components/mec06/tools/stage_integration.py --repo . --out /tmp/mec06-staged > /tmp/staging.json
```

The tool:

- applies MEC06-INT-01 to MEC06-INT-04 with `git apply` (no fuzz);
- vendors `vt_mec06` into `product/src/vt_mec06`;
- writes C01 as the **next free** migration number.

**Stop conditions:**

- **exit 2 (patch conflict):** if the target tree already contains other integrations (for example MEC06.INTEGRATION.01 or F04-INT-01), rebase the four patches by hand. Each patch is small: 48, 53, 24 and 34 lines.
- **exit 3 (migration identity change):** stop and report.

**F04-INT-01 ordering.** F04-INT-01 rejects the same two `api.py` hunks with and without the MEC06 patches applied. That is the known MEC05/F04 conflict (MEC05.PUBLICATION), and MEC06 adds none. With the F04 patch resolved first, pass it as `--pre-patch` to confirm.

## 3. Regression on the integrated candidate

```bash
( cd /tmp/mec06-staged/product && PYTHONPATH=src python3 -m pytest -q -p no:cacheprovider tests )
( cd /tmp/mec06-staged/components/mec06 && VT_PRODUCT_ROOT=/tmp/mec06-staged/product \
    VT_MEC06_SRC=/tmp/mec06-staged/product/src python3 -m pytest -q -p no:cacheprovider tests )
```

**Expected:**

- product suite: 502 passed;
- MEC06 suite: 148 passed and 1 skipped. The skip is the published-tree identity check, which needs the Git history.

**Recorded results:** `docs/reports/MEC06_REGRESSION_RESULTS.json`, including one non-reproduced failure of a MEC05 mutation test (FLAKE-MEC06-01). If it recurs, follow §6.

**Also run, not executed by MEC06** (they need the running laboratory application):

- `scripts/e2e_workflow.py`;
- `scripts/mec05_workflow.py`;
- `tests/ui/console_walkthrough.mjs`;
- `scripts/recovery_demo.py`.

The routes are additive and the console has no MEC06 sections, so no UI change is expected.

## 4. Upgrade path on an existing laboratory database

The migrator runs as the owner role: `PYTHONPATH=src python3 -m veritrace db migrate`. It applies only the new `NNNN_collectors_vault.sql`; the earlier ledger rows keep their digests. `MEC06-INT-04` keeps the MEC04.02 → MEC05 upgrade test exact (`[6]`) and accepts later forward-only migrations.

## 5. Commit the integration (separate authorization required)

Copy from the staged tree into the integration branch:

- `product/src/vt_mec06/`;
- `product/src/veritrace/migrations/NNNN_collectors_vault.sql`;
- the four patched product files.

Record the digests reported in `/tmp/staging.json`. Do not modify migrations 0001–0006.

## 6. Open items owned by integration

| Item | Owner | Action |
|---|---|---|
| FLAKE-MEC06-01 | Master Engineering | `test_mec05_mutation.py::test_examination_digest_mutant_is_killed`. Its unmutated invariant (tamper detected by examination) returned False once, in one of the integrated-candidate full runs. It was not reproduced in 24 isolated runs or in the repeat full runs (see the regression results). The test does not use any MEC06 path; the only MEC06 change on its path is INT-02 (`_read_original`). If it recurs, capture the `SHA256_VERIFICATION` observation and compare with and without INT-02 before accepting INT-02. |
| INT-REQ-07 | MEC05 owner | Move `_store_derived` to the `derived/` namespace (`VaultService.put_derived_bytes`). |
| INT-REQ-09 to INT-REQ-14 | M01, M02, M04 phases | See `docs/reports/MEC06_INTEGRATION_REQUIREMENTS.md` §6. |
| PD-02, PD-03, PD-04, PD-01 | Developer | See `docs/reports/MEC06_POLICY_DECISIONS.md`. Nothing that depends on them is enabled. |
| OD-MEC06-01 to OD-MEC06-08 | Developer | Approve or replace the laboratory readings. |
| M14 consumer | P26 | Read `collector_observation` gaps, late fills, heartbeats and `collector_epoch.coverage_note`. |

## 7. What not to do

- Do not register `vt_mec06` as genuine runtime evidence: every collector source is a synthetic fixture.
- Do not wire `EnvelopeCipher`, and do not widen the `vault_object.encryption_status` CHECK, before PD-04.
- Do not add a retention outcome other than `HELD_POLICY_DECISION_REQUIRED` before PD-02.
- Do not change P14, P15 or P18 status without phase authorization and independent verification.
