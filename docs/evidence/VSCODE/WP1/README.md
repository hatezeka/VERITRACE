# WP1: Cloud intake PRB-CL-26..29

**Branch:** `feature/vscode-wp1-cloud-intake`, from base `89182dd264ca0de735746c98a05c89a930bd5db1`
(product tree `cb3e857e5b84812fd27676d4dffe741d04f407ed`, migration head `0017_nlp_job_admission.sql`).
**Product tree after WP1:** `2ee0e5a233e6eded50b491fd4ab5934f7f1f5eda`. No migration was added.

## Commits

| Local | Cloud source | Content | Integration note |
|---|---|---|---|
| `4dc43c6` | `043582f` | PRB-CL-26: relevant intelligence matches raise CONTEXT alerts; restricted matches are withheld | Clean cherry-pick |
| `96222a9` | `1370234` | PRB-CL-27: opaque `(receipt_time, event_id)` event cursor and `POST /api/v1/soc/events:query` | Conflict in `api_soc.py` `event_list`, resolved as described below |
| `c3aa31b` | `08289ec` | PRB-CL-28 CTI browse and search routes; PRB-CL-29 central audit isolation guard | Five conflict hunks resolved to the Codex side, as described below |
| `73df605` | `7aa6b56` | Inventory regeneration | Clean cherry-pick |

### Conflict resolution

- `api_soc.py` `event_list` (`96222a9`): the Cloud cursor encoding and the `limit + 1` page probe were adopted.
  Codex's structure was kept: rows are read in a `REPEATABLE READ` transaction, and the `soc.event.list` audit
  entry is appended afterwards in a separate fresh `READ COMMITTED` transaction. The commit message of `96222a9`
  does not carry this note, so it is recorded here.
- `c3aa31b`: in `cti_access.py`, `soc_alert_actions.py` and `soc_incidents.py`, all five hunks were resolved to
  the Codex side. These files are byte-identical to the base. Codex's fresh-transaction audit appends and the
  restricted CTI audit projection are unchanged. `DeferredAudit` (in `soc_audit.py`) is used only by the new
  `events:query` route.
- The central guard is in `audit.py`. In a `REPEATABLE READ` or `SERIALIZABLE` transaction, `audit.append` raises
  `AuditIsolationError` with reason `AUDIT_APPEND_REQUIRES_READ_COMMITTED`, and writes nothing.

The two named regression tests are kept and pass before and after:
`test_cloud_p27_cti_matching::test_match_reads_audit_against_the_current_chain_after_a_concurrent_append` and
`test_cloud_p27_tlp_audience::test_restricted_cti_audit_projection_uses_current_audience`.

## Evidence

All runs are in the private synthetic fixture: PostgreSQL 16.16, Python 3.12.3, unshared network namespace,
loopback only, labelled TEST DOUBLE, no genuine or external operation.

| Record | Commit | Profile | Result |
|---|---|---|---|
| `WP1_BEFORE_TARGETED.json` | probe `a1444d78` (base plus the four new test files only; not published) | default | 1 passed, **7 failed** |
| `WP1_AFTER_DEFAULT.json` | `73df605` | default | **659/659 passed** (651 base + 8 new) |
| `WP1_AFTER_ENCRYPTED.json` | `73df605` | `VT_TEST_VAULT_ENCRYPTION=1` | **659/659 passed** |

Of the eight new tests, one already passed before:
`test_audit_isolation::test_prb_cl_29_read_committed_append_after_a_concurrent_writer_chains_correctly`. It is the
control case: a `READ COMMITTED` append after a concurrent writer already chained correctly on the base. The seven
others failed before, and each failure shows the missing behaviour (no refusal in a `REPEATABLE READ` snapshot, no
cursor or `events:query`, no CONTEXT alert, no browse routes). `SUMMARY.json` lists the per-test outcomes. The
baseline (WP0) is 651/651 in each profile on `89182dd`.

## Frontend

WP1 changes no frontend file. The `product/frontend` tree is `bc6e8755fad3dc0bc08f30759d2bb4f64df70987` at the base
and after WP1, so the WP0 Vitest, build, ESLint and Playwright results apply unchanged.

**DASH-07 binding: API-only.** The new routes (`POST /api/v1/soc/events:query` and the CTI collection, version and
observable-search routes) are not bound in the DASH-07 console section. Binding them would need new Vitest and
Playwright coverage that this package does not provide. They are available and tested through the API only.

## Limitations

- The routes are API-only, as stated above.
- Results are synthetic-fixture results. They are not formal acceptance and set no gate.
