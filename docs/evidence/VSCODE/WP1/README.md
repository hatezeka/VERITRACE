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

**Correction.** The first version of this README (commit `5014751`) said that WP1 changes no frontend file and
that the WP0 frontend results therefore apply unchanged. That was wrong. The frontend tree was unchanged, but the
frontend drift guard reads backend sources.

**What the frontend run on `5014751` showed**
(`WP1_FRONTEND_BEFORE_CURSOR_FIX/frontend-summary.json`):

- ESLint: 207 files, 0 findings. Build: passed.
- Playwright: incidents 4 passed; standard 461 passed with 279 configured skips.
- Vitest: 660 of 661 passed. The failing test was
  `inventory.test.ts › the incident API, projection and role grants match their pinned source digests`.
  `api_soc.py`, `api_cti.py` and `cti_matching.py` no longer matched the digests in
  `src/live/api/__contract__/incidents-manifest.json`.

**Review of the drift.** The guard exists so that every backend change to these files is checked against what the
console consumes. The review found one real break and no others:

- **Event-list cursor (break).** PRB-CL-27 changed the `GET /soc/events` `next_cursor` from a UUID to an opaque
  base64url token of `(receipt_time, event_id)`. The console decoder `SocEventList` accepted only a UUID, so the SOC
  event list would have failed with `MALFORMED_RESPONSE` on any source with more than one page. The new test
  `soc.test.ts` reproduces it on the old decoder: `DecodeError: next_cursor: expected UUID`
  (`WP1_FRONTEND_CURSOR_BEFORE.txt`, the filtered result lines of a Vitest run of `soc.test.ts` against the pre-fix
  `soc.ts`: 1 failed, 1 passed).
- **CONTEXT alerts (no break).** They use family `CONTEXT` and severity `LOW` or `MEDIUM`. The console decodes
  `family` and `severity` as generic code tokens, so they decode.
- **CTI browse routes (no break).** The changes to `api_cti.py` add routes only, and the console does not call them
  (API-only, below).

**Follow-up commit on this branch:**

- `soc.ts` decodes the event-list cursor as a bounded opaque token: base64url, 1 to 200 characters, the same bound
  as the backend's decoder. UUID cursors from other lists are unaffected.
- `soc.test.ts` adds 2 Vitest cases: the backend's cursor and an absent cursor are accepted; malformed or overlong
  cursors are rejected.
- `incidents-manifest.json` re-records the three changed digests and lists `api_cti.py` as an integration override,
  following the procedure of the earlier Codex integration commits. `qualifiedBackend` is unchanged.

Vitest therefore grows from 661 to 663 tests. This departs from "Vitest unchanged" in the assignment, and is needed
to keep the console working with the PRB-CL-27 cursor.

**Frontend run after the fix** (`WP1_FRONTEND_AFTER_CURSOR_FIX/`, commit `269cce1`, frontend tree `d8ec1e47`):

| Gate | Result |
|---|---|
| ESLint (208 tracked files, including the new `soc.test.ts`) | 0 errors, 0 warnings |
| Build | passed |
| Vitest | **663/663 passed** |
| Playwright, incidents configuration | 4 passed |
| Playwright, standard configuration | 461 passed, 279 opt-in skips, 0 unexpected, 0 flaky |

The 279 skips are the same opt-in screenshot, measurement and run-once cases as in the WP0 baseline.

The frontend outputs contain absolute host paths. In the published copies, the host home prefix is replaced by
`<HOST_HOME>` and nothing else changes. Each frontend directory's `SANITIZATION.json` gives, per file, the raw
digest, the published digest and the number of replacements.

**DASH-07 binding: API-only.** The new routes (`POST /api/v1/soc/events:query` and the CTI collection, version and
observable-search routes) are not bound in the DASH-07 console section. Binding them would need new Vitest and
Playwright coverage that this package does not provide. They are available and tested through the API only.

## Limitations

- The routes are API-only, as stated above.
- No Vitest or Playwright case drives the console's event list across a second page against the live backend. The
  cursor fix is covered by the decoder tests only.
- Results are synthetic-fixture results. They are not formal acceptance and set no gate.
