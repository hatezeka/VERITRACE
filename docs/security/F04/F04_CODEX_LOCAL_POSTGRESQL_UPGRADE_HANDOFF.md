# F04 → Codex Local: PostgreSQL 16.15 → ≥ 16.16 upgrade and validation

**Authority.** This document does not authorize anything. F04.PUBLICATION authorizes **no** PostgreSQL upgrade. Codex Local runs this only after a separate developer authorization covering the target installation and its maintenance window. F04 changed no workstation, shared database, Docker environment or genuine laboratory.

## 1. The finding, with its distinctions

| Dimension | Status | Evidence |
|---|---|---|
| Vulnerable version | **Confirmed**: the F04 cloud cluster ran `postgres (PostgreSQL) 16.15 (Ubuntu 16.15-0ubuntu0.24.04.1)`. Versions before 16.16 are affected; 16.16 is the minimum fixed version for PostgreSQL 16 (fix published 2026-11-12). | `docs/evidence/F04/` inventory; postgresql.org CVE-2026-120154 page |
| Reachability through an application database role | **Confirmed on 16.15** for `veritrace_app` with raw SQL. A primary-key `ON CONFLICT (work_id) DO UPDATE ... WHERE <predicate>` with an alpha-stamped row evaluated the predicate on a hidden bravo row: `22012` for a true guess, `42501` for a false one. The tenant-key path (`(tenant_id, kind, subject_id)`, bravo-stamped) gave 42501 for both. | `test_record_cve_2026_120154_exposure` output in `f04_tests_candidate.txt` |
| Reachability through the public product API | **Not reachable.** No route accepts SQL or `ON CONFLICT` predicates, and all product SQL is fixed and parameterized. | Code review; F04 probes |
| CVSS | 4.3 (CVSS v3.1, PostgreSQL project) | postgresql.org |
| Project-specific operational risk | **HIGH as a defence-in-depth gap.** FORCE RLS is VERITRACE's database-level tenant boundary for the case where the application tier is compromised (leaked runtime credentials or a future SQL-injection bug). On 16.15 that boundary can be read across with INSERT+UPDATE+SELECT, which `veritrace_app` holds on `vt.work`, `vt.ext_bind`, `vt.session` and other tables. | F04 register F04-DEP-01 |

**Not claimed:**

- The 12 November 2026 release fixes 52 CVEs, but F04 did **not** assess each against VERITRACE. They should not all be assumed to apply.
  - plperl, pltcl and dblink are not installed (only `plpgsql`).
  - The runtime role has no TEMP or CREATE privilege.
  - CVE-2026-116311 does not apply: there are no RESTRICTIVE policies and no policy names `veritrace_app`.
- The five F04 application corrections do **not** remediate this server vulnerability.

## 2. Upgrade steps (to be run by Codex Local under authorization)

1. **Record the before state:** `SELECT version();`, `pg_lsclusters` (Debian/Ubuntu) or the Windows service version, and the cluster's data checksum setting. Confirm that no workload other than the VERITRACE laboratory shares the cluster. If one does, stop and ask.
2. **Back up first:** `pg_dump -Fc` of the VERITRACE databases to a private location, with its SHA-256 recorded. Do not back up or touch other projects' databases. The historical block-29 laboratory and genuine workflow evidence are **out of scope**: do not reset, rewrite or re-run them.
3. **Install the 16.16 minor release** from the platform's official channel (PGDG, Ubuntu security or the EDB Windows installer). This is a minor upgrade: the 16.16 release notes say no dump/restore is required from 16.15. Restart the service.
4. **Post-upgrade actions from the release notes (conditional):**
   - `REINDEX` B-tree indexes on `bpchar` columns declared without a length. VERITRACE's schema has none; confirm with `SELECT ... FROM pg_index JOIN pg_attribute ...`.
   - `REINDEX` GIN indexes only if corruption is suspected.
   - `REINDEX` a table only if `missing chunk number` errors appear.
   - VERITRACE does not use `pg_trgm`, partitioned tables or incremental backups.
   - The F04 cluster at migration head 5 has **0 `bpchar` columns, 0 GIN indexes and 0 partitioned tables** in `vt`/`vt_meta` (catalog query, 2026-12-08). Re-check on the target installation.
5. **Verify:** `SELECT version();` reports 16.16 or later.

## 3. Validation (isolated, controlled fixtures only, with no Registry, STIX or chain writes)

```bash
export LAB_DIR=<lab dir>        # the VERITRACE laboratory cluster, never a shared production database
( cd product && PYTHONPATH=src python3 -m pytest -q -p no:cacheprovider tests )      # expect 315 passed
( cd security/f04 && VT_PRODUCT_ROOT=$PWD/../../product python3 -m pytest -q -s -p no:cacheprovider \
    tests/test_f04_db_qualification.py )                                              # expect 8 passed
```

**Acceptance:** `test_record_cve_2026_120154_exposure` prints a server version of 16.16 or later and `side_channel_observed: false` for **both** paths. On 16.16 and later the test **asserts** this. Also confirm that the remaining database qualification tests pass.

Record the before and after versions, the commands, the exit codes and the printed observation in a Codex Local report. Return it to F04 / Master Engineering. On success, F04-DEP-01 moves to REMEDIATED and SC-05 can be re-evaluated. SC-04 also depends on M20 integration.

## 4. If anything differs

Stop and report without retrying destructive steps. This applies if the cluster is shared, the backup fails, the installed version is not the expected one, or any test fails.
