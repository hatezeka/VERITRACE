# WP3: F04 companion suite v1.1

**F04 v1.1 branch:** `feature/veritrace-f04-v1.1` at `3f9c1ce330ef3446ea29a3bb79cbff82b4ca0b64`, from the F04 v1.0
publication `8dd8114a4f86de2c3372a22775e127b529de1d2e`. The branch is pushed. It belongs to the F04 lineage and is
not merged into the integration branch. Its record is `docs/security/F04/v1.1/REVISION.md`, with its own
`SHA256SUMS`.

**Approval.** The owner approved F04 v1.1 in the VS Code completion assignment: "I approve F04 v1.1: the two throttle
tests are updated to the shared database login accounting. v1.0 results stay published unchanged, and both v1.0 and
v1.1 results are reported."

**What changed.** Only two test functions in `security/f04/tests/test_f04_api_auth.py`:
`test_throttle_state_is_bounded_and_expires` and `test_throttle_inflight_counts_against_limit`. They now exercise the
shared database login accounting (`vt_adm.login_accounting_begin/finish`, migrations 0014 and 0016) through the
public `IdentityService.login` and independent database sessions, instead of the removed process-local `_Throttle`.
Every other F04 file is byte-identical to v1.0. The control tested (SC-20 login throttling) is unchanged.

| F04 test file | v1.0 sha256 | v1.1 sha256 |
|---|---|---|
| `test_f04_api_auth.py` | `45dc37e90c73fafb…` | `2c404cf7b53a57a7…` |
| `conftest.py`, `test_f04_ai_guard.py`, `test_f04_db_qualification.py`, `test_f04_vault_archive.py` | identical | identical |

Each record lists the exact file digests used (`f04FileDigests`).

## Results against the integration base `89182dd` (product tree `cb3e857e`)

All runs are in the private synthetic fixture: PostgreSQL 16.16, Python 3.12.3, unshared network namespace,
loopback only, no genuine or external operation.

| Suite | Profile | Record | Result |
|---|---|---|---|
| v1.0 (`8dd8114`, unmodified) | default | `../WP0/WP0_F04_V10_UNMODIFIED.json` | **42/44**: the two throttle tests fail with `ImportError: cannot import name '_Throttle'` |
| v1.0 (`8dd8114`, unmodified) | `VT_TEST_VAULT_ENCRYPTION=1` | `WP3_F04_V10_ENCRYPTED.json` | **42/44**: the same two `ImportError` failures |
| v1.1 (`3f9c1ce`) | default | `WP3_F04_V11_ON_BASE.json` | **44/44 passed** |
| v1.1 (`3f9c1ce`) | `VT_TEST_VAULT_ENCRYPTION=1` | `WP3_F04_V11_ENCRYPTED.json` | **44/44 passed** |

The v1.0 results stay published unchanged. v1.1 does not replace them; the two are reported side by side.

## CVE reproduction case, reported separately

`test_f04_db_qualification::test_record_cve_2026_120154_exposure` probes CVE-2026-120154 (fixed in PostgreSQL
16.16). The probe asks whether a user-supplied `ON CONFLICT … DO UPDATE … WHERE` predicate is evaluated on a
conflicting row that row-level security hides from the session. It uses raw SQL as the runtime role on two
conflict paths, and checks whether a true and a false predicate give different errors. On a 16.16 or later server
it asserts that no such side channel is observed. On an older server it only records the observation. No product
route issues user-supplied `ON CONFLICT` predicates.

The test is not one of the two changed tests and is byte-identical in v1.0 and v1.1. On the fixture's PostgreSQL
16.16 it passes in every run above (4 of 4 runs: v1.0 and v1.1, default and encrypted). The result describes that server version only. It gives no
assurance for other server versions.

## Limitations

- The F04 suites run against the integration base. The WP7 freeze runs v1.0 and v1.1 again against the frozen
  submission commit.
- Results are synthetic-fixture results. They are not formal acceptance and set no gate.
