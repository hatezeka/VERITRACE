# WP7: Freeze of `integration/veritrace-total-remediation`

**Tested commit:** `a20dd6bc67b0d757fb3e25f31f22be479c916dfb`. Product tree `0fab8fa5451bb1a062c8b6acc9ca55a6385af609`,
migration head `0017_nlp_job_admission.sql`; no migration was added after the base `89182dd`.
**Submission tag:** `veritrace-challenge3-submission`, annotated. It is on the commit that adds this directory. That
commit adds only these files, so the product tree is the tested one.

## Merged work packages

| WP | Branch and head | Merge | Content | Backend after (both vault profiles) |
|---|---|---|---|---|
| WP0 | integration `02495d4` | n/a | Baseline evidence only | 651/651 on `89182dd` |
| WP1 | `feature/vscode-wp1-cloud-intake` `9e6a96b` | `1c558b5` | PRB-CL-26..29 Cloud intake; console cursor decoder | 659/659 |
| WP2 | `feature/vscode-wp2-vault-hardening` `e5f1799` | `ef26f05` | PRB-CL-30 laboratory vault hardening | 657/657 |
| WP3 | `feature/veritrace-f04-v1.1` `3f9c1ce` (F04 lineage, not merged); evidence `8b393b5` | n/a | F04 v1.1 throttle tests | F04 v1.0 42/44, v1.1 44/44 |
| WP5 | `feature/vscode-wp5-reviewer-registry` `6b66fde` | `2581fc5` | `lab-up.sh fresh --registry --rpc`, labelled laboratory pins, `REVIEWERS.md` | 665/665 |
| WP4 | `feature/vscode-wp4-registry-single-flight` `ff0e9f8` | `a20dd6b` | Single-flight test; existing guard holds; no product change | 653/653 |
| WP6 | not started | n/a | Optional VERITRACE TAR Profile, skipped | n/a |

Every merge was clean (no conflict). `lab-up.sh` combines WP2's require-encrypted marker with WP5's upstream
observation. The frontend drift manifest combines the WP1 re-pins (`api_soc.py`, `api_cti.py`, `cti_matching.py`)
and the WP2 re-pin (`api.py`). All 12 pinned digests match the merged sources, and `api_forensics.py` is
unchanged.

## Full regression on `a20dd6b`

Backend, F04, end-to-end and reference runs are in the private synthetic fixture: PostgreSQL 16.16, Python 3.12.3,
unshared network namespace, loopback only, no genuine or external operation. Every Registry is the labelled TEST
DOUBLE. The frontend gates run on the Windows host.

| Record | Suite | Profile | Expected | Result |
|---|---|---|---|---|
| `WP7_BACKEND_DEFAULT.json` | `product/tests` | default | 681 (651 + 8 + 6 + 14 + 2) | **681/681 passed** |
| `WP7_BACKEND_ENCRYPTED.json` | `product/tests` | `VT_TEST_VAULT_ENCRYPTION=1` | 681 | **681/681 passed** |
| `WP7_F04_V10_DEFAULT.json` | F04 v1.0 `8dd8114`, unmodified | default | 42/44 (two `ImportError`) | **42/44** (the two throttle tests: `ImportError`) |
| `WP7_F04_V10_ENCRYPTED.json` | F04 v1.0 | encrypted | 42/44 | **42/44** (same two) |
| `WP7_F04_V11_DEFAULT.json` | F04 v1.1 `3f9c1ce` | default | 44/44 | **44/44 passed** |
| `WP7_F04_V11_ENCRYPTED.json` | F04 v1.1 | encrypted | 44/44 | **44/44 passed** |
| `WP7_E2E_BUNDLED_DOUBLE.json` | README end-to-end, `lab-up.sh fresh --double` | default | 42/42 | **42/42 passed**; `UP_TEST_DOUBLE`, `genuine_compellio: false`; vault key and require-encrypted switch on |
| `WP7_E2E_EXTERNAL_DOUBLE.json` | end-to-end, double as an external endpoint, `lab-up.sh fresh --registry --rpc` | default | 42/42, observed `TEST_DOUBLE` | **42/42 passed**; observed `TEST_DOUBLE` (three signals), `genuine_compellio: false` |
| `WP7_REFERENCE_P26_P27_P28.json` | P26/P27/P28 reference fixtures (`tests/soc/test_p26_missing_evidence.py`, `test_p27_cti.py`, `test_p28_bcbcti.py`) | fixture `soc` scope | 80 (Codex replay) | **80/80 passed** |
| `WP7_FRONTEND/` | ESLint, build, Vitest, Playwright incidents and standard | host | ESLint 0, build, Vitest 663, Playwright 4 and 461 + 279 opt-in skips | ESLint 208 files 0 findings, build passed, **Vitest 663/663**, Playwright incidents 4 and standard 461 + 279 opt-in skips, 0 unexpected |

**Reference fixtures.** The P26/P27/P28 reference tests are the seven files of Codex's
`SOC_REFERENCE_TEST_INTAKE.json`, from source commit `0d890b0a`. They are staged and digest-checked by the fixture
(`run_fixture.inputs(..., soc_reference=True)`), and run with the fixture's own `soc` lock scope against the merged
product sources. The VS Code harness adds this suite as `--suite reference`.

**F04 CVE case** (`test_f04_db_qualification::test_record_cve_2026_120154_exposure`, reported separately): passes in all four F04 runs on PostgreSQL 16.16.

The frontend outputs are published with the host home prefix replaced by `<HOST_HOME>`. Nothing else changes, and
`WP7_FRONTEND/SANITIZATION.json` records raw and published digests.

## Deviations and limitations carried into the submission

- **Vitest 661 to 663.** WP1 needed a console decoder fix for the PRB-CL-27 opaque cursor and two Vitest cases. This
  departs from "Vitest unchanged" (WP1 README).
- **DASH-07.** The new SOC query and CTI browse routes are API-only. They are not bound in the console.
- **WP6** (VERITRACE TAR Profile) was not started. It is a known limitation, not a failure.
- **WP4** needed no new single-flight: the existing guard holds. Two defects in my test and instrument are recorded
  in WP4.
- **WP2 residual.** `read_original` metadata and `X-Encryption-Status` report the process encryption state.
- **TEST DOUBLE only.** Nothing in WP7 touches a genuine Registry or chain. The single genuine run is WP8, on this
  tag, under AUTH-02.
- These are synthetic-fixture results. They are not formal acceptance, and no gate is set.

## Integrity

`SHA256SUMS` covers every file in this directory and its subdirectories except itself. `SUMMARY.json` is derived
from the fixture records. The harness is published in [`../HARNESS/`](../HARNESS/README.md). Harness digests are
in each record (`harnessDigests`):

- `vscode_run.py` `22b5ee09…`
- Codex `run_fixture.py` `4f126b1f…` (unchanged)
- `codex_backend_qa.reference.py` `d42b81bb…`
- `SOC_REFERENCE_TEST_INTAKE.json` `6c0510c6…`
