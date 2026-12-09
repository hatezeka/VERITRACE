# F04 companion suite v1.1

**Base:** F04 v1.0 publication `8dd8114a4f86de2c3372a22775e127b529de1d2e` (`feature/veritrace-security-hardening`)
**Approved by:** Hata Zeka, project owner, in the VS Code completion assignment of 10 December 2026, owner authorization item 6. The approval reads: "I approve F04 v1.1: the two throttle tests are updated to the shared database login accounting. v1.0 results stay published unchanged, and both v1.0 and v1.1 results are reported."

## Why

The cumulative product replaced the process-local login limiter `veritrace.identity._Throttle` with shared database login accounting (`vt_adm.login_accounting_begin` and `vt_adm.login_accounting_finish`, migrations 0014 and 0016). The two v1.0 tests import the removed class, so the unmodified v1.0 suite records them as `ImportError` (42/44 on `80a1313`). The control they test (SC-20 login throttling) is unchanged.

## What changed

Only two test functions in `security/f04/tests/test_f04_api_auth.py` changed. Both keep their v1.0 names:

| Test | v1.0 | v1.1 |
|---|---|---|
| `test_throttle_state_is_bounded_and_expires` | `_Throttle(max_keys=100)` with an in-memory bound and a 0.3 s window | Expiry through the public `IdentityService.login`: 2 failures per 2 s window, then `RateLimited`, then evaluated again after the window. The bound is checked on the shared relation inside a rolled-back transaction: at 65,536 live identities a new identity is refused, and expired entries make room. |
| `test_throttle_inflight_counts_against_limit` | Three in-memory attempts in flight against a limit of 3 | One attempt in flight (begun, not finished) blocks a second attempt for the same identity from an independent database session. Once that attempt is recorded as a failure, a limit of 1 refuses the next attempt, and a successful attempt clears the identity. |

Every other F04 file is byte-identical to v1.0, including the 42 other tests, `conftest.py` and the probes.

## Checksums

- `security/f04/tests/test_f04_api_auth.py`: v1.0 `45dc37e90c73fafb415d89a8a4271ba0b7ac2c21df3a2fcbde296b0447435927`, v1.1 `2c404cf7b53a57a7941c767fee599803de980f880dd81fd243a6f46759dc538c`.
- `docs/security/F04/SHA256SUMS` is the v1.0 record and stays unchanged, so on this branch its line for `test_f04_api_auth.py` reports the v1.0 digest. Every other line still verifies.
- [SHA256SUMS](SHA256SUMS) in this directory covers the v1.1 test files and this record.

## Reporting rule

Report the v1.0 result (unmodified suite at `8dd8114`) and the v1.1 result side by side, each with its own suite commit. The direct CVE reproduction case is reported separately, as in the Codex runs.
