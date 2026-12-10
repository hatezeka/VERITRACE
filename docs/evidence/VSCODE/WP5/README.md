# WP5: `lab-up.sh fresh --registry <url> --rpc <url>` with labelled laboratory pins

**Branch:** `feature/vscode-wp5-reviewer-registry`, from base `89182dd264ca0de735746c98a05c89a930bd5db1`.
**Commits:** `0124d36` (13 tests, written first) and `fe87a2e` (implementation, plus one test, see below).
**Product tree after WP5:** `194d960d58c7f891d22937ca5799f9470458c39a`. The frontend tree is unchanged
(`bc6e8755fad3dc0bc08f30759d2bb4f64df70987`), and WP5 changes none of the 12 backend files the frontend drift
guard pins. No migration was added.

## What WP5 adds

- `veritrace.registry.upstream_observation`: a read-only observer, run by `lab-up.sh` before the laboratory
  database is dropped.
  - It accepts loopback `http`/`https` URLs only (exit 64, before any contact).
  - It observes the chain ID (31337 only, the `LAB_ANVIL_INCLUSION` policy; otherwise exit 65) and the genesis
    hash (trust on first use, or compared with `--expect-genesis`; a mismatch is exit 65).
  - It looks for the TEST DOUBLE: the `X-Test-Double` header on Registry or RPC responses, and the double's
    control route.
  - It declares `GENUINE_LAB` only when no double signal is observed, and it never claims genuineness itself:
    readiness decides that later.
  - Code pins come from the DCAP.Web `341ddd7a` reference pins for a non-double endpoint, or from the double's
    source constants. With `--reference-tar <id>` the runtime and creation code are observed, and a mismatch is
    refused (exit 65).
  - `upstream.env` and `upstream-pins.json` (provenance per value) are written only when every check passes.
    Unreachable upstreams (exit 69) and refusals write nothing. A `LABORATORY PINS` table is printed.
- `lab-up.sh`: `--registry`, `--rpc`, `--expect-genesis`, `--reference-tar` (with `fresh` only, never with
  `--double`) and `--single-tar`. `--single-tar` records the operator decision `VERITRACE_BATCH_ANCHORING=false`
  (one TAR per evidence manifest, no Merkle-batch TARs). It is labelled as an operator decision, not an
  observation.
- `REVIEWERS.md` (new), the README reviewer section and the product README genuine-laboratory paragraph.

## Evidence

All runs are in the private synthetic fixture: PostgreSQL 16.16, Python 3.12.3, unshared network namespace,
loopback only, no genuine or external operation. Every Registry here is the labelled TEST DOUBLE.

| Record | Commit | Profile | Result |
|---|---|---|---|
| `WP5_BEFORE_TARGETED.json` | `0124d36` (tests only) | default | **13/13 failed** (observer module missing, `lab-up.sh` has no `--registry`) |
| `WP5_SINGLE_TAR_BEFORE_PROBE.json` | probe `fd30289` (`0124d36` plus the final test file; local, not published) | default | **1 failed**: the base `lab-up.sh` has no `--single-tar` |
| `WP5_AFTER_TARGETED.json` | `fe87a2e` | default | **14/14 passed** |
| `WP5_AFTER_DEFAULT.json` | `fe87a2e` | default | **665/665 passed** (651 base + 14 new) |
| `WP5_AFTER_ENCRYPTED.json` | `fe87a2e` | `VT_TEST_VAULT_ENCRYPTION=1` | **665/665 passed** |
| `WP5_E2E_EXTERNAL_DOUBLE.json` | `fe87a2e` | double started as an external endpoint, then `lab-up.sh fresh --registry … --rpc …` | **42/42 passed** |
| `WP5_E2E_BUNDLED_DOUBLE.json` | `fe87a2e` | `lab-up.sh fresh --double` (the README path, unchanged) | **42/42 passed** |

**Test-first note.** Thirteen tests were committed before the implementation and all failed. The fourteenth,
`test_wp5_single_tar_is_recorded_as_an_operator_decision_not_an_observation`, was added in the implementation
commit. Its before-state is recorded separately by the probe run above.

**External double run** (`WP5_E2E_EXTERNAL_DOUBLE.json`, fields `upstreamPins` and `upstreamPinsTable`). The double
was started on 26061/28546 like any other endpoint and was not named as a double to `lab-up.sh`. The observer
recorded:

- `upstreamKind: TEST_DOUBLE`, with signals `registry:x-test-double-header`, `registry:double-control-route` and
  `rpc:x-test-double-header`;
- chain 31337 `OBSERVED_AT_SETUP`, and the genesis hash `OBSERVED_AT_SETUP_TRUST_ON_FIRST_USE`;
- code pins `TEST_DOUBLE_SOURCE_CONSTANT`;
- `genuineReadinessPossible: false`.

Readiness then reported `registry.status: UP_TEST_DOUBLE` and `genuine_compellio: false`, and the end-to-end
summary states "TEST DOUBLE run: demonstrates product logic only; not genuine Compellio evidence."

## Limitations

- Genuine readiness through this path was not exercised in WP5. The only non-double endpoint in the tests is an
  unlabelled classification stub (`test_wp5_non_double_endpoint_is_pinned_genuine_lab_with_reference_code_pins`).
  It shows that the observer declares `GENUINE_LAB` with reference pins when no double signal is present. It is
  not a genuine Registry. A genuine laboratory is used once, in WP8, under AUTH-02.
- Without `--expect-genesis`, the genesis hash is trust on first use, and the pins record and print this.
- Without `--reference-tar`, the code pins are not observed at setup. They are checked by the first commitment's
  verification (MEC04), and the pins record and print this.
- The pins are laboratory pins only, not a production trust configuration.
- Results are synthetic-fixture results. They are not formal acceptance and set no gate.
