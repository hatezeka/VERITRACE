# WP4: Registry single-flight (one TAR creation in flight at a time)

**Branch:** `feature/vscode-wp4-registry-single-flight`, from base `89182dd264ca0de735746c98a05c89a930bd5db1`.

**Requirement.** The Getting Started Guide v1.1, p.1, says "Register one TAR at a time". The assignment asks for a
test first, and for a DB-backed single-flight only if that test fails.

**Outcome.** The corrected test passes on the unchanged gateway in both vault profiles. Of three concurrent dispatches from two tenants and two operating-system processes, the TEST DOUBLE observed at most one creation in flight. The existing writer guard (D-REG-03) therefore already provides single-flight per writer scope, and **no new single-flight was implemented**. The work package adds the test, a sensitivity control and TEST DOUBLE instrumentation only.

## Commits

| Commit | Content |
|---|---|
| `685a046` | Test, and TEST DOUBLE instrumentation. Every `POST /api/v1/TAR` is held open for a set time, and the double records the largest number of creations in flight at once. |
| `3ace1dc` | Test correction (setup defect) and a sensitivity control |
| `4624471` | Instrument correction: the in-flight maximum stays readable |

No product file changed. No migration was added.

## What is tested

`test_wp4_at_most_one_registry_create_is_in_flight_across_tenants_and_processes`:

- Three commitment intents of two tenants (`t-alpha`, `t-bravo`, `t-alpha`) are dispatched at the same time: two from
  threads of the test process and one from an independent operating-system process with its own database pool and
  gateway.
- The double holds each creation open for 0.4 s. That is below the gateway's 1.0 s Registry timeout in the test
  settings, so no dispatch becomes uncertain.
- Required: exactly 3 creations, at most 1 in flight at any instant, no `RETRY`, and no intent left `AMBIGUOUS`,
  `MANUAL_REVIEW` or `BLOCKED`.

`test_wp4_control_without_the_writer_guard_the_double_observes_concurrent_creates` (sensitivity control) removes the
gateway's writer guard for two in-process dispatches and requires the double to observe 2 creations in flight
together. It shows the instrument can see concurrency, so the first test cannot pass merely because concurrency is
invisible. The double is a `ThreadingHTTPServer`.

The gateway serializes creations with `RegistryGateway._writer_guard`: a process lock plus a PostgreSQL session
advisory lock on `registry-writer:<registry_writer_scope>`, held from the durable `DISPATCHING` attempt through the
Registry response (D-REG-03).

## Two defects in the test and instrument, found and corrected

Neither was a product result. Both records are kept as they were produced (`superseded/`).

1. **Setup defect (`685a046`).** `sealed_evidence()` drains due work. Each loop iteration therefore dispatched the
   intent requested in the previous iteration. Two of the three creations ran during setup, and only one was left
   for the concurrent window (`tar_posts` delta 1, not 3). Records: `WP4_BEFORE_TARGETED`,
   `WP4_TARGETED_ENCRYPTED`, `WP4_FULL_DEFAULT` and `WP4_FULL_ENCRYPTED`. In the full runs, the other 651 tests pass
   with the instrumented double. Correction `3ace1dc`: all evidence is sealed first, and each intent is asserted
   `QUEUED` before the concurrent dispatch.
2. **Instrument defect (`3ace1dc`).** `set_post_hold(0)` in the tests' `finally` block reset the in-flight maximum
   before it was read, so both tests read 0 while the creation counts were right (3 and 2). Records:
   `WP4_CORRECTED_TARGETED`, `WP4_CORRECTED_TARGETED_ENCRYPTED`, `WP4_CORRECTED_FULL_DEFAULT` and
   `WP4_CORRECTED_FULL_ENCRYPTED`. Correction `4624471`: only switching a positive hold on resets the maximum.

## Evidence

All runs are in the private synthetic fixture: PostgreSQL 16.16, Python 3.12.3, unshared network namespace,
loopback only, labelled TEST DOUBLE, no genuine or external operation.

| Record | Commit | Profile | Result |
|---|---|---|---|
| `WP4_FIXED_TARGETED.json` | `4624471` | default | **2/2 passed** |
| `WP4_FIXED_TARGETED_ENCRYPTED.json` | `4624471` | `VT_TEST_VAULT_ENCRYPTION=1` | **2/2 passed** |
| `WP4_FIXED_FULL_DEFAULT.json` | `4624471` | default | **653/653 passed** (651 base + 2 new) |
| `WP4_FIXED_FULL_ENCRYPTED.json` | `4624471` | `VT_TEST_VAULT_ENCRYPTION=1` | **653/653 passed** |

## Limitations

- The observation uses the TEST DOUBLE, which records creations as they arrive. Against the genuine Registry, at
  most one creation is made in WP8, so concurrency is not exercised there.
- The test covers one writer scope (the default signer). Different writer scopes are serialized separately by
  design.
- The advisory lock is a PostgreSQL session lock. If a process dies while holding it, the lock is released with the
  session, and the `LEASED` intent is reconciled read-only (existing behaviour, not changed here).
- Results are synthetic-fixture results. They are not formal acceptance and set no gate.
