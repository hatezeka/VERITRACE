# Package A cumulative handoff: frontend prototype, all sixteen sections (for Codex review)

**Status in one sentence:** the frontend prototype now has sixteen developed dashboard sections and zero planned ones, all running over SYNTHETIC fixtures. That is a complete frontend prototype, **not** a complete integrated product: no backend, production adapter, approved shared contract or genuine integration exists in Package A.

The machine-readable view of this document is `PACKAGE_A_SECTION_COVERAGE_MATRIX.json`. The per-package details are in:

- `../a01/A01_INTEGRATION_HANDOFF.md` (IR-01..12)
- `../a02/A02_INTEGRATION_HANDOFF.md` (IR-13..24)
- `../a03/A03_INTEGRATION_HANDOFF.md` (IR-25..37)
- `A04_INTEGRATION_HANDOFF.md` (IR-38..52)

None of those requirements is approved. IF-31 remains unresolved.

## 1. What is done, and what is not

| Layer | State |
| --- | --- |
| Frontend views (16 sections, shell, palette, breadcrumbs, themes, MOCK MODE) | Implemented and tested in jsdom and Chromium at 3 viewports |
| Local computations in the browser | SHA-256, RFC 8785 JCS, Ed25519 (platform WebCrypto), hash chain, RFC 9162 Merkle inclusion and consistency, audit-segment recomputation, report export digests. These are actual computations, tested against independent vectors and Package C. |
| Data | Synthetic fixtures A01-FIX-v1 … A04-FIX-v1 only. No real incident, asset, identity, indicator, model result, commitment, key or telemetry. |
| Authorization | Presentation-layer projection from the canonical matrix. **Not** security enforcement. |
| Production adapter | `unconfiguredProductionAdapter`: every read returns `unavailable` |
| Backend, persistence, APIs | Not part of Package A; not implemented |
| Genuine Registry, chain, BCBCTI, ML/NLP/LLM services, telemetry | Not configured; shown as not configured or unavailable |
| Formal phase completion (P24, P33, P34) | Not claimed |

## 2. Section → module → capability → interface

| Section | Stage | Modules | Projection capabilities | Canonical interfaces (closest; unapproved) | Proposed needs |
| --- | --- | --- | --- | --- | --- |
| DASH-01 Command | A01 | M21, M23 | CAP-21-01/02, CAP-23-03 | IF-27, IF-31 | IR-01..06, IR-12 |
| DASH-02 Evidence Vault | A02 | M08 | CAP-08-01/02 | IF-08, IF-09 | IR-13..15, IR-22..24 |
| DASH-03 Evidence Provenance | A02 | M10 | CAP-10-01/02 | IF-12 | IR-16, IR-17 |
| DASH-04 Chain of Custody | A02 | M11 | CAP-11-01/02 | IF-13 | IR-18, IR-20 |
| DASH-05 Incident Management | A02 | M15 | CAP-15-01/02 | IF-20 | IR-19, IR-21 |
| DASH-06 SOC | A03 | M13, M14 | CAP-13-01/02, CAP-14-01/02 | IF-18, IF-19, IF-27 | IR-25..28 |
| DASH-07 Threat Intelligence | A03 | M16, M17 | CAP-16-01..03, CAP-17-02 | IF-21, IF-22, IF-23 | IR-29, IR-30 |
| DASH-08 Artificial Intelligence | A03 | M18, M19, M20 | CAP-18-02/03, CAP-19-01/02, CAP-20-01/02 | IF-24, IF-25, IF-26 | IR-31..34 |
| DASH-09 Registry | A03 | M12 | CAP-12-01..04 | IF-14, IF-15, IF-16 | IR-35..37 |
| DASH-10 Independent Verification | A04 | M22 | CAP-22-01..03 | IF-28, IF-29, IF-15, IF-16 | IR-38..43, IR-52 |
| DASH-11 Reports | A04 | M23 | CAP-23-02/03 (CAP-23-05 not implemented) | IF-30, IF-29 | IR-44..46 |
| DASH-12 Audit | A04 | M11, M23 | CAP-23-01, CAP-11-01 | IF-30, IF-13 | IR-47, IR-48 |
| DASH-13 Assets | A01 | M04 | CAP-04-01/02 | IF-04 | IR-07 |
| DASH-14 Organizations | A01 | M02 | CAP-02-01/02 | IF-01 | IR-08 |
| DASH-15 Users and Roles | A01 | M01, M03 | CAP-01-02, CAP-02-02, CAP-03-01 | IF-02, IF-03 | IR-09, IR-11 |
| DASH-16 System Health | A04 | M24 | CAP-24-01..04 | IF-32, IF-17 | IR-10, IR-49..51 |

IF-31 (CAP-23-04) applies to every section.

## 3. Prototype adapter boundary

The views call only `DataAdapter` (`prototypes/frontend/src/data/adapters/types.ts`), which has:

- the A01 methods;
- `ForensicMethods` (A02);
- `A03Methods`;
- `A04Methods`;
- `simulateAction`.

A production adapter must implement the same interface against approved contracts. **Every method returns a discriminated `ViewResult`:** `ready | partial | empty | unavailable | error | denied`, plus `loading` in the client. The UI depends on the following data-state mapping:

| ViewResult | UI meaning | Must never become |
| --- | --- | --- |
| `ready` | Projection in the caller's scope; counts exclude hidden records | — |
| `partial` | Named missing parts (`missingParts`); the rest renders | A complete result |
| `empty` | Nothing in scope, with `asOf` | "No problems" |
| `unavailable` | Named dependency and last observation | Healthy, verified or empty |
| `error` | Sanitized message and correlation ID | Raw server text |
| `denied` | Identical for hidden, foreign, missing and malformed identifiers | A hint that a record exists |

**Fixtures load in three stages:**
- A01 and A02 fixtures are in the initial bundle.
- A03 and A04 adapters and fixtures are lazy chunks loaded on first use.
- A04 section chunks are not requested on the initial Command load (measured; `A04_PERFORMANCE_RESULTS.json`).

## 4. Authorization obligations for the backend

- Enforce every grant server-side. The frontend projection (`src/domain/permissions.ts`, generated from `ROLE_CAPABILITY_MATRIX.csv`) is a simulation.
- Hidden data must be absent from counts, search, navigation and error text (IF-31).
- Every simulated action in the prototype must become an intent routed to the owning domain operation, with:
  - purpose;
  - expiry where required;
  - idempotency;
  - the separation-of-duties subject (IR-06, IR-20, IR-46, IR-51).
- **Drafts and recipients:**
  - DASH-11 drafts are participants-only.
  - DASH-08 LLM drafts are requester and approvers only.
  - DASH-10 recipients see only the released package slice (IF-29).

## 5. Open decisions (not resolved by Package A)

- **IF-31:** projection contract.
- **PD-04 / OD-K-2:** package format.
- **OD-K-6:** Registry checksum representation; P04.01 RFC 8785 matched 2 of 17.
- **PD-06/07, D-B01-01:** ML abstention policies.
- **PD-08:** batch and gap timing.
- **Verifier-side decisions:**
  - Trust-reference format and distribution.
  - Audit encoding and checkpoint signing.
  - Health freshness bounds and service identities.
- **Report category vocabulary** (OD-A04-06).
- **B03.01 availability:** no completion is assumed.
- **SD-A04-01:** the A04 directive says "Audit Logs"; the canonical section name is "Audit".
- **Per-package interpretations:** OD-A01-*, OD-A02-*, OD-A03-* and OD-A04-* (see each RESULTS file).

## 6. Accessibility obligations carried forward

**Tested in A01–A04:**
- axe-core WCAG 2.0/2.1/2.2 A/AA tags in jsdom and Chromium, dark and light themes, desktop / tablet / mobile.
- 320 px reflow.
- Keyboard paths: skip link, sidebar, Ctrl+K palette, tabs, dialogs (focus trap and return) and the tamper demonstration.
- Reduced motion (A01).
- Status never by colour alone.

**Not done:** manual screen-reader or assistive-technology audit. **No WCAG conformance is claimed.**

A production frontend must re-run these checks against real data volumes and real error text.

## 7. Independent-host reproducibility obligations

From `prototypes/frontend/`, on Node 22 with network access to the npm registry:

```bash
npm ci
```

```bash
npm run typecheck
```

```bash
npm run build
```

```bash
npx vitest run
```

```bash
npx playwright test --trace off
```

```bash
npm audit
```

Playwright uses the preinstalled Chromium.

- **Screenshots** are opt-in: `CAPTURE_SCREENSHOTS=1`.
- **Performance** is opt-in: `MEASURE_PERF=1`, desktop project.
- **Fixtures** regenerate deterministically with `python3 scripts/a04/generate_fixtures.py` and `python3 scripts/a04/generate_audit_fixtures.py`. These need the `rfc8785` and `cryptography` Python packages.
- **Package C comparison** reruns with `python3 scripts/a04/run_package_c_reference.py`. It needs a read-only extraction of Package C at abc5b7a: `git archive abc5b7a prototypes/mathematical-engines | tar -x`.

Results must match the recorded digests in `A04_VERIFICATION_REFERENCE_RESULTS.json`. A different host is expected to reproduce the functional results exactly, but performance values only approximately.

## 8. Integration tests the backend work must add

1. Contract tests per adapter method against the approved IF contracts, covering every `ViewResult` state.
2. Server-side authorization tests mirroring the uniform-denial and projection tests in:
   - `syntheticAdapter.test.ts`
   - `forensic.a02.test.ts`
   - `syntheticA03.test.ts`
   - `syntheticA04.test.ts`
3. Verifier parity: the browser verifier and the server or CLI verifier over the same packages, using the same 96-run comparison method, once a P24 format exists.
4. Genuine integration tests (Registry, chain, BCBCTI) before any VERIFIED, ANCHORED or RESOLVED_MATCHED_EFFECT state is displayed.
5. Audit-chain recomputation against the production audit encoding and a signed checkpoint.
6. Health freshness and missing-telemetry tests against real telemetry.
7. End-to-end runs of the A01–A04 Playwright suites against the production adapter, with synthetic tenants only.
