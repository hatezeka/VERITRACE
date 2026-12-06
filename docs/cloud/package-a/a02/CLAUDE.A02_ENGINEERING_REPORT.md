# CLAUDE.A02 engineering report

**Status:** implemented prototype, pending review. The work is uncommitted in the cloud workspace on `feature/veritrace-frontend`, baseline `e86f6b9f84ecab3e628f55bb77a6f07e9dde7d5b`.

**Scope:** four Digital Forensics sections added to the A01 app, using synthetic data only. Nothing here is a backend integration, a verification result or a P33 completion claim.

Detailed results are in `A02_RESULTS.json`. Measurements are in `A02_PERFORMANCE_RESULTS.json`. The Codex handoff is `A02_INTEGRATION_HANDOFF.md` and the new components are in `A02_COMPONENT_CATALOG.md`.

## 1. Outcome

- **Sections:** 8 developed (A01: DASH-01, 13, 14, 15; A02: DASH-02, 03, 04, 05) and 8 labelled Planned. All 16 canonical navigation entries are kept.
- **Acceptance:** 32 PASS and 3 PARTIAL. The three PARTIAL criteria are:
  - A02-09: graph semantics depend on open Package C decisions.
  - A02-24: no manual assistive-technology validation was done.
  - A02-31: no independent-host reproduction was done.
- **A01 outcome:** 24 PASS and 4 PARTIAL, unchanged. IR-01 to IR-12 are still pending.
- **Tests:**

  | Suite | Result |
  | --- | --- |
  | A01 Vitest | 116/116 |
  | A01 Playwright | 72 passed, 34 opt-in skipped (identical to the A01 baseline) |
  | New A02 Vitest | 96/96 |
  | New A02 Playwright | 110/110 |
  | Typecheck | pass |
  | Build (after `npm ci`) | pass |
  | `npm audit` | 0 advisories |

## 2. What was built (implementation, verified in a browser against the production build)

**DASH-02 Evidence Vault (M08)**
- Inventory with search and nine URL-held filters. Latest or all versions; 25-row pages.
- Detail view per exact version, with:
  - version navigation;
  - identity-conflict and human-review alerts;
  - metadata;
  - links to custody, provenance, the incident and the asset.
- Tabs:
  - checks by dimension;
  - digests, each with its computing authority;
  - proof references, with the TAR shown as a labelled placeholder;
  - verification history;
  - limitations;
  - a text-only preview.
- Simulated legal-hold and access requests.

**DASH-03 Evidence Provenance (M10, IN-02)**
- Projection index, plus a Cytoscape canvas that draws a supplied, bounded projection.
- Selection works for nodes and relationships, by pointer, table or deep link.
- Navigation and filters:
  - pan, zoom, fit, reset and keyboard pan/zoom;
  - search-to-centre;
  - display filters for node type, relationship type and support status.
- Analysis: ancestors, descendants, dependency paths and structural impact, all within a depth and node budget. Each result states its completeness reason.
- Explicit placeholders for missing endpoints.
- Preserved conflicts, a validation-issue list, a legend that does not rely on colour alone, and an accessible table alternative.

**DASH-04 Chain of Custody (M11)**
- Searchable, filterable list (the date range is validated) and a chronological timeline per exact version.
- Each event shows its link finding, signature outcome with basis, and actor profile.
- An *attention only* toggle.
- An event panel in which a receipt is never inferred from a transfer, and disputes and corrections are preserved.
- Simulated request and approval. Approval enforces separation of duties against the requester.

**DASH-05 Incident Management (M15, IN-03)**
- Inventory with state, severity, evidence, owner, date and rule filters.
- Detail view with severity, operational risk and uncertainty as separate axes, plus a stale-version alert.
- Tabs: alerts and evidence, findings (model output is informational), missing evidence (all six SM-06 states), CTI, timeline, and review and transitions.
- Only SM-09 transitions are offered, with separation of duties against the submitter.

**Cross-section and shared**
- Deep links among evidence, custody, provenance, incidents, assets and Command.
- Browser back/forward, and a return to the filtered list.
- One uniform denied state for invalid, missing, foreign and unauthorized IDs.
- Scope-aware search palette results.
- The MOCK MODE banner names A01-FIX-v1 and A02-FIX-v1.

## 3. Honesty boundaries (design, enforced in code and tests)

- Every fixture outcome is labelled `FIXTURE_DECLARED`.
- The only computed cryptography is an in-browser SHA-256 over the synthetic preview bytes, labelled `BROWSER_RECOMPUTED`. It shows MATCH on v3 and the deliberate fixture MISMATCH on v2, and it is never merged into the fixture value.
- Signer trust is never VALID. External commitment is always UNAVAILABLE or MISSING.
- No Compellio Registry, Anvil or BCBCTI result is simulated.
- Dispositions are computed per dimension and are non-compensating; no overall "verified" exists.
- A drawn relationship states its support status, which is the only claim it carries.
- A gap does not prove deletion. No collector heartbeat values exist or are shown.
- Frontend permission projection uses the canonical matrix only and is not enforcement.

## 4. Defects found and fixed during A02

- **Bounding hid missing parents.** `boundForRender` dropped edges whose endpoints were absent.
- **Narrow-width overflow.** 82 px of horizontal overflow at 320–390 px, because badges and buttons did not wrap.
- **Filter panel collapsed on reset.**
- **WCAG 2.5.3 label-in-name failure** on relationship buttons, caught by axe.
- **Reduced motion ignored.** Graph viewport animation ignored the OS `prefers-reduced-motion` setting, because the A01 `reduceMotion` state is never set from the media query. The fix is local to `GraphCanvas`. A Playwright test with a positive control covers it.
- **Flaky graph click test.** One graph pointer test failed 1 time in 20 under parallel load, because of a late layout shift. The test now re-reads geometry per attempt and passes 40/40 at 10× repeat. Product behaviour is unchanged.

## 5. Performance (measured on one host, unaudited; see `A02_PERFORMANCE_RESULTS.json`)

**Graph medians.** "Selection" is the highlight time.

| Nodes | Render | Selection | Filter | Pan/zoom frame (median / p95) | JS heap after GC |
| --- | --- | --- | --- | --- | --- |
| 25 | 71 ms | 31 ms | 10 ms | 16.6 / 17.8 ms | 11.6 MiB |
| 100 | 131 ms | 34 ms | 17 ms | — | — |
| 500 | 371 ms | 76 ms | 47 ms | — | — |
| 1,000 | 535 ms | 98 ms | 72 ms | 20.1 / 37.8 ms | 22.4 MiB |

- At 1,600 supplied nodes, the 1,200-node render bound holds: 1,200 are drawn and the projection is labelled PARTIAL.
- **Views, cold load to ready:** list views 456–471 ms; detail views 440–478 ms. In-app navigation takes about 315 ms. All of these include the simulated 250 ms latency.
- **Initial load versus A01:**

  | Run | FCP | Command ready |
  | --- | --- | --- |
  | A01 | 136 ms | 502 ms |
  | A02, final run | 120 ms | 496 ms |
  | A02, earlier run | 192 ms | 571 ms |

  The spread between the two A02 runs is run-to-run variance. Five samples support no regression or improvement claim.
- **Bundle size:**
  - Initial JS grew from 237.4 to 284.3 kB gzip, because the A02 sections sit in the main chunk (OD-A02-09).
  - Cytoscape (139.4 kB gzip) loads only when a graph opens.
- **Limitations:**
  - headless Chromium only;
  - no CPU or network throttling;
  - no low-end device;
  - no extrapolation to production graph sizes.

## 6. Accessibility (executed; no conformance claim)

**Automated checks run:**
- axe with the WCAG 2.2 AA tag set, on 11 A02 pages, in dark and light themes, at three viewports.
- jsdom axe in Vitest.
- Keyboard-only custody selection and dialog flow.
- Graph keyboard pan and zoom, and visible focus rings.
- Reflow at 320 CSS px.
- Reduced motion.

**Limits:**
- Automated checks cover only part of WCAG.
- No screen reader, voice control or magnification testing was done.
- The canvas is `role=img`. Its full equivalent is the table tab, not the canvas itself.

## 7. Source disagreements, decisions and changes to A01 files

- **Source disagreements:** SD-A02-01 to SD-A02-05, in `A02_RESULTS.json`. Each records its version/location, impact, resolution and escalation. Notable entries:
  - the directive's "Evidence Provenance Graph" versus canonical DASH-03 "Evidence Provenance";
  - the A01 fixture state `CONTAINED`, which is not in SM-09, corrected to `INVESTIGATING`;
  - the missing ACTIVITY node type.
- **Open decisions:** OD-A02-01 to OD-A02-10, plus the upstream OD-G-1/2/6, OD-MERKLE-1 and SD-C02-1/3.
- **Canonical sources:** the nine sources hashed in A01 are byte-identical. The other sources A02 relies on are hashed in `A02_RESULTS.json`.
- **A01 files extended,** as permitted for navigation, routing, shared components, adapters and integration. The A01 sections themselves were not rewritten.

  | Area | Files |
  | --- | --- |
  | Navigation and routing | `sections.ts`, `AppShell.tsx`, `Sidebar.tsx` |
  | Shell, search and banner | `SearchPalette.tsx`, `MockBanner.tsx` |
  | Shared components and permissions | `ViewStates.tsx`, `permissions.ts` (`READ_OPS`), `SimulatedActionDialog.tsx` (operation type) |
  | Adapters | `types.ts`, `syntheticAdapter.ts`, `unconfiguredProductionAdapter.ts` |
  | Fixtures | `fixtures.ts` (one state, SD-A02-02) |
  | Dependencies | `package.json`, `package-lock.json` (cytoscape) |
  | A01 tests | Two assertions updated to the new required state and not loosened: Planned count 12 → 8, and the developed-section set |

## 8. Not done, and next required action

**Not done:** commit, push, merge or PR; changes to the story register status; Package B or Package C changes; access to the developer's evidence or laboratory; A03.

**Next required action:**
1. Developer review of this package.
2. Separate authorization to commit and push to `feature/veritrace-frontend`.
3. Codex review of IR-13 to IR-24, OD-A02-01 to OD-A02-10 and the upstream open decisions.
