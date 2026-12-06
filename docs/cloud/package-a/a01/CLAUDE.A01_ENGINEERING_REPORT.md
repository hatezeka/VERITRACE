# CLAUDE.A01 engineering report: frontend foundation, design system and dashboard architecture

**Status:** prototype implemented and verified in the cloud workspace, pending developer review. This is **not** P33 completion, a production integration or a WCAG conformance claim. Nothing was committed, pushed or merged. A02 was not started.

| Item | Value |
| --- | --- |
| Branch | `feature/veritrace-frontend` (local, created from the baseline, uncommitted) |
| Baseline | `28968c9e35f5a7b7231825e94e3bf8bea0950558` |
| Canonical scope | P33, ARCH-14, DASH-01/13/14/15, US-M23-005/006/018/019/020, CAP-23-04, NFR-13 |
| Machine-readable results | [A01_RESULTS.json](A01_RESULTS.json) · [raw performance](A01_PERFORMANCE_RAW.json) |
| Related documents | [Component catalog](A01_COMPONENT_CATALOG.md) · [Integration handoff](A01_INTEGRATION_HANDOFF.md) · [Prototype README](../../../../prototypes/frontend/README.md) |

## 1. Inputs and source checks

Before building, I read AGENTS.md, [progress](../../../progress/PROGRESS.md), [blockers](../../../progress/BLOCKERS.md), the [frontend functional specification](../../../product/FRONTEND_FUNCTIONAL_SPECIFICATION.md), [Master Architecture V3.0](../../../architecture/MASTER_ARCHITECTURE_V3.0.md) and its JSON, the [actors and permissions](../../../product/ACTORS_AND_PERMISSIONS.md), the [role-capability matrix](../../../product/ROLE_CAPABILITY_MATRIX.csv), the capability register, the story register, the state machines, the NFRs, IF-31 and the security control list. The SHA-256 of each canonical input is recorded in A01_RESULTS.json.

The prototype carries a **generated** projection of the matrix, capability register and dashboard list (`scripts/generate-role-matrix.mjs`). `canonical.test.ts` re-hashes those sources and fails if they drift. It also checks that the app's 16 section IDs, names and modules match the architecture JSON, and that each section's capability list matches its specification row.

**Source disagreements** (also in A01_RESULTS.json):

| ID | Disagreement | Interpretation | Escalation |
| --- | --- | --- | --- |
| SD-A01-01 | The brief says "Command Center", "Asset Management" and "Organization Management". The canonical names are **Command**, **Assets** and **Organizations**. | The UI uses the canonical names. | Developer to confirm |
| SD-A01-02 | The brief names branch `feature/veritrace-frontend`. The cloud session designates `claude/nifty-keller-j6eil8`. | The brief was followed locally. Nothing was pushed. | Resolve at publication |
| SD-A01-03 | No canonical specification fixes a frontend stack. The brief proposes shadcn/ui and Cytoscape.js. | Recorded as an experimental decision. shadcn/ui was not adopted. Cytoscape.js is deferred. | Architecture owner |

## 2. What was built

A runnable React 19, TypeScript (strict), Vite and Tailwind 4 application in `prototypes/frontend/`: 52 TypeScript source files and about 6,200 lines including tests.

- **Shell.** It has a persistent sidebar with all 16 canonical sections grouped. The 12 sections outside A01 are labelled *Planned*, and sections outside the simulated role's projection show a lock. The header carries breadcrumbs, Ctrl/⌘+K search, synthetic notifications, a dark/light theme toggle, and simulated tenant and role selectors. There is a skip link and a drawer navigation below 1024 px. Focus moves to the page `h1` on navigation, and error boundaries cover each section and the whole app.
- **Design system.** 29 documented components (see the [catalog](A01_COMPONENT_CATALOG.md)) and a token set for both themes.
- **Command (DASH-01).** Evidence integrity summary; external Registry, chain, BCBCTI and Explorer status (all *Unavailable*, never inferred); a missing-evidence summary that separates missing from unavailable; per-assessment trust dimensions with a noncompensating summary and operational risk on a separate axis; a check inspection dialog with model confidence marked *informational only*; incident overview; evidence-activity and security-event trend charts (gaps shown, not zero); service availability; recent activity; and navigation actions. Stakeholders receive a reduced published projection.
- **Assets (DASH-13).** Inventory of 175 synthetic assets in the Alpha tenant (240 overall). Search by name, ID, alias or collector, filters for class, lifecycle and evidence outcome, pagination, and filters kept in the URL so they survive drill-down. Detail tabs cover alias history (effective times, asserting actor, revision, conflict), sources and collectors, and evidence references. Identity uncertainty is shown. The register action is simulated. No scanning or discovery is performed.
- **Organizations (DASH-14).** Listing and detail, tenant context, status, policy version, service scopes, a membership summary only when the role is entitled, and pending approvals with a separation-of-duties guard. Foreign-tenant detail is denied without disclosure. A notice states that the scope is a *presentation-layer simulation, not tenant isolation*.
- **Users and Roles (DASH-15).** Principal list with search and role, status and kind filters. Principal detail shows grants, expiry, approval references and credential-rotation state, and no secrets. A roles tab and a **permission matrix** render all 350 canonical grants. Request, approve and revoke are simulated actions behind accessible validated forms. A notice states *projection, not enforcement*.
- **Data boundary.** `DataAdapter` connects the sections to two implementations. The synthetic adapter serves fixture set `A01-FIX-v1`: deterministic, deep-frozen, with `syn-` digests, RFC 5737 IPs, `.invalid` hostnames and deliberate XSS and malformed-status canaries. The production adapter is an unconfigured placeholder that returns *unavailable* for every read and makes no requests. A **MOCK MODE** banner is always shown and offers fixture scenarios: nominal, empty, partial, unavailable, error and slow.

## 3. Verification (design vs. implementation vs. verified runtime)

| Check | Result | Evidence |
| --- | --- | --- |
| Clean install | `npm ci` from an empty `node_modules` in 5.5 s | lock sha256 `1c5a393d…01c06c` |
| TypeScript | `tsc --noEmit` strict, exit 0 | `npm run typecheck` |
| Production build | Pass | see §5 |
| Vitest (jsdom) | **116/116 passed**, 6 files | domain, matrix-against-CSV oracle, canonical drift, adapter scoping and scenarios, components, app integration, axe-core in jsdom |
| Playwright (Chromium 158, preinstalled) | **72/72 passed** on desktop 1440×900, tablet 834×1112 and mobile 390×844 | axe WCAG 2.0/2.1/2.2 A/AA in both themes, responsive overflow and 320 px reflow, keyboard flows, untrusted strings, state switching, unauthorized actions; zero console errors on the navigation path |
| Screenshots | 25 genuine PNGs, synthetic data only | `screenshots/` |
| Dependency audit | `npm audit`: 0 vulnerabilities across 196 locked packages | licences in §6 |

The browser tests found real defects, all of which were fixed:

- Light-theme status and accent colours failed contrast. They were darkened.
- Wide tables caused page-level horizontal overflow because absolutely positioned screen-reader text escaped the scroll container. The fix was a containing block.
- The skip link's `#main` collided with the hash router and navigated to *Not found*.
- The search dialog focused its close button instead of the input.
- `FormField` overwrote control IDs, which broke focus-on-error.
- Chart toggles pointed `aria-controls` at an element that was not rendered.
- Recharts made hidden SVG content focusable.
- The search button on mobile had no accessible name.
- `@axe-core/playwright` pulled a second `playwright-core`. It is now pinned to 1.63.0 with an npm override.

## 4. Trust and security presentation

These guarantees are tested, not asserted:

- **INVALID is never shown as VERIFIED.** Status parsing is exact, so `verified`, `VERIFIED `, `42` and markup all become *Unknown (unrecognised value)*. A summary is VERIFIED only if every required check is VERIFIED, and an empty check set is *Unknown*.
- A deterministic INVALID dominates, and a 97% ML confidence is shown as informational beside it (TA-SYN-0031).
- Missing and unavailable stay distinct in the badges, the summary and the gap list. Unavailable externals are never counted as verified, and partial loads are marked as not loaded rather than shown as zero.
- Integrity text explicitly says it is not factual accuracy. Operational risk uses a different badge shape and axis from trust.
- Unauthorized mock actions are `aria-disabled` with an announced reason. The adapter re-checks the matrix and the separation-of-duties rule, and the fixtures are frozen. A successful mock action only records `SIM-REQ-nnnn` in memory.
- Untrusted text renders as text. There is no `dangerouslySetInnerHTML`, `innerHTML` or `eval` in the source. The XSS canaries in asset and principal names do not execute (`window.__xss` stays undefined). A meta CSP restricts script to `'self'`.
- No endpoint, loopback address, credential or Compellio laboratory reference exists in `src/`.

## 5. Performance (bounded synthetic workload)

Conditions: production build served by `vite preview` on loopback, Chromium 158 headless, 1440×900, no CPU or network throttling, median of 5 runs. Every *ready* time includes the synthetic adapter's fixed **250 ms** simulated latency. These figures are not integrated production performance.

| Measure | Median |
| --- | --- |
| First contentful paint | 136 ms |
| DOMContentLoaded | 78 ms |
| Navigation start to Command data rendered | 502 ms (about 250 ms of that is simulated latency) |
| Sidebar navigation to rendered data: Assets / Organizations / Users | 268 / 264 / 261 ms (simulated latency included) |
| Navigation to a planned section (no data) | 7 ms |
| Permission matrix full render, 938 cells | 56 ms |
| Asset filter change to 25 rendered rows | 308 ms (simulated latency included) |
| Line chart render, 3 series × 24 points | 27 ms |
| JS heap after visiting the 4 sections, after GC | 7.9 MiB used, 1,880 DOM nodes |

Bundle sizes (gzip): JS 237.4 kB in total (React 64.8 kB, app 45.4 kB, Recharts/d3 126.7 kB) and CSS 6.8 kB. Limitations: one machine, headless only, no low-end-device profile, small fixture sizes and no long-session memory test. The charts chunk is not lazy-loaded yet (OD-06).

## 6. Dependencies and licences

Every dependency is exact-pinned. The production runtime has 4 direct and 44 total packages, licensed MIT (30), ISC (12: lucide-react and d3 modules), BSD-3-Clause (1) and MIT/ISC/BSD-3-Clause (1). Dev tooling adds Apache-2.0, BSD, 0BSD, BlueOak-1.0.0 and **MPL-2.0** (axe-core, @axe-core/playwright, lightningcss), all used unmodified and not shipped in the bundle. The 34 *UNKNOWN* licence entries are platform-specific optional binaries that are not installed on linux-x64. I avoided TypeScript 7.0 (the native port) and used 6.0.3 for toolchain stability.

## 7. Accessibility results and limits

**Automated checks:**

- axe-core finds zero violations on 7 pages in 2 themes at 3 viewports, plus an open dialog.
- Keyboard checks cover the skip link, focus outline, tabs (arrows, Home, End), the dialog (trap, Escape, focus restore), the search listbox, sortable headers and the mobile drawer.
- Responsive reflow holds at 320 px.
- Reduced motion is honoured by the skeleton and charts.
- Status is never conveyed by colour alone: every status has an icon and text, and unavailable states also use a dashed border.

**Not performed:**

- Manual screen-reader testing with NVDA, JAWS or VoiceOver.
- 200% and 400% zoom review beyond the 320 px reflow check.
- Windows high-contrast or forced-colours review.
- Cognitive review and an independent UX review.

Automated results are therefore **not** a WCAG 2.2 AA conformance claim. Platform and interaction scope for NFR-13 remains open (OD-07).

## 8. Acceptance criteria

All 28 criteria are **PASS** within the prototype scope. Each has evidence in A01_RESULTS.json. Limitations that qualify a PASS:

- **A01-07:** of the DASH-01 filters, only trust state is implemented. Recalculation requests are omitted because the matrix grants no human a *request* on CAP-21-01.
- **A01-08:** there is no as-of historical-time query.
- **A01-16:** keyboard support is verified by automation only.
- **A01-24:** the clean install was verified in this workspace only.

A01-25 means the handoff is prepared. It has not been approved.

## 9. Repository state

- **File ownership:** 0 tracked files modified and 0 paths changed outside `prototypes/frontend/` and `docs/cloud/package-a/a01/`. `node_modules/`, `dist/` and `test-results/` are git-ignored.
- **Protected branches:** the remote refs for `main` and `feature/veritrace-v0-foundation` (both `28968c9`), `research/veritrace-mathematics` (`abc5b7a`), `research/veritrace-ml` (`8002504`) and `research/veritrace-nlp` (`0326e45`) are unchanged. No LLM research branch existed at check time.
- No commit, push, merge or pull request was made.

## 10. Open decisions and next required action

Open decisions OD-01 to OD-07 are listed in A01_RESULTS.json. Interface requirements IR-01 to IR-12 are in the [handoff](A01_INTEGRATION_HANDOFF.md).

**Next required action:**

1. Developer review of A01.
2. Separate authorization to commit and publish, including which branch name to use (SD-A01-02).
3. Codex review of the integration handoff.
