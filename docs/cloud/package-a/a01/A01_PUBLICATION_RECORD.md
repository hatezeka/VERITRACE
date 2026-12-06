# A01 publication record (CLAUDE.A01.PUBLICATION)

**Scope.** This publishes the A01 frontend prototype for preliminary review, under the developer's authorization. It is not a production release, not formal completion of P33, not a WCAG 2.2 AA conformance claim, and it involves no backend integration. A02 has not been started.

The historical engineering results are kept unchanged in [CLAUDE.A01_ENGINEERING_REPORT.md](CLAUDE.A01_ENGINEERING_REPORT.md) and [A01_RESULTS.json](A01_RESULTS.json), including the original 28/28 PASS outcome. This record and [A01_PUBLICATION_RESULTS.json](A01_PUBLICATION_RESULTS.json) hold the **reconciled** results.

## 1. Identity

| Item | Value |
| --- | --- |
| Repository | `hatezeka/VERITRACE` (private, confirmed through the GitHub API before publication) |
| Baseline (parent commit) | `28968c9e35f5a7b7231825e94e3bf8bea0950558` |
| Publication branch | `feature/veritrace-frontend` (the preferred branch); exactly one publication branch |
| Published commit | The single commit that contains this file, with message `feat(frontend): implement A01 application shell and design system`. A commit cannot record its own SHA; the SHA and the local/remote agreement check are reported in the publication response. |
| Changed paths | Only `prototypes/frontend/` and `docs/cloud/package-a/a01/`. All files are new and no tracked file is modified. |

## 2. Acceptance reconciliation

Each of the four limited criteria was re-checked against its wording in the CLAUDE.A01 brief and against [FRONTEND_FUNCTIONAL_SPECIFICATION.md](../../../product/FRONTEND_FUNCTIONAL_SPECIFICATION.md).

| Criterion | Original | Reconciled | Basis |
| --- | --- | --- | --- |
| A01-07 Command Center prototype operational | PASS (with limitation) | **PARTIAL** | The DASH-01 displays, drill-down, separate risk axis, unavailable externals and stakeholder projection all work on synthetic data. The canonical filter set is *time, case, source, trust state, risk category and availability*; **only trust state is implemented**, which is an unmet functional element. The missing **recalculation request is a correctly enforced authorization boundary, not a defect**: the canonical matrix gives no human actor a request on CAP-21-01 (it grants read to Analyst, Incident, CTI, Custodian and Auditor, and execute to Worker only), and the spec routes recalculation "through allowed case action". Case actions belong to a planned section, so no permission was invented. |
| A01-08 Asset Management prototype operational | PASS (with limitation) | **PARTIAL** | Inventory, search (name, ID, alias, collector), filters for class, status and evidence integrity, pagination, alias history with effective times, collector and source links, evidence references, uncertainty, and the simulated register action all work. DASH-13 also requires **historical-time filtering and an as-of timestamp on load**, which are not implemented, and there is no separate origin or owner filter. This remains a mandatory unimplemented element and is not reported as complete. |
| A01-16 Keyboard accessibility verified | PASS (automated) | **PARTIAL** | **Automated and scripted checks pass** (§4). These cover sequential Tab traversal of all four sections from the skip link, a visible focus indicator on every stop, no focus on hidden or inert content, no keyboard trap, tabs, dialog trap and restore, the search palette, sortable headers, and the mobile drawer. **No manual keyboard walkthrough by a person and no screen-reader testing (NVDA, JAWS or VoiceOver) was performed.** |
| A01-24 Reproducible installation verified | PASS | **PARTIAL** | `npm ci` from an empty `node_modules`, followed by typecheck, build and tests, passed in place. It is repeated on a **fresh clone of the exact commit in a separate directory of the same cloud workspace** before push (same host, Node 22.23.5, npm 10.9.9, preinstalled Chromium). **Independent reproduction on another host or operating system has not been performed.** |

All other criteria keep their original **PASS**. A01-27 is re-confirmed for publication: a new remote branch, `research/veritrace-llm` (`0b296ae`), now exists and is untouched.

**Reconciled counts: 24 PASS, 4 PARTIAL, 0 FAIL, 0 BLOCKED, 0 NOT_VERIFIED** (original historical count: 28 PASS).

## 3. Final candidate verification (in place, before commit)

Run from `prototypes/frontend/` with the documented commands on Node 22.23.5 and npm 10.9.9.

| Gate | Result |
| --- | --- |
| `npm ci` from an empty `node_modules` | Exit 0 (4.4 s). Lockfile sha256 is `1c5a393d2e00b9b7eaf80664743d198b6c05a4e3a886269bb1653cfffe01c06c`, unchanged. |
| `npm run typecheck` | Exit 0 |
| `npm run build` | Exit 0. Gzipped: CSS 6.78 kB, React 64.83 kB, app 45.43 kB, charts 126.74 kB. Byte sizes are identical to the A01 build. |
| `npm test` (Vitest) | **116/116 passed**, 6 files. Matches the expected inventory. |
| `npm run test:e2e` (Playwright, Chromium) | **72/72 passed**. The 34 skipped are the opt-in screenshot and performance specs, which are not counted as functional tests. This includes 48 axe-core accessibility tests and the navigation test asserting no console errors. |
| Added functional tests | **None.** `scripts/targeted-a11y-check.cjs` is supplementary scripted evidence and is not part of either test inventory. |

The same gate is re-run on a clean clone of the commit before push, and that outcome is reported in the publication response.

## 4. Browser and accessibility verification

- **Rendering.** The production build was served by `vite preview` and rendered in Chromium. The navigation test reached all 16 sections with no console errors, and the targeted script recorded no console errors either. The four A01 sections render as prototypes; the 12 others show *Planned section — not implemented in A01*.
- **Targeted checks** (`scripts/targeted-a11y-check.cjs`, output in [A01_PUBLICATION_A11Y_CHECKS.json](A01_PUBLICATION_A11Y_CHECKS.json)):
  - Keyboard traversal starts at the *Skip to main content* link and passes 42, 60, 30 and 54 focus stops in Command, Assets, Organizations and Users and Roles respectively. Every stop has a visible focus indicator, no stop is on hidden content, and focus cycles without a trap.
  - Zoom reflow at 200% and 400% of a 1280×720 viewport (640×360 and 320×180 CSS px) causes no page-level horizontal overflow, the `h1` stays present, and the navigation drawer works by keyboard.
  - With WCAG 1.4.12 text-spacing overrides applied, no section overflows horizontally.
- **Limitations.**
  - Zoom was emulated through viewport size, not browser zoom.
  - No manual screen-reader, forced-colours or Windows high-contrast review.
  - No cognitive or independent UX review.
  - Automated tools cannot establish **WCAG 2.2 AA conformance**, and none is claimed (OD-07).

## 5. Security and licence review

- **Secrets.** Every candidate file was scanned for credentials, API keys, tokens, private keys and cloud or GitHub key formats. None was found; the matches were only the words "tokens", "secret" and "credential" used in UI text and documentation.
- **Personal information and host specifics.** No personal email address, account name, home directory or developer endpoint appears. The only network references are the dev and preview binding `127.0.0.1:5173/4173` and the CSP dev websocket. The only Registry name shown, "Registry (Compellio)", is the canonical provider name from ENGINEERING_ROADMAP.json and is always shown as *Unavailable*; no laboratory endpoint is referenced or accessed.
- **Screenshots.** All 25 PNGs were reviewed visually and contain synthetic data only:
  - principals use `syn-` names and `-SYN-` IDs, IP addresses come from the RFC 5737 documentation ranges (192.0.2.x), hostnames end in `.invalid`, and the fixture clock is fixed;
  - the MOCK MODE banner is visible in every screenshot;
  - no PNG carries any metadata chunk beyond image data.
- **Files excluded.** `node_modules/`, `dist/`, `test-results/` and `playwright-report/` are git-ignored and were not staged. No browser binaries, caches, generated binaries or temporary environments are included. The only binary files are the 25 authorized screenshots.
- **Dependencies.**
  - The lockfile resolves 190 packages, all from `registry.npmjs.org` and all with sha512 integrity.
  - `npm audit` and `npm audit --omit=dev` both report **0 vulnerabilities**. This covers only advisories known to the npm registry at run time for the locked versions. It is not proof of security and does not cover first-party code, the supply chain beyond the advisories, or runtime configuration.
  - Production licences: MIT (30), ISC (12), BSD-3-Clause (1), and MIT AND ISC AND BSD-3-Clause (1).
  - Dev-only licences: MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, 0BSD, BlueOak-1.0.0, ISC and MPL-2.0. The MPL-2.0 packages (axe-core, @axe-core/playwright, lightningcss) are used unmodified and are not shipped in the bundle.
  - No non-optional package has an unknown licence.

## 6. Mock-data and security-presentation boundaries (re-verified)

All of the following are covered by the passing Vitest and Playwright suites and were confirmed in the screenshots:

- MOCK MODE is always visible and cannot be dismissed.
- Every displayed record is synthetic.
- The 12 planned sections are labelled *Planned* and present no data or completion.
- No real backend connection is implied.
- The production adapter is an unconfigured placeholder: every read returns *unavailable* and every action returns *denied*, and no endpoint is configured.
- The Registry, chain, BCBCTI and Explorer always show *Unavailable*, with no transaction or commitment shown.
- INVALID never renders as VERIFIED, and unrecognised values render as *Unknown*.
- Missing and unavailable remain distinct.
- A model confidence of 97% is informational and does not override a deterministic INVALID.
- Permission controls are labelled *projection, not enforcement*.

No API routes, database schemas or authentication were implemented.

## 7. Design decisions

| ID | Disposition |
| --- | --- |
| SD-A01-01 | **Resolved by the developer** in favour of the canonical terminology: Command (DASH-01), Assets (DASH-13), Organizations (DASH-14), Users and Roles (DASH-15). |
| SD-A01-02 | **Resolved by the developer:** publish to the preferred branch `feature/veritrace-frontend`; the fallback `claude/nifty-keller-j6eil8` is used only if the environment refuses the preferred one. The actual outcome is reported in the publication response, and only one remote branch is created. |
| SD-A01-03 | **Resolved for prototype scope:** the locally built accessible components are accepted and shadcn/ui is not required. Cytoscape.js is deferred to the A02 provenance graph. The stack is **not** approved for production, and canonical architecture is unchanged. |
| OD-01 to OD-07 | **Open**, unchanged (see A01_RESULTS.json): ARCH-14 stack; outcome vocabulary and summary authority; IF-31 contract; runtime permission projection from M03; routing model; charts chunk lazy-loading; NFR-13 accessibility scope and the manual assistive-technology test plan. |

## 8. Remaining integration obligations

- [A01_INTEGRATION_HANDOFF.md](A01_INTEGRATION_HANDOFF.md) and IR-01 to IR-12 are preserved unchanged and remain **pending Codex review**. They are proposed requirements, not approved contracts.
- Before any production use, the prototype needs the approved IF-31 projections, runtime authorization decisions from M01, M02 and M03 (the frontend projection is not enforcement), real tenant isolation and session handling, and genuine Registry, chain, BCBCTI and Explorer integrations (with P02, P03 and P04 still open).
- The as-of and historical-time query (A01-08) and the remaining DASH-01 filters (A01-07) need those contracts. A manual accessibility pass is needed for A01-16, and an independent-host install for A01-24.
