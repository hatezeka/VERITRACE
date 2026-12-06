# A02 publication record (CLAUDE.A02.PUBLICATION)

**Scope.** This publishes the A02 Digital Forensics frontend prototype as preliminary evidence, under the developer's authorization. It is not a production release. It does not formally complete P33, claim WCAG conformance, integrate any backend, Compellio Registry, chain or BCBCTI, or begin A03.

The engineering evidence is unchanged in [CLAUDE.A02_ENGINEERING_REPORT.md](CLAUDE.A02_ENGINEERING_REPORT.md), [A02_RESULTS.json](A02_RESULTS.json), [A02_PERFORMANCE_RESULTS.json](A02_PERFORMANCE_RESULTS.json) and [A02_INTEGRATION_HANDOFF.md](A02_INTEGRATION_HANDOFF.md). The A01 reports and screenshots in `../a01/` are unchanged.

## 1. Identity

| Item | Value |
| --- | --- |
| Repository | `hatezeka/VERITRACE`, private (confirmed through the GitHub API before commit) |
| Parent commit | `e86f6b9f84ecab3e628f55bb77a6f07e9dde7d5b`. Local HEAD and `origin/feature/veritrace-frontend` agreed after a fresh fetch. |
| Publication branch | `feature/veritrace-frontend` only, pushed without force |
| Published commit | The single commit that contains this file, with message `feat(frontend): implement A02 digital forensics and evidence provenance views`. A commit cannot record its own SHA, so the SHA and the local/remote check are reported in the publication response. |
| Remote heads before commit | `feature/veritrace-frontend` e86f6b9, `feature/veritrace-v0-foundation` 28968c9, `main` 28968c9, `research/veritrace-llm` be676d6, `research/veritrace-mathematics` abc5b7a, `research/veritrace-ml` 8002504, `research/veritrace-nlp` 0326e45. No B03 branch was visible on the remote. None of these branches is touched. |

## 2. File inventory (81 files)

**Modified existing files (16), all under `prototypes/frontend/`**

| File | Change | Authorized as |
| --- | --- | --- |
| `src/app/sections.ts` | Adds `stage`, `projectionCapabilities` for DASH-02 to 05 and `isDeveloped()`. Names and IDs are unchanged. | Navigation |
| `src/app/AppShell.tsx` | Routes the four sections; the Planned badge and footer count use `isDeveloped` | Routing |
| `src/app/Sidebar.tsx` | Planned label uses `isDeveloped`; footer reads "A01–A02" | Navigation |
| `src/app/SearchPalette.tsx` | Adds scope-aware evidence and incident results through the adapter | Integration |
| `src/app/MockBanner.tsx` | Names both fixture sets | Integration (mock boundary) |
| `src/components/ViewStates.tsx`, `src/domain/permissions.ts` | `READ_OPS` moved into `permissions.ts` and adds `verify`. The canonical matrix has **no** `verify` grant on any A01 projection capability, so A01 visibility is unchanged. | Shared component reuse |
| `src/sections/SimulatedActionDialog.tsx`, `src/data/adapters/types.ts` | Operation type adds `prepare` and `review`; the interface gains eight read methods | Shared component; adapter |
| `src/data/adapters/synthetic/syntheticAdapter.ts` | Uses `READ_OPS` and spreads `createForensicMethods` | Synthetic adapter extension |
| `src/data/adapters/production/unconfiguredProductionAdapter.ts` | All eight new methods return `unavailable` | Adapter |
| `src/data/adapters/synthetic/fixtures.ts` | INC-SYN-0005 `CONTAINED` → `INVESTIGATING` (`CONTAINED` is not an SM-09 state; SD-A02-02) | Synthetic fixture correction |
| `package.json`, `package-lock.json` | `cytoscape` 3.35.0 only | Compatible dependency |
| `src/app/app.test.tsx`, `e2e/navigation.spec.ts` | The two A01 assertion updates, covered in §3 | Regression expectations |

**New files (65)**

| Area | Count | Files |
| --- | --- | --- |
| Domain | 6 | `src/domain/forensics.ts`, `forensicViewModels.ts`, `provenanceGraph.ts`, `custody.ts`, plus 2 `.a02.test.ts` |
| Data | 3 | `src/data/adapters/synthetic/forensicFixtures.ts`, `syntheticForensics.ts`, `forensic.a02.test.ts` |
| Components | 4 | `src/components/forensic/Forensic.tsx`, `GraphCanvas.tsx`, `GraphLegend.tsx`, `graphStyle.ts` |
| Sections | 5 | four `src/sections/*Section.tsx` and `sections.a02.test.tsx` |
| Browser tests | 5 | `e2e/a02*.spec.ts` |
| Docs | 7 | this record plus the six A02 docs in `docs/cloud/package-a/a02/` |
| Screenshots | 35 | PNGs in `docs/cloud/package-a/a02/screenshots/` |

No path outside `prototypes/frontend/` and `docs/cloud/package-a/a02/` is changed. `node_modules/`, `dist/`, `test-results/` and `playwright-report/` are git-ignored and not staged. A stray `tsconfig.tsbuildinfo` from a local typecheck was deleted before staging.

## 3. Targeted regression review

- **`app.test.tsx`.** The assertion `getAllByText('Planned')).toHaveLength(12)` becomes `8`, with the test name updated. The checks of all 16 section IDs, their order and every name are unchanged. The change reflects only DASH-02 to 05 becoming developed.
- **`navigation.spec.ts`.** The developed set gains `DASH-02` to `DASH-05`. Every remaining check is unchanged: all 16 reachable, no console errors, Planned text on the other sections, and the h1 present. No behavioural or security assertion was removed.
- **Graph pointer test (`e2e/a02.spec.ts`, `clickGraphPoint`).**
  - Each attempt waits for fonts and re-reads the canvas box and the element's rendered position immediately before clicking.
  - An attempt counts as done once a detail panel is visible. The caller then asserts the **exact** `data-node` or `data-edge` ID, so a click on the wrong element still fails the test.
  - Retries are bounded: 1 s per attempt and 10 s overall.
  - A persistent defect (clicks never selecting) fails after 10 s.
  - The repeated-run evidence is 40/40 at `--repeat-each=10` with 6 workers, after the change. Before the change, one failure occurred in 20 runs.

## 4. Dependency review

- **Added:** `cytoscape@3.35.0`, exact pin.
  - Resolved from `https://registry.npmjs.org/cytoscape/-/cytoscape-3.35.0.tgz`.
  - Integrity `sha512-sMvBIXiGMnhkCaWz2R06FwF/27MNlS+Tqvi17foO9UhnUg3XGZccKjxsvEqQFAQYMSSZmN5SxYzUYlQ0DOJJ3g==`.
  - MIT licence, no runtime dependencies, bundled TypeScript types.
- **Lock-file delta against A01:** exactly two hunks, the root dependency entry and `node_modules/cytoscape`. Resolved packages go from 190 to 191; all come from `registry.npmjs.org` and all carry sha512 integrity.
- **Lock-file hashes:** A01 `1c5a393d…c01c06c`; A02 `1a2ecae7a4ee30e1f984e6c12eb82570cb6826a029f5c5783e3744dd1de841a1`. A clean `npm ci` left the A02 hash unchanged, so the only lock change comes from A02.
- **Audit and licences:**
  - `npm audit` reports 0 advisories both for all dependencies and with `--omit=dev`. That covers only advisories known to the npm registry at run time; it is not proof of security.
  - Production licences across 45 packages: MIT 31, ISC 12, BSD-3-Clause 1, and MIT AND ISC AND BSD-3-Clause 1.
- **Lazy loading:** Cytoscape and `GraphCanvas` are separate chunks (139.4 kB and 3.2 kB gzip), loaded through `React.lazy` only when a projection opens.
- **Known cost:** initial JS grew from 237.4 to 284.3 kB gzip because the A02 sections are in the main chunk (OD-A02-09). This is preserved as reported and was not optimized during publication.

## 5. Security and mock-boundary review

- **Secrets.** All 46 text candidates, including this record, were scanned for:
  - AWS, GitHub, Slack and OpenAI-style keys;
  - private-key blocks;
  - JWTs;
  - literal password and API-key assignments.

  Nothing was found.
- **Personal and host data.** No email address, account name or home path (`/home/`, `/root/`, Windows user paths) appears. The only hosts are `127.0.0.1` dev and preview bindings, `localhost` in measurement notes, and package-registry URLs in the lock file. IP addresses are limited to RFC 5737 documentation ranges.
- **Screenshots.** All 35 PNGs contain only `IHDR`, `IDAT` and `IEND` chunks, with no metadata. A contact sheet of all 35 was reviewed:
  - every image shows the MOCK MODE banner, in amber for both dark and light themes;
  - only synthetic `-SYN-` identifiers and `syn.` principals appear;
  - the visible `<img src=x onerror=…>` title is the deliberate untrusted-text fixture, rendered as text.
- **Boundaries.** These are verified by the passing suites and reconfirmed here:
  - MOCK MODE is always visible.
  - Every fixture outcome is labelled `FIXTURE_DECLARED`.
  - The browser SHA-256 is labelled `BROWSER_RECOMPUTED` and kept separate from any external verification.
  - Signer trust is never VALID. External commitments are UNAVAILABLE or MISSING. No Compellio, Anvil or BCBCTI result is simulated.
  - Graph edges carry their support status only; the detail panel states that drawing a relationship does not verify it.
  - Truncated projections (1,600 nodes supplied, 1,200 drawn) are labelled PARTIAL.
  - Missing, malformed, foreign and unauthorized IDs share one denied state.
  - Simulated actions record a SIM-REQ only and cannot change fixture state; the adapter test asserts fixture immutability.
  - Permission projection uses the canonical matrix only and is not enforcement.

## 6. Final candidate verification (in place, before commit)

These ran in `prototypes/frontend/` on the candidate working tree, after the last source change. Since then only documentation changed.

| Gate | Result |
| --- | --- |
| `npm ci` | Exit 0; lock file unchanged |
| `npm run typecheck` | Exit 0 |
| `npm run build` | Exit 0 |
| A01 Vitest (6 files) | 116/116 |
| A02 Vitest (4 files) | 96/96 |
| A01 Playwright | 72 passed; 34 opt-in skipped (screenshot and perf capture specs, not functional) |
| A02 Playwright (`a02`, `a02-a11y`, `a02-responsive`) | 110/110 |
| Functional total | **394** |
| Optional, run separately | 35 A02 screenshot captures; 1 A02 performance run |

The same gate is re-run on a fresh clone of the exact candidate commit before push. Its outcome is reported in the publication response and is not pre-recorded here.

## 7. Graph rendering limits

- **Render bound:** 1,200 nodes; nodes beyond it are not drawn and the projection is labelled PARTIAL with the reason.
- **Traversal budget:** default depth 8 and 400 nodes.
- **Other bounds:** paths at most 20, search results at most 20, relationship table paged at 50, node list capped at 200.
- **Tested sizes:** 25, 100, 500, 1,000 and 1,600 synthetic nodes on one headless Chromium host. At 1,000 nodes the median render is 535 ms, highlight 98 ms, filter 72 ms, and pan/zoom frames 20.1 ms (p95 37.8 ms).
- **Not extrapolated** to production graph sizes or to real Engine G output.

## 8. Accessibility limitations

Automated checks pass:
- axe with the WCAG 2.2 AA tag set, on 11 A02 pages, in dark and light themes, at three viewports;
- jsdom axe;
- keyboard-only flows;
- graph keyboard pan and zoom;
- 320 px reflow;
- reduced motion, with a positive control.

Not performed: screen reader (NVDA, JAWS, VoiceOver), forced colours, magnification, or any manual walkthrough by a person. No WCAG conformance is claimed. The graph canvas is `role=img`; its equivalent is the accessible table.

## 9. Acceptance status (unchanged by publication)

**A02: 32 PASS, 3 PARTIAL, 0 FAIL, 0 BLOCKED, 0 NOT_VERIFIED.**
- A02-09 is PARTIAL: graph semantics depend on unresolved upstream decisions (ACTIVITY node, SD-C02-3; OD-G-1; OD-G-2).
- A02-24 is PARTIAL: no manual screen-reader validation.
- A02-31 is PARTIAL: no reproduction on another machine. The clean clone runs on the same host.

**A01: 24 PASS, 4 PARTIAL (A01-07, A01-08, A01-16, A01-24), unchanged.**

## 10. Open integration obligations

- **Proposed requirements:** IR-13 to IR-24 are proposals awaiting Codex review. IR-01 to IR-12 also remain pending.
- **IF-31:** remains unresolved and unapproved, and the canonical interface register is unchanged.
- **Decisions and disagreements:** OD-A02-01 to OD-A02-10 and SD-A02-01 to SD-A02-05 are preserved in `A02_RESULTS.json`.
- **Package C:** OD-G-1, OD-G-2, OD-G-6, OD-MERKLE-1, SD-C02-1 and SD-C02-3 remain open upstream.
- **Server-side graph bounds:** resource-bounded graph projections (IR-16, IR-17, IR-23) need server-side budgets and truncation reasons.
- **Before any production use:**
  - approved IF-08, 12, 13, 19, 20, 28 and 31 projections;
  - runtime authorization from M01 to M03;
  - real tenant isolation;
  - genuine Registry, chain and BCBCTI integrations, with P02 to P04 still open.
