# F03.01 engineering report — standard frontend qualification and MEC05 integration

**Package:** F03.01 · **Phase:** P33 (supporting P19–P21, P23) · **Date:** 2026-12-08
**Branch:** `feature/veritrace-f03-mec05-integration`, created from F03 `69f62c7`
**Backend under test:** MEC05 `ce489385` (`mec05.v1`)

## 1. Summary

- **Priority 1, the standard toolchain, is BLOCKED.** None of the standard commands could run in this session (§2). Every result below comes from the F03 session-substitute toolchain (DEV-F03-1). Those results do **not** establish standard build qualification.
- **Priority 2, the MEC05 integration, is implemented and laboratory-qualified.**
  - All 30 MEC05 routes are bound, with decoders that require `api_version` and the exact `schema` literal.
  - Merge effects C1–C8 are handled.
  - Digital Forensics is a nested Evidence Vault view under decision AD-F03-01.
  - Engine G provenance is in DASH-03 and custody is in DASH-04.
  - 12 new browser tests pass against the MEC05 laboratory with the TEST DOUBLE. The F03 live suite passes 38/38 when re-run against the same laboratory.
- **Section classifications were recalculated against the full canonical capability statements.**
  - DASH-04 moves from BACKEND_UNAVAILABLE to PARTIALLY_INTEGRATED.
  - DASH-03 and DASH-12 stay PARTIALLY_INTEGRATED. The F03 forecast of LIVE_LABORATORY for these two is **not** met.
  - Totals: 2 live (laboratory), 8 partially integrated, 6 backend unavailable, 0 live genuine.
- **P33 is not complete.** The 64-scenario denominator is kept: 21 PASS, 13 PARTIAL, 24 BLOCKED and 6 NOT_VERIFIED.

## 2. Priority 1 — standard toolchain (actual results)

Evidence for every step is in `evidence/standard-toolchain/`: the commands, their output, `EXIT` codes and the npm debug log.

| Standard step | Result | Cause |
|---|---|---|
| `npm ping` | EXIT 1 | `registry.npmjs.org`: DNS ENOTFOUND (`getent hosts` exit 2). |
| `npm ci` | EXIT 1 ("Exit handler never called") | 48 × ENOTFOUND fetching tarballs. The local npm cache is empty. No npm authentication is configured: no `.npmrc` or token. Network installs are disabled for this account. |
| `npm run typecheck` (full, TSX) | EXIT 1 | Type definitions for `vite/client` and `@types/react` are not installed. |
| `npm run build` (Vite) | EXIT 1 | Same cause: the build runs `tsc` first, and Vite is absent. |
| ESLint | NOT_RUN | `package.json` declares no ESLint and no configuration exists (BR-F0301-T1). `npx` would need the registry. |
| Vitest | EXIT 127 | `vitest` not found. |
| Playwright (standard config) | EXIT 1 | `@playwright/test` is not installed. |
| `npm audit` | EXIT 1 | The audit endpoint is unreachable. |
| Accessibility (axe, 318 reference executions) | NOT_RUN | `@axe-core/playwright` is not installable. |

**Not recovered:**

- the 172 component tests (5 jsdom files);
- the one unavailable unit test (`vi.resetModules`);
- the 318 axe checks.

No network or sandbox restriction was bypassed. In particular, npm was not forced through any other route. `tools/qualify-standard.mjs` runs the exact standard sequence on an authorized workstation (§1 of the handoff). Run here, it stopped at `npm ci`, as expected (`evidence/standard-toolchain/runner/`).

## 3. Priority 2 — what was built

| Area | Files | Behaviour |
|---|---|---|
| Contracts | `src/live/api/mec05.ts` | Decoders for examinations, runs, observations, findings, derived artifacts, timelines, the export and history; nodes, projections, edges, conflicts and consistency; custody actions, timeline and custody-check report. Each body must carry `api_version: "mec05.v1"`. Each document must carry its exact `schema` literal. Unknown fields are dropped. |
| Bindings | `src/live/api/endpoints.ts` | 52 routes: 22 MEC04.02 and 30 MEC05. Idempotency keys are kept per form instance. Transitions always send the displayed revision; custody proposals send the head. Projection budgets default to 6/500/50 and are clamped to 64/5,000/500. `custody_successor` can never be sent. Audit filters and the cursor are supported. |
| Client | `client.ts` | 422 is a separate `REJECTED` kind (C4). `getWithRaw` returns the export exactly as received, for download. |
| Display rules | `src/live/domain/mec05.ts` | Findings are never in the verified tone. COMPLETED or FAILED reads "pending independent review". Custody is fixed to UNSIGNED (PD-04), receipt UNKNOWN (PD-02) and INCONCLUSIVE at best. Kinds pass through unchanged. PARTIAL reads "not proof of absence", with a reason text for every truncation. 403 and 404 are shown identically (C8); separation-of-duties refusals keep the server's message. |
| DASH-02 (nested, AD-F03-01) | `sections/ForensicsLive.tsx` | Examination list and registration, with replay and key-conflict handling. Assignments (the last-examiner refusal is shown). Fixed-digest scope. Lifecycle with stale-revision handling and no automatic retry. Runs and reproduction with tool observations. Findings as assertions. Derived upload and download with checksum-agreement wording. Timeline preview (labelled computed) and publication. Export (states that it contains no original bytes) and history. "Examinations using this evidence" on evidence items. |
| DASH-03 | `sections/ProvenanceGraphLive.tsx` | Lookup, then a projection with direction, edge types and budgets. The A02 Cytoscape canvas (CSP-clean) is reused, plus a table alternative. Completeness and truncation, unavailable nodes, open decisions and the projection digest are shown verbatim. CONFLICTED edges are visible. Edge assertion with Engine G 422 reason and witness. Disputes; conflict review (raiser refusal shown); snapshot consistency. "Unavailable — no list route". The MEC04.02 integrity lineage stays as a second view. |
| DASH-04 | `sections/CustodyLive.tsx` | Open actions (labelled partial). Per-evidence timeline with head, holders, actions, conflicts and the server's assurance strings verbatim. Proposal with kind-specific checks and a current-holder precondition note. Approve or deny, record, decline and challenge. A local custody-check report inspector that rejects `verified: true` and VERIFIED. |
| DASH-12 | `sections/AuditLive.tsx` | Server filters (action prefix, outcome, resource) and `before_seq` cursor paging. Custody entries and committed denials are visible. |
| Shell | `LiveShell.tsx`, `core.tsx` | DASH-04 view registered. MEC05 views use the uniform-denial state. |

AD-F03-01 is applied as authorized. The sixteen canonical sections are unchanged. Examinations are reachable only under the Evidence Vault, never under DASH-05, and are never labelled as cases. An inventory test enforces both rules.

## 4. Priority 3 — security and truthfulness

- **Strict CSP.** No directive was changed. The 12 MEC05 browser tests, including the Cytoscape graph, recorded zero CSP violations.
- **F0301-FIND-01.** The reused A02 canvas sets `wheelSensitivity`, so Cytoscape prints one console *warning*. The live-suite helper exempts exactly that text. It is not an error or a CSP event, and it is recorded here.
- **Sessions, tenancy and permissions.** Tokens stay in memory only. Tenant caches are cleared on session change. The server remains authoritative for permissions. All F03 tests re-ran and passed against MEC05. A new cross-tenant test covers custody and provenance (lab-bravo session, lab-alpha evidence: "denied or not found").
- **No silent substitution.** A controlled 503 on custody and on provenance shows "No cached or substitute data is shown", with no table and no mock banner. No live module is reachable from the fixture bundle, and no fixture module from the live bundle.
- **Checksum agreement.** The derived-artifact download states that it is checksum agreement only and not authenticity.
- **BR-F03-04 (server path).** The defect was re-observed on MEC05 (`evidence/br-f03-04-observation.json`). It is **not** declared fixed: the console only drops the field. A backend correction was requested from Master Engineering (`F0301_BACKEND_REQUIREMENTS.md` §1).

## 5. Priority 4 — future integrations

- **F02 AI.** F02 publishes `veritrace.f02.ai_projection.v1` as a tested library contract only; its HTTP routes are not served.
  - `src/live/api/f02.ts` decodes the projection and applies the F02 runtime-class rules: banners verbatim, NO_MODEL_EXECUTED as an explicit state, no verified tone, no score derivation.
  - It is tested on 3 projections produced by F02's own code and fixtures (`__contract__/f02/`, with a manifest).
  - No route is bound. DASH-08 stays BACKEND_UNAVAILABLE.
- **SOC/CTI and Trust (Engine I).** Neither has a published or qualified interface. They keep explicit unavailable states. Nothing was fabricated.

## 6. Section inventory (recalculated)

| Section | Class | Change and reason |
|---|---|---|
| DASH-01 Command | PARTIAL | — |
| DASH-02 Evidence Vault (+ Digital Forensics, CAP-09-01/02 partial) | PARTIAL | Unchanged. Encryption at rest, retention and holds (PD-02) are absent. |
| DASH-03 Evidence Provenance | PARTIAL | CAP-10-01 connected. CAP-10-02 partial: no time scope or snapshot continuation (BR-F0301-01). |
| DASH-04 Chain of Custody | **PARTIAL** (was BACKEND_UNAVAILABLE) | Records UNSIGNED (PD-04); attestation BLOCKED (PD-02). |
| DASH-05 to 08 | BACKEND_UNAVAILABLE | DASH-08 decoder prepared but not bound. |
| DASH-09 Registry, DASH-10 Independent Verification | LIVE_LABORATORY | Re-run against MEC05: pass. |
| DASH-11 Reports | PARTIAL | — |
| DASH-12 Audit | PARTIAL | Server filters and cursor connected. Purpose and policy fields absent; CAP-11-01 partial. |
| DASH-13, 14 | BACKEND_UNAVAILABLE | — |
| DASH-15, 16 | PARTIAL | — |

## 7. Qualification results (session toolchain, laboratory, TEST DOUBLE)

| Suite | Result |
|---|---|
| Session build (esbuild and Tailwind) | 62 files, 0 warnings. Live initial JS 364,630 B (111,713 B gzip). Cytoscape lazy-loaded. |
| Separation check | 0 fixture modules reachable from live (53 source modules). |
| `tsc -p tsconfig.live-core.json` (strict, DOM-free live modules, including `mec05.ts` and `f02.ts`) | EXIT 0. TSX is not typechecked. |
| Unit, F03 live | **155/155** (75 F03 + 80 new: MEC05 decoders and negatives, display rules, route parity, F02). |
| Unit, A01–A04 DOM-free | 326 passed, 1 not runnable (`vi.resetModules`). |
| Live browser, F03 suite (MEC05 lab) | **38/38**. Navigation matrix, audit and user tests updated for MEC05 grants. |
| Live browser, MEC05 suite | **12/12**, plus 2 opt-in runs (screenshots and performance), both passed. |
| A01–A04 regression | **151/151** executed, 271 opt-in skips, 0 failed. |
| Performance (opt-in, 1 host, Chrome 158) | Examination detail 69 ms, custody timeline 80 ms, projection with graph 99 ms, audit filtered page 162 ms (medians of 7, including API). Sign-in 168 ms. Audit server-filter round trip 114 ms. |
| Screenshots | 9 PNG in `evidence/screenshots/`: desktop, plus mobile for the custody timeline and the graph. |
| Accessibility (targeted) | One h1, named controls, captioned tables, contrast at AA, reflow at 1440/834/390/320 px across the MEC05 views, WAI-ARIA tabs keyboard. axe and a manual audit are NOT_RUN. |

## 8. Required final results

```text
F0301_STATUS                        MEC05 INTEGRATED AND LAB-QUALIFIED (session toolchain); STANDARD QUALIFICATION BLOCKED; P33 NOT COMPLETE
BRANCH                              feature/veritrace-f03-mec05-integration (from F03 69f62c7)
BACKEND                             MEC05 ce489385 (mec05.v1), isolated lab, TEST DOUBLE, PostgreSQL 16.15
STANDARD_TOOLCHAIN                  BLOCKED — npm ci EXIT 1 (registry ENOTFOUND, no npm auth); tsc/vite/vitest/playwright/audit EXIT≠0; ESLint not configured; axe NOT_RUN
RECOVERED_TESTS                     0 of 172 component, 0 of 1 unit, 0 of 318 axe
SESSION_BUILD                       PASS (0 warnings) — not standard qualification
TYPESCRIPT                          PARTIAL — strict tsc PASS on DOM-free live modules; TSX NOT_VERIFIED
API_ROUTES_BOUND                    52/52 (22 MEC04.02 + 30 MEC05); 29/30 MEC05 exercised through the UI (custody.action bound only)
MERGE_EFFECTS_C1_C8                 8/8 done
DASHBOARD_CLASSIFICATION            LIVE_LAB 2 · PARTIAL 8 · BACKEND_UNAVAILABLE 6 · LIVE_GENUINE 0 · NOT_IMPLEMENTED 0
P33_SCENARIOS (64)                  PASS 21 · PARTIAL 13 · BLOCKED 24 · NOT_VERIFIED 6 (was 16/14/28/6)
UNIT                                481 passed, 1 not runnable
BROWSER                             live 50 passed (38 F03 + 12 MEC05), 3 opt-in skipped (run separately: 3 passed); regression 151/151
SECURITY                            CSP strict unchanged; 0 CSP violations; BR-F03-04 OPEN (coordinated, not fixed)
GENUINE_EXTERNAL_WRITES             0
SHARED_BACKEND_FILES_MODIFIED       0 (no backend or migration change)
```

## 9. Limitations

- All browser evidence comes from the isolated laboratory with the TEST DOUBLE, and the toolchain is the session substitute. Nothing here is genuine runtime evidence or standard build evidence.
- MEC05 was integrated alone. The integrated MEC05+F04 candidate that the master handoff sequences first is unpublished (see the handoff, §3).
- The laboratory runs PostgreSQL 16.15. F04-DEP-01 requires 16.16 or later for deployment.
- "Examinations using this evidence" checks at most 25 examinations in the browser (BR-F0301-03).
- Classifications are engineering judgements against the canonical capability statements. They are not formal acceptance.
