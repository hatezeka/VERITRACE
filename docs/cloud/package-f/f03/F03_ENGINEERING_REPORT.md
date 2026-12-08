# F03 engineering report — Professional React frontend and product integration

**Package:** F03 · **Phase:** P33 Frontend (supporting P13, P18–P24, P34, P35) · **Date:** 2026-12-08 · **Branch:** `feature/veritrace-f03-product-frontend` (local, not pushed) · **Baseline:** MEC04.02

## 1. Summary

F03 delivers the VERITRACE live product console: a React/TypeScript application that reuses the A01–A04 design system and connects to all 22 routes of the MEC04.02 product API, with runtime-validated contracts, in-memory sessions, server-derived navigation and tenant-scoped caching. The A01–A04 prototype remains available as a separate controlled-fixture console that the live bundle cannot load.

It was qualified against the isolated laboratory with the labelled TEST DOUBLE upstream:

- 37/37 live browser tests passed.
- 75/75 new unit tests passed.
- The A01–A04 regression passed: 151/151 executed browser checks and 326/327 DOM-free unit tests. The remaining test cannot run on the session toolchain.

Integration status of the 16 canonical sections, judged against their full canonical capabilities: **2 live (laboratory), 7 partially integrated, 7 backend unavailable, 0 live genuine, 0 not implemented.** MEC05 was not published, so forensics, provenance-graph and custody remain without a backend. **P33 is not complete.**

## 2. Baseline and isolation

| Item | Verified value |
|---|---|
| Product baseline | `claude/hopeful-ramanujan-wxxgeb` @ `b70c1af0ba56bfada13df6faade7bfa9e3a850ef`; `product/` tree `dfb7b9c4973a6e4ac2344c5374614d3c76848a21` (matches the directive). The commit's root tree is `8c460fa…`; the expected value is the `product/` subtree. |
| Frontend reference | `feature/veritrace-frontend` @ `25e2f4cb1f4e4f5a7f584fdad79c97e4aef4a8e4` (A04 head); `prototypes/frontend` tree `f9b23a5f6677381ee879ae29f6a327fe0208d1f0`, 362 files. |
| MEC05 | **Not published**: no remote branch `feature/veritrace-mec05-forensics-provenance-custody` (`git ls-remote`, 2026-12-08 00:15 UTC). No MEC05 endpoint is used or invented. |
| F03 branch | `feature/veritrace-f03-product-frontend`, created locally from `b70c1af`. No commit, push, merge or PR was made. |
| Writable paths | `product/frontend/**` (new), `docs/cloud/package-f/f03/**` (new). `git diff` against the baseline is empty: no tracked file changed. |
| Protected branches | `main`, `feature/veritrace-v0-foundation`, the MEC04.02 branch and all other agents' branches were read only. |

## 3. What was built

### 3.1 Live console (`product/frontend/src/live/`, 35 files: 26 source, 8 unit-test files, 1 redacted contract-sample file)

- **`api/`**: a dependency-free typed decoder (`decode.ts`) and declared contracts for every response (`schemas.ts`). Bindings for all 22 routes live in `endpoints.ts`. The client (`client.ts`) enforces these rules:
  - The token is kept in memory and sent only in the `Authorization` header (`credentials: omit`, `no-referrer`, `redirect: error`).
  - Idempotent GETs are retried at most twice; POSTs are never retried, and a transport failure becomes `OUTCOME_UNKNOWN`.
  - Every request carries an `AbortSignal`, and errors are typed by status.
  - Evidence uploads go through XHR to report progress.
- **`session.ts`**: login, logout with server-side revocation, an expiry timer and expiry on any 401. The session epoch keys the cache, so a late response from a previous session is dropped, and the shell remounts on every session change.
- **`domain/`**: `assurance.ts` places every displayed claim in exactly one class: genuine, simulated, legacy-scope, invalid, inconclusive, missing mandatory evidence, pending or local-only. Server fields that contradict each other produce INCONCLUSIVE with the contradiction shown. Unknown codes are never success. Laboratory status codes map to display meaning in `vocabulary.ts`, and `inventory.ts` holds the DASH inventory that drives both the UI and the records. `lineage.ts` builds lineage only from stored identifiers; `lists.ts` filters and paginates within bounds.
- **`sections/`**: Command, Evidence Vault, Provenance (integrity lineage), Registry, Independent Verification, Reports, Audit, Users and Roles, and System Health. A section without a backend displays no data, names the dependency, and links to the fixture console in a new tab. A section the role cannot read shows a denial and makes no request.
- **Assurance presentation:** separate per-dimension assurance; the original INVALID observation shown beside linked requalification records; TEST DOUBLE notices on every page with simulated results; verifier runs labelled as producer-hosted diagnostics with every check listed. Status is always shown as text plus an icon, never colour alone.

### 3.2 Reuse of A01–A04

All 362 reference files were brought over. 357 are byte-identical; the 5 modified files are listed with reasons in `F03_REGRESSION_RESULTS.json`, and `tsconfig.json` and `README.md` were extended. The live console reuses the reference UI kit (DataTable, Card, Alert, Dialog, Tabs, Pagination, FilterBar, FormField, States, TonePill, KeyValue) and its design tokens; no reference component was recreated. `fixture.html` keeps the full A01–A04 console, including the A04 browser verifier, and the live bundle cannot reach it. A walk of the esbuild metafile from `live.js` found 45 source modules and 0 fixture or synthetic modules.

### 3.3 Findings fixed

- **F03-FIND-01:** under the *product* CSP (`style-src 'self'`), the A02 Cytoscape graph's injected `<style>` was blocked. This failed 6 reference checks that had only ever run with `'unsafe-inline'`. The fix ships the rule in `styles.css` and adds an inert marker element; no assertion was weakened.
- **F03-FIND-04:** keyboard navigation did not move focus to the heading of lazy-loaded sections. The fix is a bounded wait in `LiveShell`.

## 4. Toolchain substitution (DEV-F03-1) — read before relying on results

The session had **no npm registry access**: `npm view` failed, and network installs are disabled for the account. Vite, Vitest, jsdom, @testing-library, @types/react, lucide-react, recharts, ESLint and @axe-core/playwright were not on the host. The canonical source and `package.json`/`package-lock.json` were kept intact: dependencies are unchanged and the lockfile is untouched. Qualification used `product/frontend/tools/session/`:

| Canonical | Session substitute | Effect |
|---|---|---|
| `vite build` | `build.mjs`: esbuild 0.28.2 + Tailwind 4.3.3 `compile()` + React 19.2.8 (host). The lock pins React 19.3.1. | Bundle sizes and minor React version differ from a canonical build. |
| lucide-react 1.88.0 | `react-icons/lu` 5.7.0 (same Lucide artwork); 11 names follow upstream renames. | Visual only. |
| recharts 3.11.3 | Minimal SVG shim for the fixture console's single `TrendChart`. | Fixture console chart only; the live console uses no chart. |
| Vitest + jsdom | `build-unit.mjs` + `shims/vitest.mjs` on the Playwright 1.63 runner, DOM-free tests only. | 5 reference DOM test files not run; one test needing `vi.resetModules` is refused. |
| `tsc` over the full project | `tsc -p tsconfig.live-core.json` (strict) over the DOM-free live modules. | TSX was not typechecked (no `@types/react`). |
| ESLint | None. | LINT not run. |
| Playwright Chromium | Host Google Chrome 158 via `executablePath`. | — |
| `vite preview` + proxy | `tools/preview-server.mjs`: product security headers and loopback-only proxy. | — |

## 5. Commands and results

All runs happened on 2026-12-08 against the final source. Corrective iterations are recorded in the JSON records.

| Command (from `product/frontend`) | Result | Exit |
|---|---|---|
| `product/scripts/lab-up.sh fresh --double` | Migrations 1–5 current; readiness `UP_TEST_DOUBLE`, chain trust `PINNED`, genesis `MATCHES_PIN` | 0 |
| `python3 scripts/e2e_workflow.py … --registry-control …` (backend, TEST DOUBLE) | 42 steps, 0 failures | 0 |
| `node tools/session/setup.mjs` | 13 host packages linked, 87/87 icons mapped, 4 labelled shims | 0 |
| `node tools/session/build.mjs` | 57 files; live initial JS 345,178 B (105,193 B gzip); 0 warnings | 0 |
| `node tools/session/check-separation.mjs` | 0 fixture modules reachable from the live bundle | 0 |
| `node_modules/.bin/tsc -p tsconfig.live-core.json` | No errors (strict, `noUnusedLocals`) | 0 |
| Unit (`build-unit.mjs` + `playwright.unit.config.mjs`) | F03 live: **75/75**. A01–A04 DOM-free: **326 passed, 1 not runnable** (`vi.resetModules`) | 1 (the not-runnable test) |
| Live browser (`playwright.live.config.mjs`) | **37 passed**, 1 skipped (opt-in perf) | 0 |
| A01–A04 regression (`playwright.regression.config.mjs`) | **151 passed, 0 failed**, 271 skipped (opt-in screenshot/perf) | 0 |
| Performance (`MEASURE_PERF=1 … live-perf.spec.ts`) | 1 passed; see §7 | 0 |

**Historical reconciliation.** The historical record shows 499 Vitest tests and 461 Playwright passes plus 279 skips. The 740 browser executions break down as the 422 run here plus 318 axe executions that need `@axe-core/playwright`, counted statically. The 151 executions that ran match the historical non-axe passing set, and the 271 skips are the reference's own opt-in specs. Of the 499 Vitest tests, 327 are in DOM-free files run here (326 pass, 1 not runnable); the remaining 172 are in 5 DOM files, NOT_RUN.

## 6. Security, accessibility, responsiveness

See `F03_FRONTEND_SECURITY_RESULTS.json` (13 controls: 11 PASS, 1 PARTIAL, 1 N/A; findings 01–04) and `F03_ACCESSIBILITY_RESULTS.json`. The browser tests verified:

- **Security:** no XSS through evidence metadata; downloads only after an in-browser SHA-256 check, never rendered; no token in URL, storage, cookies or DOM; server-side revocation on logout; cross-tenant identifiers not visible and the cache cleared; malformed responses rejected without partial rendering; bounded GET retry and no POST retry; zero CSP violations.
- **Accessibility:** keyboard operation, dialog focus management, semantics and computed text contrast at AA.
- **Responsiveness:** reflow at 1440, 834, 390 and 320 px.

Dependency security is **NOT_VERIFIED**: `npm audit` could not run. A manual advisory spot-check found no advisory affecting vite 8.4.1, and the React 19 advisories concern `react-server-dom-*`, which is unused. Accessibility checks are automated and targeted only; axe and manual review are outstanding.

## 7. Performance (laboratory)

The figures come from 1 host (2 vCPU Xeon @ 2.1 GHz, 7.8 GiB) running Chrome 158 at 1440×900, with 7 samples per metric (5 for sign-in). They are not production guarantees, and no target was set.

| Metric | Median | Note |
|---|---|---|
| Sign-in page interactive | 123.5 ms | 390 KB transferred, cold |
| Sign-in → Command rendered | 1,015 ms | Includes 3 API reads |
| Route transition (revisit) | 16–34 ms; System Health 92 ms | The first visit is ≈0.8 s: lazy chunk plus API |
| 100-item evidence window, route render / text filter | 35.7 / 33.7 ms | Controlled contract-valid workload; ≤50 rows in the DOM |
| 200-entry audit window, route render / text filter | 37.7 / 18.9 ms | Same |
| JS heap after the tour | 5.78 MiB, 2,030 DOM nodes | — |

Custody timeline and security-event filtering were not measured because no backend exists. Virtualization is unnecessary while the server windows stay at 100–200 items.

## 8. Required final results

```text
F03_STATUS                          IMPLEMENTED_AND_LAB_QUALIFIED — PARTIAL INTEGRATION; P33 NOT COMPLETE
ACTIVE_BRANCH                       feature/veritrace-f03-product-frontend (local only)
BASELINE_COMMIT                     b70c1af0ba56bfada13df6faade7bfa9e3a850ef (MEC04.02, claude/hopeful-ramanujan-wxxgeb)
BASELINE_PRODUCT_TREE               dfb7b9c4973a6e4ac2344c5374614d3c76848a21 (verified)
A01_A04_SOURCE_REUSE                362 files from 25e2f4cb (tree f9b23a5f); 357 unchanged, 5 modified with reasons; UI kit reused by live console
ACTUAL_NEW_IMPLEMENTATION           35 files in src/live (26 source incl. 11 section views, 8 unit-test files, 1 contract sample), 3 e2e files, 2 configs, preview server, session toolchain, records generator
FRONTEND_BUILD_STATUS               SESSION BUILD PASS (esbuild+Tailwind, 0 warnings); CANONICAL VITE BUILD NOT_VERIFIED
TYPESCRIPT_STATUS                   PARTIAL — strict tsc PASS on DOM-free live modules; TSX NOT_VERIFIED (@types/react unavailable)
LINT_STATUS                         NOT_RUN (ESLint unavailable)
CANONICAL_DASHBOARD_SECTION_COUNT   16
LIVE_GENUINE_SECTION_COUNT          0
LIVE_LABORATORY_SECTION_COUNT       2 (DASH-09, DASH-10)
PARTIAL_SECTION_COUNT               7 (DASH-01, 02, 03, 11, 12, 15, 16)
FIXTURE_SECTION_COUNT               0 as primary classification (all 16 also have A01–A04 controlled-fixture reference views in fixture.html)
BACKEND_UNAVAILABLE_SECTION_COUNT   7 (DASH-04, 05, 06, 07, 08, 13, 14)
NOT_IMPLEMENTED_SECTION_COUNT       0
ACTUAL_API_INTEGRATION_COUNT        22/22 MEC04.02 /api/v1 routes (0 unbound; checked against api.py by test)
AUTHENTICATION_STATUS               PASS (lab) — login, logout+server revocation, expiry timer, 401/revoked handling; memory-only token
AUTHORIZATION_STATUS                PASS (lab) — server-issued operations drive nav (6 roles verified); no request on unauthorized nav; server authoritative
TENANT_ISOLATION_STATUS             PASS (lab, DASH-02 exercised) — cross-tenant id not visible; epoch-scoped cache cleared; other sections rely on server RLS (NOT_VERIFIED in browser)
EVIDENCE_VAULT_UI_STATUS            PARTIALLY_INTEGRATED — list/filter/detail/digests/submit+progress/replay/conflict/audited download live; encryption-at-rest, retention/holds unavailable
CRYPTOGRAPHIC_VERIFICATION_UI_STATUS LIVE_LABORATORY — separate dimensions; genuine/simulated/legacy/invalid/inconclusive/missing kept distinct; TEST DOUBLE never shown as genuine
REGISTRY_REQUALIFICATION_UI_STATUS  LIVE_LABORATORY — original INVALID retained; requalification shown as separate linked record (browser + API verified); reuses MEC04.02 mechanism
DIGITAL_FORENSICS_UI_STATUS         BACKEND_UNAVAILABLE (MEC05 unpublished); A02 reference view preserved
PROVENANCE_GRAPH_UI_STATUS          PARTIAL — integrity lineage from stored identifiers only; Engine G graph BACKEND_UNAVAILABLE
CHAIN_OF_CUSTODY_UI_STATUS          BACKEND_UNAVAILABLE (MEC05 unpublished; unsigned/INCONCLUSIVE/PD-02 constraints recorded for integration)
SOC_SIEM_UI_STATUS                  BACKEND_UNAVAILABLE — A03 controlled-fixture reference only
CTI_UI_STATUS                       BACKEND_UNAVAILABLE — A03 controlled-fixture reference only
AI_UI_STATUS                        BACKEND_UNAVAILABLE — A03 controlled-fixture reference only
TRUST_INTELLIGENCE_UI_STATUS        BACKEND_UNAVAILABLE — no Engine I projection; no aggregate score shown
BROWSER_VERIFIER_COMPATIBILITY      INCOMPATIBLE_FORMAT — A04 verifier (JSON prototype model) refuses lab v0 ZIP packages (never VALID); browser-vs-CLI differential NOT_VERIFIED (BR-F03-14)
ACCESSIBILITY_STATUS                PARTIAL — targeted automated checks PASS; axe (318 ref executions) and manual audit NOT_RUN
FRONTEND_SECURITY_STATUS            PASS on 11/13 controls, 1 PARTIAL (server path in verify response, mitigated), 1 N/A; F04 review outstanding
DEPENDENCY_SECURITY_STATUS          NOT_VERIFIED — npm audit unavailable; manual spot review: no advisory found for vite 8.4.1 / react 19.3.1 client use
RESPONSIVE_LAYOUT_STATUS            PASS (lab) — no horizontal overflow at 1440/834/390/320 px; mobile navigation dialog
ORIGINAL_FRONTEND_REGRESSION        PASS on runnable subset — e2e 151/151 executed (271 opt-in skips), unit 326/327 (1 not runnable); 318 axe + 5 DOM unit files NOT_RUN
NEW_TEST_COUNT                      113 unique (75 unit, 37 live browser, 1 performance)
ACTUAL_UNIT_TEST_RESULTS            402 executions: 401 passed, 1 not runnable in session (reference, vi.resetModules)
ACTUAL_BROWSER_TEST_RESULTS         live 37 passed + 1 opt-in skip; reference 151 passed + 271 opt-in skips; 0 failed
EXPECTED_SKIP_INVENTORY             271 reference opt-in (CAPTURE_SCREENSHOTS/MEASURE_PERF); 1 live perf (MEASURE_PERF, run separately); requalification test self-skips only if no unrequalified INVALID intent exists (did not skip)
PERFORMANCE_RESULTS                 F03_PERFORMANCE_RESULTS.json — sign-in page 123.5 ms; revisits 16–92 ms; 100/200-row windows ≤38 ms; heap 5.8 MiB; live initial JS 105 KB gzip
P33_ACCEPTANCE_STATUS               NOT_PASSED
F03_ACCEPTANCE_COUNTS               64 P33 scenarios: PASS 16, PARTIAL 14, BLOCKED 28, NOT_VERIFIED 6, FAIL 0; F03 criteria: PASS 12, PARTIAL 1, BLOCKED 2, NOT_VERIFIED 2
MEC05_INTEGRATION_STATUS            NOT_INTEGRATED — MEC05 not published; contracts required (BR-F03-03)
REMAINING_BACKEND_REQUIREMENTS      14 (BR-F03-01…14); blocking: 02, 03, 05, 06, 08, 11, 12, 13
REMAINING_SECURITY_BLOCKERS         F04 review and dependency qualification; npm audit; BR-F03-04 (server path in verify response)
REMAINING_POLICY_BLOCKERS           PD-02 (retention, holds, custody attestation), PD-04 (key custody), P25 (incident linkage), genuine-write authorization (none granted)
DEMONSTRATION_READINESS             READY for steps 1–3, 6b; LABORATORY-ONLY for 4–6; PARTIAL for 8; NOT READY for 7, 9–12 (F03_DEMONSTRATION_READINESS.md)
GENUINE_EXTERNAL_WRITE_COUNT        0
PROTECTED_BRANCH_PRESERVATION       PRESERVED — no commit/push; protected branches read only
OTHER_AGENT_WORK_PRESERVATION       PRESERVED — no other branch or workspace modified; backend unchanged (git diff empty)
GIT_DIFF_SUMMARY                    0 tracked files modified; untracked: product/frontend/ (415 files excl. ignored), docs/cloud/package-f/f03/ (records, evidence, generator)
MASTER_ENGINEERING_HANDOFF_STATUS   COMPLETE — F03_MASTER_ENGINEERING_HANDOFF.md (steps, contracts relied on, BR patch, per-agent handoffs)
PUBLICATION_READINESS               READY FOR REVIEW, NOT FOR MERGE — canonical npm ci/build/tsc/Vitest must be run first
NEXT_REQUIRED_ACTION                Authorize commit/push of the F03 branch; then Master Engineering runs the canonical toolchain (handoff step 2) and applies BR-F03-02
```

## 9. Limitations

- All browser results come from the isolated laboratory with the TEST DOUBLE. None is genuine runtime evidence, and the genuine MEC04.02 evidence held by Codex Local was not available.
- Only the controlled-response tests (named "controlled") replace a single API response in the browser, to exercise error paths. They touch no Registry or chain state.
- The session substitutes in §4 limit what is verified; the canonical toolchain must be run before merge.
- Section classifications are engineering judgements against canonical capability lists. They are evidence-backed, but they are not formal phase acceptance.

## 10. Records

`F03_REQUIREMENT_TRACEABILITY.json`, `F03_ACCEPTANCE_MATRIX.json`, `F03_DASHBOARD_INVENTORY.json`, `F03_API_INTEGRATION_MATRIX.json`, `F03_FRONTEND_SECURITY_RESULTS.json`, `F03_ACCESSIBILITY_RESULTS.json`, `F03_BROWSER_TEST_RESULTS.json`, `F03_PERFORMANCE_RESULTS.json`, `F03_REGRESSION_RESULTS.json`, `F03_BACKEND_REQUIREMENTS.md`, `F03_DEMONSTRATION_READINESS.md`, `F03_MASTER_ENGINEERING_HANDOFF.md`, `evidence/` (raw test reports, inventory export, bundle sizes, 12 screenshots, backend e2e log) and `SHA256SUMS`. The JSON records are regenerated by `tools/generate_f03_records.py`.

## 11. Publication addendum (2026-12-08, F02/F03.PARALLEL.PUBLICATION)

Sections 1–10 are the original F03 record and are kept as written, including their historical statements (for example "MEC05 was not published", which was true at 00:15 UTC). This addendum records what changed for publication.

**Changes made for publication** (directive requirements; no functionality rebuilt):

1. **Checksum agreement vs authenticity.** The evidence and package download messages now say that a browser SHA-256 match is *checksum agreement only*. Both values come from the same server, so the match does not establish authenticity; that requires the independent verifier with an independently obtained trust configuration. Two live tests assert this wording.
2. **Fixture separation.**
   - A new live test opens `/fixture.html` and asserts the "MOCK MODE — synthetic data only … Not connected" banner, the synthetic title, the banner on four sections, and zero product API requests. It then asserts that the live console at `/` shows no mock banner.
   - The backend-unavailable test now also asserts that no table and no mock banner appear, so no synthetic data is shown when live endpoints fail.
3. **MEC05.** Published at `ce489385145c542d5632a876d0c9be9d9988379d` after F03 implementation. Its contracts were read, and `F03_MEC05_INTEGRATION_REQUIREMENTS.md` was added (30 routes, merge effects C1–C8, display rules, placement decision AD-F03-01, contract tests). **Not integrated**: no MEC05 route is called and no classification changed.
4. **BR-F03-04** (server path exposure) confirmed unchanged in MEC05 at `veritrace_verify/core.py:604` and recorded as an open backend correction obligation.
5. `tools/session/bundle-size.mjs` replaces an inline measurement command.

**Publication qualification**, on the exact candidate, after a fresh isolated laboratory (`lab-up.sh fresh --double`):

| Check | Result | Exit |
|---|---|---|
| Archive `VERITRACE-F03-uncommitted-worktree.tar.gz` | SHA-256 `ecd688228285f0293533675b1c9456d112959f6a904473d338c4287dd83e63db`; all 452 entries byte-identical to the pre-publication tree | — |
| Pre-publication `SHA256SUMS` (451 entries) | verified | 0 |
| Backend e2e workflow (TEST DOUBLE) | 42 steps, 0 failures | 0 |
| Session build / separation check | 57 files, 0 warnings / 0 fixture modules reachable from live | 0 / 0 |
| `tsc -p tsconfig.live-core.json` (strict, DOM-free live modules) | no errors | 0 |
| Unit: F03 live / A01–A04 DOM-free | 75/75 / 326 passed + 1 not runnable (`vi.resetModules`) | 1 (that test) |
| Live browser suite | **38 passed**, 1 skipped (opt-in perf) | 0 |
| A01–A04 regression | 151 passed, 0 failed, 271 opt-in skips | 0 |
| Performance (opt-in) | 1 passed. Sign-in page median 189.1 ms (123.5 ms in the earlier run: laboratory variance, same host); revisits 22–108 ms; full-window render 45.2/54.2 ms; heap 5.75 MiB | 0 |

**Standard-tool limitations — none of these was executed; substitute-tool results are not standard-build qualification:**

| Standard tool | Status | What was run instead (not equivalent) |
|---|---|---|
| Vite build (`npm run build`) | **NOT EXECUTED** | esbuild 0.28.2 + Tailwind 4.3.3 session build |
| Full TypeScript check (`npm run typecheck`, incl. TSX) | **NOT EXECUTED** | strict `tsc` over DOM-free live modules only |
| ESLint | **NOT EXECUTED** | — |
| `npm audit` | **NOT EXECUTED** | manual advisory spot-check of vite and react |
| Accessibility checks (axe, 4 reference specs = 318 executions) | **NOT EXECUTED** | targeted Playwright checks (keyboard, semantics, computed contrast, reflow) |
| Historical component tests (5 jsdom files, 172 of 499 Vitest tests) | **NOT EXECUTED** | — |
| Historical browser tests | 151 executed; 318 axe NOT EXECUTED; 271 opt-in skips | — |
| One historical DOM-free unit test (`vi.resetModules`) | **NOT EXECUTED** (refused by adapter) | — |

The strict-CSP correction (F03-FIND-01) is preserved. No CSP directive was relaxed: the live and fixture consoles both run under `script-src 'self'; style-src 'self'`. The reference prototype's own development `<meta>` policy in `fixture.html` (which includes `style-src 'unsafe-inline'`) is unchanged from A01–A04, and only the Vite dev server needs it. When served, the product/preview header policy also applies, and browsers enforce both policies, so the effective style policy remains `'self'`; the 151-check regression ran that way. The live `index.html` carries no relaxed policy. The session build emits no `<meta>` CSP for either entry.
