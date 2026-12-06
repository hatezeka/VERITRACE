# A03 publication record (CLAUDE.A03.PUBLICATION)

This record is part of the candidate commit itself. It therefore contains **pre-commit** verification only. The clean-checkout regression gate runs against the committed SHA after this file exists. Its results are reported in the returned publication report, not here. Nothing in this file claims that the clean-commit gate has passed.

## 1. Baseline identity

| Item | Value |
| --- | --- |
| Repository | `hatezeka/VERITRACE` (private) |
| Branch | `feature/veritrace-frontend` |
| Expected parent | `864a1881dd25aa45545fc39a8d8ff329ea1a5cdd` (A02 publication) |
| Local HEAD and `origin/feature/veritrace-frontend` before commit | `864a188…` for both. No concurrent remote updates were observed after fetch. |
| Protected refs observed (read-only, `ls-remote`) | `main` and `feature/veritrace-v0-foundation` `28968c9e35f5`; `research/veritrace-llm` `be676d6a07d8`; `research/veritrace-mathematics` `abc5b7a4b4e5`; `research/veritrace-ml` `800250447c86`; `research/veritrace-nlp` `0326e45d7c8f` |
| Writable scope used | `prototypes/frontend/` and `docs/cloud/package-a/a03/` only |

No research branch was copied, merged or modified. The LLM branch was observed read-only.

## 2. Authorized file inventory (87 files)

The 86 reviewed files plus this record. The repository-wide diff against `864a188` contains no path outside the two writable directories.

### 2.1 Modified existing files (13; 81 insertions, 27 deletions)

| File | Why the change is necessary |
| --- | --- |
| `src/app/sections.ts` | DASH-06..09 marked developed. All 16 entries kept, with DASH-10/11/12/16 planned. |
| `src/app/AppShell.tsx` | `React.lazy` routes for the four A03 sections |
| `src/app/Sidebar.tsx` | Footer text `A01–A02` → `A01–A03` |
| `src/app/MockBanner.tsx` | The banner names `A03-FIX-v1` and adds SOC/SIEM, model, indicator and model-result to the "not connected / not real" statement. |
| `src/app/SearchPalette.tsx` | Scope-aware CTI results (hidden objects never appear) |
| `src/data/adapters/types.ts` | `DataAdapter` extended with `A03Methods`; comment cites IR-25..IR-37. |
| `src/data/adapters/synthetic/syntheticAdapter.ts` | Lazy loading of A03 methods and fixtures (`lazyA03Methods`) |
| `src/data/adapters/production/unconfiguredProductionAdapter.ts` | All 13 A03 methods return `unavailable`. |
| `src/sections/SimulatedActionDialog.tsx` | Operation union adds `'adjudicate'` (SM-08, CAP-14-01; OD-A03-04). |
| `e2e/a02.spec.ts`, `e2e/navigation.spec.ts`, `src/app/app.test.tsx`, `src/sections/sections.a02.test.tsx` | Historical assertions; see §3. |

All paths are under `prototypes/frontend/`.

### 2.2 New frontend files (20, under `prototypes/frontend/`)

- `src/components/a03/A03.tsx`
- `src/domain/a03.ts`
- `src/domain/a03Capabilities.ts`
- `src/domain/a03ViewModels.ts`
- `src/domain/merkle.ts`
- `src/data/adapters/synthetic/a03FixtureSet.ts`
- `src/data/adapters/synthetic/a03Fixtures.ts`
- `src/data/adapters/synthetic/syntheticA03.ts`
- `src/sections/SocSection.tsx`
- `src/sections/ThreatIntelSection.tsx`
- `src/sections/AiSection.tsx`
- `src/sections/RegistrySection.tsx`
- Tests:
  - `src/domain/a03.domain.test.ts` (21)
  - `src/data/adapters/synthetic/syntheticA03.test.ts` (27)
  - `src/sections/sections.a03.test.tsx` (43)
- Playwright specs:
  - `e2e/a03.spec.ts`
  - `e2e/a03-a11y.spec.ts`
  - `e2e/a03-responsive.spec.ts`
  - `e2e/a03-screenshots.spec.ts` (opt-in, `CAPTURE_SCREENSHOTS=1`)
  - `e2e/a03-perf.spec.ts` (opt-in, `MEASURE_PERF=1`)

### 2.3 New documentation (7, under `docs/cloud/package-a/a03/`)

- `CLAUDE.A03_ENGINEERING_REPORT.md`
- `A03_RESULTS.json`
- `A03_INTEGRATION_HANDOFF.md`
- `A03_COMPONENT_CATALOG.md`
- `A03_PERFORMANCE_RESULTS.json`
- `A03_PERFORMANCE_RAW.json`
- `A03_PUBLICATION_RECORD.md` (this file)

### 2.4 Screenshots (47 PNG, `docs/cloud/package-a/a03/screenshots/`)

| Viewport | Count |
| --- | --- |
| Desktop 1440×900 | 27 |
| Tablet 834×1112 | 10 |
| Mobile 390×844 | 10 |

### 2.5 Excluded

- `node_modules/`, `dist/`, `test-results/` and `playwright-report/` are ignored and not staged.
- `tsconfig.tsbuildinfo` is verified absent.
- No temporary environment or cache was staged.

## 3. Historical test changes (exact)

Five assertions in four historical files changed. Each change only reflects the A03 progression: 8→12 developed and 8→4 planned. No security, accessibility or behavioral assertion was removed or weakened.

| File | Before | After |
| --- | --- | --- |
| `e2e/a02.spec.ts` | `getByText('Planned').toHaveCount(8)` | `toHaveCount(4)`, with a comment giving the A02 value |
| `e2e/navigation.spec.ts` | Developed set `{DASH-01..05, 13..15}` | `{DASH-01..09, 13..15}`. Planned sections still assert the planned state. |
| `src/app/app.test.tsx` (title) | "eight are labelled planned" | "four are labelled planned (A03: was eight in A02, twelve in A01)" |
| `src/app/app.test.tsx` (count) | `toHaveLength(8)` | `toHaveLength(4)` |
| `src/app/app.test.tsx` (planned-section click) | Clicks Registry | Clicks System Health (DASH-16, still planned). The assertion "Planned section — not implemented in A01" is unchanged. |
| `src/sections/sections.a02.test.tsx` | Eight developed, eight planned; explicit developed list of 8 | Twelve developed, four planned; explicit list of 12. The 16-entry check is retained. |

**Stale-build failures preserved.** During A03 development, a bare `vite build` ran after a broken re-export (TS2304) and produced a broken `dist`. Ten desktop Playwright tests failed against that obsolete build. They are documented in the engineering report. They are **not** counted as successful validation. The fix was an import plus re-export, a rebuild with `npm run build` (tsc + vite), and a full rerun.

## 4. Security review (pre-commit)

- **Secret and credential scan** over all 39 text files: no private keys, tokens, passwords, API keys, credentials or connection strings. "token" matches are vocabulary identifiers only, such as canonical state tokens and `parseToken`.
- **Path and personal-data scan:** no developer-machine paths (`/home/`, `/root`, scratch directories, Windows paths), personal names, emails or real tenant identifiers. External URLs are limited to reserved documentation values.
- **Synthetic identifiers only:**
  - `*-SYN-*` identifiers;
  - `Synthetic Org Alpha`;
  - RFC 5737 / RFC 3849 documentation addresses;
  - reserved names (`example`, `.invalid`, `.test`).

  The fixture guard `isReservedDocumentationValue` enforces this, including URL hosts.
- **Screenshots (47):**
  - Every file has a valid PNG header and no `tEXt`, `iTXt`, `zTXt` or `eXIf` chunks.
  - Visual review used contact sheets plus individual images.
  - Every image shows the MOCK MODE banner. The two light-theme images that a pixel heuristic missed show it in the darker light-theme amber.
  - Every image shows only synthetic data.
- **No unsafe rendering:** no `dangerouslySetInnerHTML`. Indicators are defanged by default, never rendered as anchors, and never fetched or resolved.
- **Trust-boundary statement:** the frontend permission projection is not enforcement.

## 5. Dependency review

- `package.json` and `package-lock.json` have **zero diff** against `864a188`. No dependency was added, removed or re-resolved.
  - `package.json` sha256 `f9ae79ab…d002587c`
  - `package-lock.json` sha256 `1a2ecae7…4de841a1`
- `npm audit` was run on 2026-12-06 against the configured registry:
  - result: 0 vulnerabilities (info 0, low 0, moderate 0, high 0, critical 0);
  - dependencies counted: 197 (prod 45, dev 152, optional 47, peer 1).
- **Zero reported advisories is not proof of complete security.** The audit covers only advisories known to that registry for the resolved versions.

## 6. Mock-data and trust boundaries (verified in source, tests and screenshots)

**Mock mode and synthetic data**

- MOCK MODE is visible on every page. All A03 data is labelled `A03-FIX-v1` / SYNTHETIC.
- No real SOC/SIEM ingestion or live CTI exchange is implied. The BCBCTI sharing view states "not configured".

**AI outputs**

- LLM: no genuine generator is available. The fixtures are labelled `NONE`, `EXTRACTIVE_BASELINE_NOT_LLM` or `SIMULATED_VALIDATION_FIXTURE`, and no response is fabricated.
- A visible note states that a valid citation is not semantic verification (`citation-semantics`).

**Integrity precedence**

- `proofGate` and `applyDeterministicPrecedence` mean a deterministic integrity failure cannot be overridden by ML, NLP, CTI or LLM output.
- Trust is shown as a six-dimension vector with no aggregate score, and risk is kept separate.

**Registry**

- The P04.01 checksum discrepancy stays visible (RFC 8785 matched 2/17; contract `INDETERMINATE`).
- Browser RFC 9162 Merkle recomputation is labelled `BROWSER_COMPUTED` and is distinct from anchoring. `TRANSACTION_REF` and `CONTRACT_REF` are `NOT_AVAILABLE`.

**Success states and simulated actions**

- `guardGenuineState` refuses `VERIFIED`, `ANCHORED`, `RESOLVED_MATCHED_EFFECT` and `APPROVED` unless the basis is `GENUINE_OBSERVATION`. No fixture has that basis.
- Simulated actions (SM-08 transitions, LLM approve/withhold/review, Registry requests) go through `SimulatedActionDialog` only, and never modify protected state.

## 7. Acceptance status (unchanged by publication)

| Package | Result |
| --- | --- |
| A03 | 38 PASS / 2 PARTIAL / 0 FAIL |
| A02 | 32 PASS / 3 PARTIAL (unchanged) |
| A01 | 24 PASS / 4 PARTIAL (unchanged) |

The A03 PARTIAL items:

- A03-29 accessibility: automated axe and keyboard checks pass, but there is no manual or assistive-technology validation.
- A03-36: no independent-host reproduction.

No criterion is promoted because of publication.

## 8. Performance evidence and limitations

The historical measurements are preserved and none were re-run for publication:

| Measurement | FCP |
| --- | --- |
| A02 | 120 ms |
| Unoptimized A03 | 212 ms |
| Final A03 (lazy fixtures) | 164 ms (ready 531 ms) |

The bundle grew by +0.87 kB gzip.

**Build identity.**

- The final perf run used a build whose entry `index-*.js` was 396,157 bytes.
- The pre-commit build of the final source (2026-12-06) has an entry of 396,157 bytes (`index-BTQwuflG.js`).
- After the perf run, only comment text changed, plus two class names in `AiSection` and CSS. These touch a lazy chunk and the stylesheet, not the entry. The filename hash differs only through lazy-chunk references.
- The benchmark was therefore not repeated.

**Lazy loading.** `syntheticA03-*.js` (61.9 kB raw / 18.8 kB gzip) and the four section chunks are separate from the entry chunk. The entry holds only the `A03-FIX-v1` label constant.

An earlier perf attempt failed because the port was occupied. The JSON from that attempt was stale and is **not** the retained result.

**Limitations.**

- Measurements are single-host, headless Chromium, on synthetic data.
- They are not production or field performance.
- No independent-host reproduction exists (A03-36 PARTIAL).

## 9. Open integration obligations (nothing approved here)

- IR-25..IR-37 are proposed frontend needs (`A03_INTEGRATION_HANDOFF.md`), pending Codex review. IR-01..IR-24 from A01 and A02 remain pending.
- Open design decisions:
  - OD-A03-01..OD-A03-14 and SD-A03-01 stay open (`A03_RESULTS.json`).
  - Upstream items stay open: PD-06, PD-07, PD-08, D-B01-01, the B02 sentence-boundary limitation, P04.01, P04.02.01/02 and OD-MERKLE-1.
- **IF-31 remains unresolved.** No shared interface is approved, and the canonical interface register is unchanged.
- Package B/C limitations are preserved. The LLM branch was reconciled by read-only observation; it was not modified or recreated.
- This is not production integration and not formal P33 completion.

## 10. Pre-commit verification results (actual, working tree, 2026-12-06)

| Check | Result |
| --- | --- |
| `npm run build` (tsc `--noEmit` + vite build) | Exit 0 |
| `tsconfig.tsbuildinfo` | Absent |
| Vitest | 13 files, **303/303 passed**, exit 0 |
| Playwright (final build, before the comment-only IR edits) | 324 passed, 190 skipped, 0 failed, exit 0 (breakdown below) |
| Screenshot capture | 47 passed |
| `npm audit` | 0 reported |

Playwright breakdown:

| Package | Passed | Skipped | Skip reason |
| --- | --- | --- | --- |
| A01 | 72 | 34 | Opt-in and viewport-scoped |
| A02 | 110 | 70 | Opt-in and viewport-scoped |
| A03 | 142 | 86 | 81 screenshot captures, 1 perf, 4 desktop-only keyboard/dialog checks on tablet and mobile |

**Changes after the Playwright run.** These are comment-only edits in `types.ts`, `a03ViewModels.ts` and `a03.ts`, aligning the IR references with the handoff (IR-25..IR-37; coverage → IR-25, rule evaluation → IR-26). After them, the build and Vitest were re-run (results above). Playwright was not re-run in the working tree. The full suite runs in the clean-checkout gate of the committed SHA.

Expected Vitest totals for the gate:

| Package | Vitest | Playwright passed |
| --- | --- | --- |
| A01 | 116 | 72 |
| A02 | 96 | 110 |
| A03 | 91 | 142 |
| Total | 303 | 324 |

That is 627 functional executions in total.
