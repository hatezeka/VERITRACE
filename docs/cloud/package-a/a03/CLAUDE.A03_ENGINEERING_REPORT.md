# CLAUDE.A03 engineering report

**Scope:** DASH-06 SOC, DASH-07 Threat Intelligence, DASH-08 Artificial Intelligence (separate ML, NLP and LLM/RAG views) and DASH-09 Registry, as frontend prototype sections over synthetic fixtures.
**Branch:** `feature/veritrace-frontend`. **Baseline:** 864a1881dd25aa45545fc39a8d8ff329ea1a5cdd. **Canonical architecture:** 28968c9e35f5a7b7231825e94e3bf8bea0950558.
**State:** implemented and reviewed in the isolated cloud workspace. **Nothing is committed or pushed.** A04 is not started.

Machine-readable results are in `A03_RESULTS.json`, with criteria A03-01..A03-40: **38 PASS, 2 PARTIAL, 0 FAIL, 0 BLOCKED, 0 NOT_VERIFIED**.

## 1. What is design, what is implemented, and what is verified

| Layer | Status |
| --- | --- |
| Design | Four sections mapped to canonical modules, capabilities, IF IDs and SM-03/04/05/08/10/11/12. The interpretations are listed as OD-A03-01..14. Proposed interface needs are IR-25..IR-37; none is approved. |
| Implemented | Domain guards (`a03.ts`, `merkle.ts`, `a03Capabilities.ts`), view models, the A03-FIX-v1 fixtures, a lazy synthetic adapter (13 methods), 13 unavailable stubs in the production adapter, 11 shared components and four section modules. |
| Verified (runtime, synthetic only) | Vitest 303/303. Playwright 324 passed, 0 failed, on the final build. Axe automated checks, responsive and 320 px reflow checks, browser Merkle recomputation against an independent oracle, and a check that no request leaves the preview origin. |
| Not verified / not available | Any genuine SOC/SIEM engine, CTI exchange, BCBCTI, ML/NLP/LLM inference, Registry, chain or Compellio integration. Manual assistive-technology testing. Reproduction on an independent host. |

## 2. Section summary

### DASH-06 SOC (M13, M14)
- Views are alerts, event revisions, gaps and source health, with filters for asset, rule, stream/epoch, status, gap, ingestion, time and text. Filters live in the URL and are kept in back links.
- **Coverage notice.** It shows the observation window and a coverage class (`COMPLETE`, `PARSER_LAG`, `SOURCE_UNAVAILABLE`) naming the responsible sources. A no-match counts as `TRUE_NO_MATCH` only under complete coverage; otherwise it is `NOT_A_TRUE_NEGATIVE`.
- **Alert detail.**
  - The alert states that it is not a finding.
  - It shows the synthetic rule (`RULE-SYN-*`) under its canonical detection family, the input event revisions, gaps and evidence.
  - It shows the six-dimension trust vector and a separate operational risk.
  - When the I-dimension proof fails, deterministic precedence applies.
  - State history is preserved.
  - SM-08 transitions are simulated requests gated by CAP-14-01.
- **Event detail.** The raw payload is shown as text (including a `<script>` canary that never executes), with parse state, clock quality and per-rule results.
- **No genuine processing.** No SOC/SIEM engine is connected. No security-response action, scan, monitoring or remediation exists.

### DASH-07 Threat Intelligence (M16, M17)
- **Indicators.** Shown at exact `id@version` with version navigation and a historical-version notice, supplied vs normalized value, normalization steps and assertion kind.
- **Claims and quality.**
  - Disposition claims are attributed per source; conflicts stay separate, and many indicators carry no disposition.
  - Quality is a five-factor vector with missing/conflict flags and no score.
  - Relationships are typed as asserted or co-occurrence, and co-occurrence asserts nothing.
  - ATT&CK, CVE and CWE are textual references only.
- **Inert values.** Indicators are inert: defanged by default and never a link. They are never resolved, visited or executed. All network values use RFC 5737/3849 ranges or reserved names; a guard test checks URL hosts too.
- **Sharing view.** Loaded separately (CAP-17-02). BCBCTI is `NOT_CONFIGURED`, a fixture `VERIFIED` binding is refused, and the P04.02.01/02 findings are cited from BLOCKERS.md.

### DASH-08 Artificial Intelligence (M18, M19, M20)
One section with independently navigable `?view=ml|nlp|llm` views and per-kind projections. Each kind has its own availability card. They are explicitly not presented as equivalent.

- **ML (B01 shape, research reference only).**
  - Shows the decision, score semantics, raw and calibrated score, threshold, policy, uncertainty and reason codes.
  - States that ML confidence is not evidence integrity.
  - The v1 policy is the published prototype default with defect D-B01-01 and is not approved for production. v2 is experimental and independently unevaluated.
  - States include UNSUPPORTED, MODEL_UNAVAILABLE and integrity-precedence abstention.
  - The published B01 metrics table is labelled research reference. No model is deployed.
- **NLP (B02 shape).**
  - Spans are highlighted over validated offsets as keyboard-operable React text, with span detail and a mentions table.
  - Each mention carries `TEXTUAL_ASSERTION_UNVERIFIED`: extraction is not verification. No severity, exploitability or existence is inferred.
  - Fallback reasons are shown, and instruction-like text stays inert.
  - The sentence-boundary limitation is preserved (NLP-0003).
- **LLM/RAG.**
  - Genuine LLM is `UNAVAILABLE` (PD-06/07); no newer verified B03.01 evidence was used or assumed.
  - No generated response is invented. The generator class is always shown: `NONE`, `EXTRACTIVE_BASELINE_NOT_LLM` or `SIMULATED_VALIDATION_FIXTURE`.
  - The outcome follows B03 `OUTCOME_PRECEDENCE`, with the `OUTCOME_TO_STATE` mapping verified against `contracts.py`.
  - Per-claim citations carry a status, and unsupported claims are flagged and counted. The view states that a valid citation is not proof of semantic support.
  - Review actions are simulated with requester SoD, and drafts are private.
  - The model has no execution authority. Integrity failure takes precedence.

### DASH-09 Registry (M12)
- **Commitments.**
  - SM-04 state is shown through a genuine-observation guard, so a fixture `VERIFIED` is refused.
  - Outcome classes: known rejection, conflicting effect, unresolved protocol and unknown effect.
  - SM-05 reconciliation is shown, including `INDETERMINATE`.
  - TAR versions keep history: the historical fixture `VERIFIED` is refused, and the current `INVALID` stays `INVALID`.
- **Representations.** Six are kept distinct. Registry stored text, transaction and contract references are `NOT_AVAILABLE`. The P04.01 comparison is recounted (RFC 8785 matched 2/17), and the contract is `INDETERMINATE`.
- **Batches.**
  - RFC 9162 root recomputed in the browser: `MATCH`, `MISMATCH` (tamper canary) or `NO_DECLARED_ROOT`, plus an inclusion proof.
  - Simulated values are in arbitrary units, separate from actual cost and latency (null, PD-08).
  - A fixture `ANCHORED` is refused.
- **Projections.** Custodian and auditor see their tenant. The platform administrator sees coordination with representations redacted. The external verifier sees only disclosed versions and no batches.
- **No external contact.** No Registry, chain, Windows laboratory or write.

## 3. Trust boundaries (A03-25, A03-26)

These are tested in `a03.domain`, `syntheticA03`, `sections.a03` and e2e `a03`:
- INVALID never becomes VERIFIED: `proofGate` is noncompensatory, and `GuardedStateBadge` refuses non-genuine success.
- UNKNOWN stays distinct from UNAVAILABLE, and missing evidence stays explicit.
- Unsupported AI claims are identifiable (`data-unsupported`, a count).
- ML and LLM confidence cannot override deterministic failure (`applyDeterministicPrecedence`).
- Synthetic data cannot be confused with live data: mock banner, per-section boundary, value-basis chips.
- Unauthorized or simulated actions cannot change protected state: fixtures are deep-frozen, and the state is unchanged after reload.
- No aggregate trust score exists.

## 4. Tests

| Inventory | Vitest | Playwright |
| --- | --- | --- |
| A01 regression | 116/116 | 72 passed, 34 opt-in skipped |
| A02 regression | 96/96 | 110 passed, 70 opt-in skipped |
| **New A03** | **91/91** (a03.domain 21, syntheticA03 27, sections.a03 43) | **142 passed** (a03 11, a03-a11y 98, a03-responsive 33); 86 skipped (81 opt-in screenshot captures, 1 opt-in perf, 4 desktop-only) |
| Total | 303/303 | 324 passed, 0 failed, 190 skipped |

**Total functional test inventory:** 627 passing tests, all run on the final build.

**Existing assertions changed** (exact, minimal, only to reflect 8 → 12 developed sections; nothing weakened):
1. `src/app/app.test.tsx`: the planned-count test was renamed, and `toHaveLength(8)` became `toHaveLength(4)`.
2. `src/app/app.test.tsx`: the planned-section navigation click moved from Registry (now developed) to System Health. The asserted text is unchanged.
3. `src/sections/sections.a02.test.tsx`: the developed-section list gains DASH-06..09. The A02-stage assertion is unchanged.
4. `e2e/navigation.spec.ts`: the developed set gains DASH-06..09.
5. `e2e/a02.spec.ts`: the planned navigation count went from `toHaveCount(8)` to `toHaveCount(4)`.

**Defects found by tests and fixed during A03:**
- The domain guard missed reserved IPs used as URL hosts.
- A long NLP hash overflowed at 390 px.
- A review badge overflowed its card at 1440 px.
- The LLM citation note was duplicated.
- One run served a stale `dist` built before a one-line TypeScript fix. 10 desktop tests failed until the rebuild. All final results come from `npm run build`, which typechecks first.

Typecheck: PASS (strict). Production build: PASS. Browser runtime: Chromium 158 headless with no console errors on A03 routes.

## 5. Accessibility and responsive layout

**Accessibility:**
- The axe WCAG 2.2 AA tag set reports 0 violations on 16 A03 pages, in dark and light themes, across 3 viewports.
- Also checked: keyboard view navigation and span selection, dialog focus trap and focus return, and jsdom axe on 9 routes.
- **No WCAG conformance is claimed.** There is no manual or assistive-technology evidence (A03-29 PARTIAL).

**Responsive layout:** no page-level overflow on 10 pages at 1440, 834 and 390 px, and 320 px reflow passes on one detail page per section.

## 6. Performance (mock mode; see `A03_PERFORMANCE_RESULTS.json`)

**Bundle:**
- The first A03 build placed the fixtures in the main chunk: index.js 484,697 bytes, and a measured FCP median of 212 ms.
- The A03 adapter and fixtures are now loaded on first use (OD-A03-07). Initial JS is 285.14 kB gzip, against 284.27 kB for A02 (+0.87 kB).

**Final timings:**
- Initial load: FCP median 164 ms and ready median 531 ms. This lies between A02's two recorded runs (120/496 and 192/571 ms), so no regression claim is supported either way.
- Section navigation: about 290–310 ms cold and about 270 ms warm, including 250 ms of simulated latency.
- Detail render: about 311–357 ms.
- WebCrypto MTH over 1,024 leaves: 14.3 ms.

These are not extrapolated to production. They were measured on the build before the final two-class CSS change to the AI badges, which does not affect index.js.

## 7. Dependencies and reproducibility

No dependency was added or changed, and `package.json` and the lock file are identical to 864a188. `npm audit` reports 0 vulnerabilities. Reproduction on an independent host was not performed (A03-36 PARTIAL).

## 8. Source review

- **Hashes.** Canonical sources were hashed (`A03_RESULTS.json` → `CANONICAL_SOURCE_HASHES`). `git diff 28968c9..864a188` shows no change to `docs/` outside `docs/cloud`.
- **Research refs.** Read-only research references: ml 8002504, nlp 0326e45, llm be676d6. Nothing was copied or merged.
- **SD-A03-01.** The directive says the LLM research branch is not visible, but `ls-remote` shows `research/veritrace-llm` at be676d6.
  - Impact: none on behavior. Availability stays UNAVAILABLE and no B03.01 success is assumed.
  - Escalation: informational.

## 9. Git diff (uncommitted, workspace only)

**Modified (13 files, +81/−27):**
- `prototypes/frontend/src/`:
  - `app/AppShell.tsx`: lazy A03 routes and Suspense.
  - `app/MockBanner.tsx`, `app/Sidebar.tsx`.
  - `app/SearchPalette.tsx`: scope-aware CTI results.
  - `app/sections.ts`: DASH-06..09 stage A03.
  - `data/adapters/types.ts`, `data/adapters/synthetic/syntheticAdapter.ts`: the lazy A03 methods.
  - `data/adapters/production/unconfiguredProductionAdapter.ts`.
  - `sections/SimulatedActionDialog.tsx`: the `adjudicate` operation.
- The five test files listed in §4.

**Added (about 4,600 lines in `prototypes/frontend/`):**
- Domain: `src/domain/a03.ts`, `a03Capabilities.ts`, `a03ViewModels.ts`, `merkle.ts`.
- Adapter: `src/data/adapters/synthetic/a03Fixtures.ts`, `a03FixtureSet.ts`, `syntheticA03.ts`.
- Components and sections: `src/components/a03/A03.tsx`, and `src/sections/{Soc,ThreatIntel,Ai,Registry}Section.tsx`.
- Tests: three Vitest files and five Playwright specs.

**Added in `docs/cloud/package-a/a03/`:** this report, `A03_RESULTS.json`, `A03_INTEGRATION_HANDOFF.md`, `A03_COMPONENT_CATALOG.md`, `A03_PERFORMANCE_RESULTS.json`, `A03_PERFORMANCE_RAW.json` and 47 screenshots.

## 10. Required final fields

| Field | Value |
| --- | --- |
| A03_STATUS | IMPLEMENTED_AND_ENGINEERING_REVIEWED_UNCOMMITTED (38 PASS / 2 PARTIAL) |
| ACTIVE_BRANCH | feature/veritrace-frontend |
| BASELINE_COMMIT | 864a1881dd25aa45545fc39a8d8ff329ea1a5cdd |
| IMPLEMENTED_SECTIONS | DASH-06 SOC; DASH-07 Threat Intelligence; DASH-08 Artificial Intelligence (ML, NLP, LLM/RAG views); DASH-09 Registry |
| TOTAL_DEVELOPED_SECTIONS | 12 of 16 |
| REMAINING_PLANNED_SECTIONS | DASH-10, DASH-11, DASH-12, DASH-16 |
| SOC_SIEM_STATUS | Prototyped over synthetic fixtures; no SOC/SIEM engine connected |
| CTI_STATUS | Prototyped over synthetic fixtures; BCBCTI NOT_CONFIGURED; no live MITRE/NVD/TAXII |
| ML_PRESENTATION_STATUS | Prototyped (B01 shape, research reference); no model deployed; v1 default with D-B01-01, v2 experimental |
| NLP_PRESENTATION_STATUS | Prototyped (B02 shape); extraction ≠ verification; sentence-boundary limitation preserved |
| LLM_RAG_PRESENTATION_STATUS | Genuine LLM UNAVAILABLE; no invented responses; baseline and simulation labelled not-LLM |
| REGISTRY_BLOCKCHAIN_STATUS | Prototyped over synthetic fixtures; no Registry, chain or laboratory access; no writes |
| HISTORICAL_VERSION_STATUS | PASS |
| CRYPTOGRAPHIC_REPRESENTATION_STATUS | PASS (six distinct; P04.01 discrepancy preserved) |
| MERKLE_BATCH_PRESENTATION | PASS (RFC 9162 browser recompute, oracle-tested; simulated ≠ actual; PD-08 open) |
| TRUST_AND_RISK_SEPARATION | PASS |
| CROSS_SECTION_NAVIGATION | PASS |
| MOCK_DATA_BOUNDARY_STATUS | PASS |
| PERMISSION_PROJECTION_STATUS | PASS (presentation only; not enforcement) |
| A01_REGRESSION_RESULTS | Vitest 116/116; Playwright 72 passed (34 opt-in skipped) |
| A02_REGRESSION_RESULTS | Vitest 96/96; Playwright 110 passed (70 opt-in skipped) |
| NEW_A03_VITEST_RESULTS | 91/91 |
| NEW_A03_PLAYWRIGHT_RESULTS | 142 passed, 0 failed (86 opt-in or single-viewport skips) |
| TOTAL_FUNCTIONAL_TEST_INVENTORY | 627 passing (303 Vitest + 324 Playwright); 0 failed |
| TYPECHECK_STATUS | PASS |
| PRODUCTION_BUILD_STATUS | PASS |
| BROWSER_RUNTIME_STATUS | PASS (Chromium 158; no console errors) |
| ACCESSIBILITY_RESULTS | Automated axe 0 violations; keyboard and focus checks pass; no AT evidence; no conformance claim (PARTIAL) |
| RESPONSIVE_LAYOUT_STATUS | PASS (1440/834/390 px; 320 px reflow) |
| SCREENSHOT_PATHS | `docs/cloud/package-a/a03/screenshots/` (47 files; listed in A03_RESULTS.json) |
| PERFORMANCE_RESULTS | `A03_PERFORMANCE_RESULTS.json` (mock mode, same host) |
| DEPENDENCY_SECURITY_STATUS | No dependency changes; npm audit 0 vulnerabilities |
| OPEN_DESIGN_DECISIONS | OD-A03-01..14 (A03_RESULTS.json) |
| ACCEPTANCE_CRITERIA_RESULTS | 38 PASS; PARTIAL: A03-29 (no AT evidence), A03-36 (no independent-host reproduction) |
| INTEGRATION_HANDOFF_STATUS | Proposed, not approved: IR-25..IR-37 → IF-14/15/16/18/19/21/22/23/24/25/26/27/31 |
| FILE_OWNERSHIP_STATUS | PASS: only `prototypes/frontend/` and `docs/cloud/package-a/a03/` changed |
| PROTECTED_BRANCH_PRESERVATION | PASS: no commit, push, merge or PR; remote heads unchanged. Deviation: read-only `ls-remote` was run three times (baseline plus two final-review checks) instead of the single verification requested |
| GIT_DIFF_SUMMARY | 13 modified (+81/−27), 20 added source/test files, plus the a03 docs directory; uncommitted |
| NEXT_REQUIRED_ACTION | Developer/Codex review and separate publication authorization. A04 not started. |
