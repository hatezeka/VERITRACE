# CLAUDE.A04 engineering report: Independent Verification, Reports, Audit and System Health

| | |
| --- | --- |
| **Branch** | `feature/veritrace-frontend`. Local HEAD equals origin at a44a6a4. Changes are uncommitted and held for separate publication authorization. |
| **Baselines** | Canonical architecture 28968c9; frontend a44a6a4; Package C reference abc5b7a |
| **Date** | 2026-12-06 |
| **Results** | `A04_RESULTS.json`: 42 PASS / 4 PARTIAL / 0 FAIL |

**Scope boundary.** A04 completes the **frontend prototype**: sixteen developed sections and zero planned ones, all over synthetic fixtures.

It is **not** a complete integrated product. It also does not complete P24, P33 or P34, and it is not production-ready. There is:
- no backend;
- no approved shared contract (IF-28..32, and IF-31 remains unresolved);
- no production trust configuration;
- no genuine Registry, chain or BCBCTI integration;
- no live telemetry.

## 1. Design, implementation and verified behavior

| Item | Design / interpretation | Implemented | Verified at runtime (this host) |
| --- | --- | --- | --- |
| DASH-10 Independent Verification | Browser port of Package C Engine K local checks and composition. Prototype package format (OD-A04-01). | Yes | Vitest, plus Chromium at 3 viewports |
| SHA-256, RFC 8785 JCS, Ed25519, hash chain, RFC 9162 Merkle | Actual computations (WebCrypto, strict JCS) | Yes | Independent vectors, node:crypto, Python and Package C (96 runs) |
| Tamper demonstration (10 steps) | Working copy only; the original is re-hashed at every step | Yes | Playwright, pointer and keyboard |
| DASH-11 Reports with local export | JSON (RFC 8785 + SHA-256), CSV, print. Not signed or certified. | Yes | Downloaded bytes checked in Playwright |
| DASH-12 Audit (directive: "Audit Logs", SD-A04-01) | Prototype audit chain (OD-A04-07) with a synthetic checkpoint | Yes | Actual recomputation in Vitest and Chromium |
| DASH-16 System Health | Effective-health precedence over fixture-declared observations (OD-A04-08) | Yes | Vitest and Chromium |
| Registry, chain, BCBCTI, ML/NLP/LLM services, telemetry | Not configured or unavailable | Shown only as states | No live behavior exists to verify |
| Permission projection | Canonical matrix grants only | Yes | Presentation only, **not** enforcement |

## 2. Independent Verification (DASH-10)

**Checks run** in deterministic order: format → manifest → raw content → signature → Merkle inclusion → consistency → chain → not-ported → external → live.

**Disposition** follows the canonical rule: INVALID › UNTRUSTED › MISSING / UNAVAILABLE / INDETERMINATE › all VALID. VERIFIED_IN_DECLARED_SCOPE is possible only with an independent trust configuration. There is no aggregate score.

**Ten dimensions** are shown independently: content, manifest, signature, key trust, chain, Merkle, external, provenance, custody and completeness.

**Limitation (A04-04 PARTIAL):** "Authenticity" and "Uncertainty" from directive §12 are not separate dimensions.
- Authenticity is represented by signature plus key trust.
- Uncertainty is represented by INDETERMINATE, UNAVAILABLE and MISSING reasons.
- Engines G and H and custody attestation are not ported (OD-A04-05). Provenance and custody are therefore NOT_APPLICABLE or MISSING, and never VALID.

### Trust boundary

- The package and the trust configuration are separate.
- Keys, roots, commitments and external observations carried in a package are recorded as PACKAGE_ASSERTED and never trusted (OD-A04-02).
- TC-NONE never yields VERIFIED.
- The production trust configuration is shown as *not configured* and cannot be selected.
- The synthetic laboratory roots TC-SYN-* are labelled as laboratory roots.
- No live chain read is performed or claimed.

### Comparison with Package C (A04-15 PARTIAL)

The comparison covers 96 runs (16 packages × 2 policies × 3 trust configurations), compared check by check. All comparable checks agree, with two divergences:

- **PKG-SYN-0016:** the browser enforces a 64-node proof bound, giving BOUND_EXCEEDED → UNRESOLVED. Package C hashes the 65-node proof and reports FAILED_INVALID (OD-A04-03).
- **TC-SYN-CONFLICT external checks:** not comparable, because Package C receives only the first reference. As a result, PKG-SYN-0013 by default is UNRESOLVED in the browser and FAILED_UNTRUSTED in Package C (OD-A04-04).

Neither divergence produces success in either engine. Aligning them is a Codex decision. Details are in `A04_VERIFICATION_REFERENCE_RESULTS.json`.

### Package import

- **Bounds:**
  - file 2 MiB, evidence 1 MiB, manifest 64 KiB;
  - JSON depth 12, 2048 members;
  - 64 proof nodes, 1024 chain entries;
  - 5 s, report 2 MiB.
- Strict UTF-8 and strict JSON.
- Unknown members are rejected.
- No HTML, script or URL is executed or resolved.
- Import is ephemeral and makes no network requests.
- Only the prototype format is accepted, because no approved P24 encoding exists.

### Tamper demonstration

The demonstration has ten steps:
1. Load.
2. Verify.
3. Show the expected digest.
4. Change one byte in the working copy.
5. Recompute.
6. Observe the actual mismatch.
7. Mark the affected dimensions.
8. Restore.
9. Re-verify.
10. Export a local report.

The fixture's expected digest never changes. Restoring the bytes does not prove that the evidence is factually accurate, and the UI says so.

## 3. Reports (DASH-11)

**Implemented:**
- URL-backed search, category, state and date filters, and pagination of 10.
- Exact versions with state history and human review state.
- Claims with cross-links (evidence, packages, incidents, audit), limitations and sources.
- Supersession and withdrawal.

**Categories** are prototype groupings mapped to the canonical ENT-REPORT types product/audit (OD-A04-06). They are not approved production types.

**Workflow** (prepare, review, approve, release) is simulated, and self-approval is refused (separation of duties). CAP-23-05 (competition dossier) is not implemented, and the official submission report is out of scope.

**Exports:**
- JSON whose content digest is computed over the RFC 8785 text, with runtime metadata kept outside the digest.
- CSV with every cell quoted and formula neutralisation.
- A print dialog.

Every export says it is *not signed, certified or submitted*.

## 4. Audit (DASH-12)

- **Entries:** actor principal and role, tenant, action, target, purpose, policy, time, outcome kind (RECORDED / ATTEMPTED / DENIED / FAILED / SIMULATED) and correlation ID.
- **Projections:**
  - FULL: CAP-23-01 read.
  - METADATA_ONLY: observe.
  - CUSTODY_ONLY: CAP-11-01.
- The section is read-only.

**Integrity:** the browser recomputes each entry digest, `SHA-256(JCS(entry))`, and the segment head chain. It presents these states:
- continuous, against a checkpoint or without one;
- gap;
- duplicate;
- conflict;
- invalid chain;
- unavailable;
- partial projection.

A scope note is always shown. The view never claims "immutable" or "tamper-proof" storage, and the checkpoint is synthetic.

## 5. System Health (DASH-16)

**Components:** 14 synthetic components (`SVC-SYN-*`), because the canonical service identities are not enumerated (OD-A04-08):
- database, vault, two collectors;
- Registry, chain, BCBCTI;
- ML, NLP, LLM;
- outbox, reconciliation, recovery, telemetry.

**Effective health** follows this precedence: NOT_CONFIGURED → NO_TELEMETRY → invalid or future timestamp gives UNKNOWN → STALE → reported ENT-HEALTH status. Missing or stale telemetry is never shown as healthy.

**Recovery:** backups, restore validation (never performed means unknown), reconciliations and the outbox. The custodian sees a RECOVERY_ONLY projection.

**Requests:** only CAP-24-02 and CAP-24-04 requests exist, and both are simulated. There are no restart, container, database, Registry, chain or credential actions.

**Limitation (A04-25 PARTIAL):** "readiness" is not presented as a field distinct from availability.

## 6. Navigation, authorization and mock boundary

**Navigation:**
- 16 developed sections and 0 planned. The VERITRACE brand link is separate from the 16 entries.
- Cross-section links: report claim → verification → audit → evidence; health service → owning section; audit target links.
- Deep links, back/forward and preserved filters work.
- Hidden, foreign, missing and malformed identifiers all return a uniform `denied`.

**Mock boundary:**
- The MOCK MODE banner shows `A03-FIX-v1 + A04-FIX-v1`.
- Every A04 value carries a basis chip: actual, trusted comparison, policy, not evaluated, fixture-declared, simulated, not configured, unavailable or pending.
- No request leaves the origin; this is asserted in Playwright.

## 7. Tests and regression

**Environment:** Node v22.23.5, npm 10.9.9. Clean run on 2026-12-06 from `prototypes/frontend`.

| Step | Result | Exit |
| --- | --- | --- |
| `npm ci` (after `rm -rf node_modules dist`) | OK | 0 |
| `npm run typecheck` | OK | 0 |
| `npm run build` (dist tree sha256 `c8e6655a…49139`) | OK | 0 |
| `npx vitest run` | 18 files, **499 passed** / 499 | 0 |
| `npx playwright test --trace off` | **461 passed**, 279 skipped, 0 failed, 0 flaky (6.1 min) | 0 |
| `npm audit` | 0 vulnerabilities | 0 |

**Functional inventory: 960 passing executions.**

| | Vitest | Playwright |
| --- | --- | --- |
| A01 | 116 | 72 (a11y 48, navigation 6, responsive 18) |
| A02 | 96 | 110 (a02 14, a02-a11y 72, a02-responsive 24) |
| A03 | 91 | 142 (a03 11, a03-a11y 98, a03-responsive 33) |
| **Historical total** | **303** | **324** → **627 preserved** |
| A04 new | 196 (verifier 109, crypto 25, auditExports 8, syntheticA04 22, sections.a04 32) | 137 (a04 15, a04-a11y 92, a04-responsive 30) |

**Skips: 279, all expected, 0 unexpected.**

| Skip group | Count |
| --- | --- |
| Historical opt-in screenshots | 183 |
| Historical opt-in perf | 3 |
| Historical viewport-specific (a03-a11y, desktop-only) | 4 |
| A04 opt-in screenshots | 84 |
| A04 opt-in perf | 1 |
| A04 viewport-specific (a04-a11y, desktop-only) | 4 |

The opt-in screenshot run (46 passed, exit 0) and the perf run (1 passed, exit 0) were executed separately on the final build. They are **not** counted as functional tests.

**Independent expected values:** expected cryptographic results come from sources other than the code under test:
- FIPS 180-2 KAT;
- cyberphone JCS vectors (32a48195);
- repository P04_JCS_VECTORS;
- Wycheproof Ed25519;
- transparency-dev Merkle vectors (29b90f24);
- node:crypto;
- Python `rfc8785` / `cryptography`;
- Package C abc5b7a.

None is computed by the implementation under test.

**Historical assertions changed** (navigation count only, each documented in place and in `A04_RESULTS.json` EXISTING_ASSERTION_CHANGES):
- `app.test.tsx` (2)
- `sections.a02.test.tsx`
- `sections.a03.test.tsx`
- `e2e/a02.spec.ts`
- `e2e/a03.spec.ts`
- `e2e/navigation.spec.ts`

No assertion was weakened beyond replacing "4 planned" with "0 planned".

## 8. Accessibility and responsive layout

**axe-core** (WCAG 2.0/2.1/2.2 A/AA tags) found 0 violations:
- in jsdom, on 11 routes;
- in Chromium, on 15 pages × dark/light × desktop/tablet/mobile.

**Also checked:**
- keyboard-only tamper demonstration;
- print and simulated-action dialogs (focus trap, Escape, focus return);
- accessible tables with captions;
- status shown by icon plus text;
- global reduced-motion rule.

**Layout:** no page-level overflow at 1440, 834 or 390 px on 9 pages, and 320 px reflow passes for each section.

**Limitation (A04-35 PARTIAL):** no manual screen-reader or assistive-technology audit was done. No WCAG conformance is claimed.

## 9. Performance

The full results are in `A04_PERFORMANCE_RESULTS.json`, measured on the final build: Chromium 158, 1440×900, 5 runs, 250 ms synthetic adapter latency, same host.

| Measure | Result |
| --- | --- |
| A04 chunks on initial load | None |
| `index.js` | 181,686 B |
| A04 lazy chunks | `syntheticA04.js` 157,277 B, `A04.js` 49,163 B, section chunks 9.8–25.2 KB |
| FCP median | 128 ms (A03 recorded 164) |
| Section navigation | cold 311–584 ms, warm 260–268 ms |
| Verification execution | 0.7–1.8 ms per package |
| Tamper demonstration | 719 ms |
| Report export | 41–48 ms |
| Audit table | 315 ms |
| Health detail | 800 ms |
| JS heap | about 9.2–9.7 MiB |

These are mock-mode figures and are not extrapolated to production.

## 10. Dependencies and reproducibility

- No dependency was added or changed. `npm ci` uses the lockfile, and `npm audit` reports 0 vulnerabilities.
- Vendored test vectors record their upstream commits.
- Fixture generators (`scripts/a04/generate_fixtures.py`, `generate_audit_fixtures.py`) and the Package C comparison (`run_package_c_reference.py`) are deterministic. The Package C comparison reads Package C read-only through `git archive abc5b7a`.
- Not re-run on a second independent host.

## 11. Source review

**Sources unchanged.** `git diff 28968c9..a44a6a4 -- docs ':!docs/cloud'` is empty. The hashes of the sources relied on are recorded in `A04_RESULTS.json` (CANONICAL_SOURCE_HASHES), including:
- INDEPENDENT_VERIFIER_SPECIFICATION `b0efcb16…`
- INDEPENDENT_VERIFIER_CONTRACT `2563f148…`
- ROLE_CAPABILITY_MATRIX `42fa308a…`
- INTERNAL_INTERFACE_SPECIFICATION `6cd196c6…`

**Source disagreement SD-A04-01:** the directive calls DASH-12 "Audit Logs", while the canonical name is "Audit". The canonical label is kept.

**Open decisions:** OD-A04-01..10, plus IF-31, OD-K-6 and the trust-reference format. IR-38..IR-52 are proposed and unapproved.

## 12. Files and git state

**Modified:** 16 tracked files under `prototypes/frontend` (+85 / −27):
- shell, sidebar, banner and sections registry;
- adapter interface, synthetic adapter and production adapter (A04 methods; production returns `unavailable`);
- Command links;
- `SimulatedActionDialog` (`release` operation);
- `styles.css` (print rules);
- 6 historical test files with navigation-count expectations (7 documented assertion changes).

**Untracked:** 305 new files:
- A04 sections, domain, adapter, fixtures, tests and scripts;
- vendored vectors;
- `docs/cloud/package-a/a04/` (documents and 46 screenshots).

All changes are in the two authorized paths. Nothing is staged, committed or pushed.

**Remote heads (read-only `ls-remote`):** unchanged.

| Ref | Head |
| --- | --- |
| `main`, `feature/veritrace-v0-foundation` | 28968c9 |
| `feature/veritrace-frontend` | a44a6a4 |
| `research/veritrace-mathematics` | abc5b7a |
| `research/veritrace-ml` | 8002504 |
| `research/veritrace-nlp` | 0326e45 |
| `research/veritrace-llm` | be676d6 |

**Untouched:** Package B, Package C, canonical architecture, the A01–A03 documents and the 107 historical screenshots.

## 13. Setup and verification commands

Run from `prototypes/frontend/`.

Install dependencies from the lockfile:

```bash
npm ci
```

Type-check:

```bash
npm run typecheck
```

Production build:

```bash
npm run build
```

Unit and component tests:

```bash
npx vitest run
```

Browser tests (use the preinstalled Chromium):

```bash
npx playwright test --trace off
```

Dependency audit:

```bash
npm audit
```

Optional: capture screenshots (writes to `docs/cloud/package-a/a04/screenshots/`):

```bash
CAPTURE_SCREENSHOTS=1 npx playwright test e2e/a04-screenshots.spec.ts --trace off
```

Optional: run the performance measurements:

```bash
MEASURE_PERF=1 npx playwright test e2e/a04-perf.spec.ts --project=desktop --trace off
```

Regenerate the fixtures and the Package C comparison. These need Python 3 with `rfc8785` and `cryptography`; the comparison also needs a read-only extraction of Package C at abc5b7a.

```bash
python3 scripts/a04/generate_fixtures.py
```

```bash
python3 scripts/a04/generate_audit_fixtures.py
```

```bash
python3 scripts/a04/run_package_c_reference.py
```

## 14. Next required action

1. Developer and Codex review of A04, especially the PARTIAL items:
   - A04-04: authenticity and uncertainty dimensions;
   - A04-15: Package C divergences;
   - A04-25: readiness;
   - A04-35: no AT audit.
2. Decisions on OD-A04-01..10 and IR-38..IR-52.
3. Separate authorization to publish (commit and push) A04.

Backend, contract approval and genuine integrations remain outside Package A.
