# F03 → Master Engineering handoff

Package F03 · P33 Frontend · 2026-12-08 · Status: implementation qualified in the laboratory; **not committed, not pushed**.

## What to integrate

| Item | Location | Notes |
|---|---|---|
| Live product console (React, TypeScript, Tailwind, Vite) | `product/frontend/` (`index.html` → `src/live/`) | Uses all 22 MEC04.02 `/api/v1` routes; no backend change. |
| Controlled-fixture reference console (A01–A04) | `product/frontend/fixture.html` → `src/main.tsx` | Synthetic only; keep it out of production deployments (see BR-F03-02). |
| Browser suites | `product/frontend/e2e/live-*.ts`, `playwright.live.config.ts` | Run against the isolated laboratory with the TEST DOUBLE; guarded against a genuine upstream. |
| Records | `docs/cloud/package-f/f03/` | Generated from evidence by `tools/generate_f03_records.py`; `SHA256SUMS` covers every file. |

Writable paths used: `product/frontend/**`, `docs/cloud/package-f/f03/**`. Nothing else was changed (`git status` shows only these two new trees).

## Exact steps (from a clean checkout of this branch)

```bash
# 1. Laboratory backend (TEST DOUBLE)
cd product && scripts/lab-up.sh fresh --double
python3 scripts/e2e_workflow.py --credentials /var/tmp/veritrace-lab/credentials.json \
  --trust /var/tmp/veritrace-lab/trust.json --out /tmp/e2e --registry-control http://127.0.0.1:26061   # 42/42 in F03

# 2. Canonical frontend toolchain (NOT executed in F03: no registry access)
cd frontend && npm ci && npm run typecheck && npm run build && npm test
npm run test:e2e        # A01–A04 reference suite (fixture console, product CSP)
npm run test:live       # F03 live suite (needs step 1)

# 3. Serve from the product (after applying the BR-F03-02 patch)
VERITRACE_WEB_DIR=$PWD/dist ../scripts/lab-up.sh start --double
```

**Required first action:** step 2 was **not** executed in F03. Run it and compare against the F03 session results. If `tsc` reports errors in `src/live/**/*.tsx`, they were not visible here (see "Not verified"). The F03 session toolchain is in `product/frontend/tools/session/` and is documented in `F03_ENGINEERING_REPORT.md` §4.

## Interfaces F03 relies on (do not change without telling F03)

- `POST /auth/login` → `{token, token_type: "Bearer", expires_at, principal{…, operations[]}}`. The console derives navigation from `operations`.
- Evidence-level `registry_status` codes and the PUB-01 rule (`CONFIRMED_COMMITMENT` only for `GENUINE_LAB` + `MEC04_V1`).
- Intent detail `assurance[]`, `bindings[]`, `requalifications[]` and `disposition.product_disposition` (`…_ORIGINAL_INVALID_RETAINED`).
- Verifier report `checks[]`, `disposition`, `genuine_anchoring`, `exit_code` (0/1/2/3/4).
- The error envelope `{error:{code,message,correlation_id,detail?}}`.

All contracts are decoded in `src/live/api/schemas.ts`. `src/live/api/__contract__/mec0402-samples.json` holds redacted laboratory responses that the unit tests decode. A contract change will fail `schemas.test.ts` before it reaches users. `inventory.test.ts` parses `product/src/veritrace/api.py` and fails if a route is added, removed or changes method without the frontend binding being updated.

## Backend requirements

See `F03_BACKEND_REQUIREMENTS.md`. Blocking: BR-F03-02 (serving), -03 (MEC05), -05 (Engine I), -06 (SOC-CTI), -08 (F02), -11, -12, -13. Recommended: BR-F03-01 (paging), -04 (path disclosure), -07 (404 on denied actions), -09 (genuine evidence bundle), -10, -14.

## To other agents

| Agent | Handoff |
|---|---|
| MEC05 | Publish contracts (BR-F03-03). The console has the section, the authorization wiring and an explicit "not connected" state ready. The A02 reference views (`src/sections/ProvenanceSection.tsx`, `CustodySection.tsx`, `components/forensic/*`) are the intended starting point and already pass under the product CSP (F03-FIND-01 fixed). |
| MEC06 | BR-F03-13; encrypted vault, derived objects and retention (PD-02) for DASH-02 CAP-08-01/03. |
| SOC-CTI.01 | BR-F03-06. A03 reference views (`SocSection`, `ThreatIntelSection`, `IncidentsSection`) define the presentation contract. Indicators must never be clickable. |
| F01 | BR-F03-05 (Engine I), BR-F03-14 (package format for browser verification). |
| F02 | BR-F03-08. The UI will show "runtime unavailable" rather than any result when the runtime is down. AI output will be rendered as untrusted text, never as HTML. |
| F04 | Review `F03_FRONTEND_SECURITY_RESULTS.json`. Run `npm audit` and the dependency qualification, which F03 could not do. Check the CSP-marker approach (F03-FIND-01). |
| Codex Local | BR-F03-09 (publish the genuine workflow evidence bundle); BR-F03-10. |

## Not verified in F03 (must be done before formal P33 acceptance)

Canonical `npm ci` / `vite build` / Vitest with jsdom / full `tsc` over TSX / ESLint (none installable); the 318 axe executions and the 5 DOM unit-test files of the reference; `npm audit`; genuine runtime qualification; independent accessibility and black-box evaluation (P38).

## Publication update (2026-12-08)

The package is published on `feature/veritrace-f03-product-frontend` (non-force; see `F03_PUBLICATION_REPORT.md` for commits and file inventory). It has not been merged, and no PR was opened.

**Integration order:**

1. Integrated MEC05 + F04 candidate (MEC05 master handoff §4).
2. Run the canonical frontend toolchain from step 2 above on this branch, which F03 could not execute.
3. Rebase or merge F03 onto the integrated candidate. The F03 tree touches only `product/frontend/**` and `docs/cloud/package-f/f03/**`, so no file overlaps with MEC05 or F04. Then apply merge effects C1–C8 from `F03_MEC05_INTEGRATION_REQUIREMENTS.md`: `inventory.test.ts` route parity must include `api_forensics.py`, audit `NOT_FOUND`, the 422 mapping and the new operations in navigation.
4. Implement the MEC05 views per that document, after the AD-F03-01 decision on where examinations live.
5. Apply BR-F03-02 (serve `product/frontend/dist`) and fix BR-F03-04 (server path in verify reports, still present at `ce489385`).

**Verify the published branch independently:**

```bash
git fetch origin feature/veritrace-f03-product-frontend && git checkout FETCH_HEAD
sha256sum -c --quiet docs/cloud/package-f/f03/SHA256SUMS && echo manifest-ok
git rev-parse HEAD~2:product/frontend    # must equal f9b23a5f6677381ee879ae29f6a327fe0208d1f0 (A01–A04 reference import, unchanged)
git diff --stat HEAD~2 HEAD~1 -- product/frontend   # exactly the F03 frontend changes on top of A01–A04
python3 docs/cloud/package-f/f03/tools/generate_f03_records.py   # regenerates the JSON records from evidence; git diff must be empty
```
