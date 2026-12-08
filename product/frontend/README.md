# VERITRACE frontend prototype (CLAUDE.A01)

A runnable React prototype of the VERITRACE dashboard shell, design system and four A01 sections. **It uses synthetic data only.** It is not connected to any VERITRACE backend, Registry, chain, BCBCTI or Asset Explorer, and it is not a P33 completion or a production integration.

| Section | Canonical ID | A01 state |
| --- | --- | --- |
| Command | DASH-01 | Functional prototype view |
| Assets | DASH-13 | Functional prototype view |
| Organizations | DASH-14 | Functional prototype view |
| Users and Roles | DASH-15 | Functional prototype view |
| 12 other canonical sections | DASH-02 to DASH-12, DASH-16 | Navigation entry labelled **Planned** |

## Requirements

- Node.js 22.12 or later (verified with 22.23.5) and npm 10 (verified with 10.9.9).
- For browser tests: Chromium for Playwright 1.63.0. In the cloud workspace it is pre-installed. Elsewhere run `npx playwright install chromium` once.

## Setup and commands

Run these from `prototypes/frontend/`:

```bash
npm ci
```

```bash
npm run dev          # http://127.0.0.1:5173 (development server)
```

```bash
npm run typecheck    # TypeScript strict mode, no emit
```

```bash
npm run build        # typecheck + production build into dist/
```

```bash
npm run preview      # serve dist/ on http://127.0.0.1:4173
```

```bash
npm test             # Vitest component, domain and adapter tests (jsdom)
```

```bash
npm run test:e2e     # build, then Playwright on desktop, tablet and mobile viewports
```

Opt-in evidence runs:

```bash
CAPTURE_SCREENSHOTS=1 npx playwright test e2e/screenshots.spec.ts --trace off
```

```bash
MEASURE_PERF=1 npx playwright test e2e/perf.spec.ts --project=desktop --trace off
```

```bash
npm run data:matrix  # regenerate src/data/canonical/canonical.generated.ts from the canonical docs
```

Both opt-in runs write to `docs/cloud/package-a/a01/`.

## Structure

```text
src/
  app/            shell: AppContext (simulated scope, theme, fixture scenario), router, sidebar, header,
                  search palette, mock banner, error boundary, toasts, the 16 canonical sections
  components/ui/  design system (see docs/cloud/package-a/a01/A01_COMPONENT_CATALOG.md)
  components/viz/ TrendChart (Recharts) and OutcomeBar
  domain/         status vocabulary + noncompensating summary, permission projection, view models
  data/canonical/ generated projection of ROLE_CAPABILITY_MATRIX.csv, capability register, dashboard list
  data/adapters/  DataAdapter boundary: synthetic/ (A01) and production/ (unconfigured placeholder)
  sections/       Command, Assets, Organizations, Users and Roles, Planned
e2e/              Playwright specs (navigation, keyboard, axe, responsive, screenshots, performance)
```

## Mock mode and its boundaries

- A yellow **MOCK MODE** banner is always visible and cannot be dismissed. It includes a fixture-scenario selector (nominal, empty, partial, unavailable, error, slow) used to exercise each view state.
- The tenant and role selectors are a **presentation-layer simulation**. They filter synthetic records in the browser. They are not authentication, tenant isolation or authorization.
- Mock actions open a validated form and can only record a *simulated request* in memory. Fixtures are deep-frozen, so no protected state changes.
- The production adapter (`src/data/adapters/production/`) is an unconfigured placeholder. It makes no requests and returns `unavailable` for every read.
- No endpoint, host or loopback address is configured anywhere in the prototype.

---

## F03 — Live product console (MEC04.02 integration)

F03 turned this prototype into the product frontend. There are now **two strictly separated applications** built from one source tree:

| Entry | Application | Data |
| --- | --- | --- |
| `index.html` → `src/live/main.tsx` | **Live product console** | MEC04.02 product API only (`/api/v1`), validated at runtime. No fixture module is reachable from this bundle (`tools/session/check-separation.mjs`). |
| `fixture.html` → `src/main.tsx` | A01–A04 **controlled-fixture** reference console | Synthetic data only, with its own banner. Unchanged apart from the CSP fix below. |

Live code lives in `src/live/` (`api/` typed client and contracts, `domain/` assurance, vocabulary, inventory, lineage and list logic, `session.ts`, `ui/`, `sections/`). Integration status of every DASH section is in `src/live/domain/inventory.ts` and is shown in the UI as *Integration: …*, never as a verification result.

```bash
# Requires the isolated laboratory: product/scripts/lab-up.sh fresh --double  (API on 127.0.0.1:8780)
npm ci
npm run build
npm run preview:live          # live console on http://127.0.0.1:4175 (proxies /api to the loopback API)
npm run test:live             # live browser suite; refuses to run if the backend declares a genuine upstream
npm run preview:fixture       # controlled-fixture reference console on http://127.0.0.1:4173
npm run typecheck:live-core   # strict typecheck of the DOM-free live modules
```

Security properties: the bearer token is held in memory only (a reload signs you out), never in URLs, storage or cookies; every response is decoded against a declared contract; only idempotent reads are retried (at most twice); evidence and packages are offered only as downloads after an in-browser SHA-256 check and are never rendered; the console runs under the product CSP (`script-src 'self'; style-src 'self'`).

**CSP fix (F03-FIND-01).** Under the product's strict `style-src 'self'`, Cytoscape's injected `<style>` was blocked, failing 6 A02 checks. The single rule now ships in `styles.css`, and both HTML entries carry an inert `#__________cytoscape_stylesheet` element so Cytoscape skips the injection.

The F03 session could not reach the npm registry; see `docs/cloud/package-f/f03/F03_ENGINEERING_REPORT.md` for the substitute toolchain (`tools/session/`) and what was and was not verified.
