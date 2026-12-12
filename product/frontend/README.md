# VERITRACE frontend

This directory builds **two separate applications** from one source tree. They never share data.

| Entry | Application | Data source |
| --- | --- | --- |
| `index.html` → `src/live/main.tsx` | **Live product console** | The VERITRACE product API (`/api/v1`, `/health`) on loopback, with every response decoded against a declared contract. No fixture module is reachable from this bundle; `tools/session/check-separation.mjs` enforces this. |
| `fixture.html` → `src/main.tsx` | **Controlled-fixture reference console** (A01–A04) | Synthetic data only, behind a permanent *MOCK MODE* banner. It is used for design and accessibility regression, not as product evidence. |

The live console shows what the backend actually returns. Where a section has no backend yet, it shows no data,
names the missing dependency and links to the fixture console. It never falls back to synthetic data.

## Requirements

- Node.js 22.12 or later, and npm 10.
- For the live console: a running product API. In the isolated laboratory, start it from `product/`:
  ```bash
  export LAB_DIR="$(mktemp -d)"
  scripts/lab-up.sh fresh --double       # API on http://127.0.0.1:8780, TEST DOUBLE Registry (labelled)
  cat "$LAB_DIR/credentials.json"        # laboratory users for signing in
  ```
  `scripts/lab-up.sh fresh --registry <url> --rpc <url>` connects to a Registry and chain you run yourself. See
  `REVIEWERS.md` at the repository root.
- For browser tests: Chromium for Playwright (`npx playwright install chromium` once).

## Commands (run from `product/frontend/`)

```bash
npm ci
npm run dev                # live console on http://127.0.0.1:5173; /api and /health proxied to 127.0.0.1:8780
npm run build              # typecheck and production build into dist/
npm run preview:live       # built live console on http://127.0.0.1:4175 under the product CSP
npm run preview:fixture    # fixture reference console on http://127.0.0.1:4173
npm test                   # Vitest unit, contract and component tests
npm run test:live          # live browser suite (refuses to run if the backend declares a genuine upstream)
npm run test:e2e           # fixture-console Playwright suite (desktop, tablet, mobile)
npm run typecheck:live-core
```

Set `VERITRACE_API_ORIGIN` to point the development server at another **loopback** API origin. The preview
server refuses non-loopback API URLs.

## Live console: integration status of the 16 sections

The single source of truth is `src/live/domain/inventory.ts`. The UI shows it as *Integration: …*, never as a
verification result.

| Status | Sections |
| --- | --- |
| `LIVE_LABORATORY` | DASH-09 Registry, DASH-10 Independent Verification |
| `PARTIALLY_INTEGRATED` | DASH-01 Command, DASH-02 Evidence Vault (with nested Forensics), DASH-03 Evidence Provenance, DASH-04 Chain of Custody, DASH-05 Incident Management, DASH-06 SOC, DASH-07 Threat Intelligence, DASH-11 Reports, DASH-12 Audit, DASH-15 Users and Roles, DASH-16 System Health |
| `BACKEND_UNAVAILABLE` | DASH-08 Artificial Intelligence, DASH-13 Assets, DASH-14 Organizations |

Some product routes are callable through the API but are not yet bound in the console. These include the SOC
event query (`POST /api/v1/soc/events:query`), the CTI collection browse, version-history and observable-search
routes, the TAR Profile registration (`POST /api/v1/registry/profiles/{name}`) and the BCBCTI submission routes
(`POST /api/v1/cti/objects/{key}/bcbcti-submissions`, `GET /api/v1/bcbcti/submissions/{id}`, and its
`approval`, `dispatch` and `status-tracking` actions), and the v6 analysis routes: NLP extraction
(`POST /api/v1/ai/nlp/evidence/{id}/extract`, `GET /api/v1/ai/nlp/jobs/{job}`) and the ML model lifecycle and
inference (`GET /api/v1/ai/ml/models`, `POST /api/v1/ai/ml/models/{id}/{ver}/transitions`, `.../infer`,
`GET /api/v1/ai/results/{job}`). DASH-08 Artificial Intelligence therefore still shows `BACKEND_UNAVAILABLE`.

## Security properties of the live console

- The bearer token is held in memory only, so a reload signs you out. It never appears in URLs, storage or
  cookies.
- Every response is decoded against a declared contract.
- Only idempotent reads are retried, at most twice.
- Evidence and packages are offered only as downloads, after an in-browser SHA-256 check. They are never
  rendered.
- The console runs under the product CSP (`script-src 'self'; style-src 'self'`). Cytoscape's stylesheet ships in
  `styles.css`, and both HTML entries carry the inert `#__________cytoscape_stylesheet` element, so no inline
  style is injected.
- Sections render only for operations the server grants to the signed-in principal (`visibleWith`). Hiding a
  section is not authorization: the API enforces every permission itself.

## Fixture reference console (A01–A04)

- The yellow **MOCK MODE** banner cannot be dismissed. It includes a scenario selector: nominal, empty, partial,
  unavailable, error and slow.
- The tenant and role selectors in this console are a **presentation-layer simulation**. They are not
  authentication, tenant isolation or authorization.
- Mock actions only record a simulated request in memory. Fixtures are deep-frozen.
- Opt-in evidence runs (`CAPTURE_SCREENSHOTS=1`, `MEASURE_PERF=1`) write to `docs/cloud/package-a/`.

## Structure

```text
src/live/            live console: api/ (typed client, contracts, endpoints), domain/ (assurance, vocabulary,
                     inventory, lineage, lists), session.ts, ui/, sections/
src/app, src/sections, src/components, src/domain, src/data
                     fixture reference console and shared design system
e2e/                 Playwright specs: live-*.spec.ts (live console), a0x-*.spec.ts and others (fixture console)
tools/               preview server (loopback-only proxy with the product security headers), inventory export,
                     session substitutes used where the npm registry was unreachable
```

## History

- **A01–A04** built the controlled-fixture prototype.
- **F03 (MEC04.02)** turned it into the live product console. See
  `docs/cloud/package-f/f03/F03_ENGINEERING_REPORT.md`.
- **Later work** connected incidents, SOC and threat-intelligence views (`docs/evidence/CLOUD_CLOSEOUT`,
  `docs/evidence/VSCODE`).
