# F03 publication report

Directive F02/F03.PARALLEL.PUBLICATION · 2026-12-08 · Package **F03** (P33 frontend) · Session branch **`feature/veritrace-f03-product-frontend`**

This session holds the F03 package only. The F02 package and branch `feature/veritrace-f02-ai-integration` were not read, modified or published.

## 1. Identity

| Item | Value |
|---|---|
| Baseline (parent of the first F03 commit) | `b70c1af0ba56bfada13df6faade7bfa9e3a850ef` (MEC04.02, `claude/hopeful-ramanujan-wxxgeb`); `product/` tree `dfb7b9c4973a6e4ac2344c5374614d3c76848a21`, verified |
| A01–A04 source identity | `feature/veritrace-frontend` @ `25e2f4cb1f4e4f5a7f584fdad79c97e4aef4a8e4`, `prototypes/frontend` tree `f9b23a5f6677381ee879ae29f6a327fe0208d1f0` (362 files) |
| Commit 1 | `7eb043c94ac9c5e5b6a1a669664ddf93bb7ecf37`: A01–A04 imported unchanged; `HEAD:product/frontend` = `f9b23a5f…` (identical to the reference tree) |
| Commit 2 | `f30b33fb8813e9c02cb7be1764f938de7bf757f2`: F03 frontend; `product/frontend` tree `f61b289ad294d8cd3fc0f7d0332c65867612cfea` |
| Commit 3 | This report and the records; its SHA is returned by remote verification, since a commit cannot contain its own hash |
| MEC05 read for requirements | `ce489385145c542d5632a876d0c9be9d9988379d`, read-only; not merged and not integrated |
| Pre-publication archive | `VERITRACE-F03-uncommitted-worktree.tar.gz`, SHA-256 `ecd688228285f0293533675b1c9456d112959f6a904473d338c4287dd83e63db`; 452 entries, byte-identical to the tree before the publication changes |
| Publication-candidate checkpoint | `F03-publication-candidate-checkpoint.tar.gz` (local, 454 files), SHA-256 `aa713b821a3c51777f90048058e06ae55cb380dcfabd44a5aee9b07bdad0dfdf`. After commit 2, the working tree was verified byte-identical to it. |

## 2. Published file inventory

All paths are new. No file outside these two trees was added or changed, and `git diff b70c1af -- ':!product/frontend' ':!docs/cloud/package-f/f03'` is empty.

**`product/frontend/`: 416 files**

- **362 reference files**, imported unchanged in commit 1.
- **7 reference files modified** in commit 2:
  - `index.html`: now the live entry; the prototype entry moved verbatim to `fixture.html`, plus the CSP marker.
  - `src/styles.css`: Cytoscape container rule (F03-FIND-01).
  - `vite.config.ts`: two entries and the loopback API proxy.
  - `playwright.config.ts`: the reference suite serves the fixture console under the product CSP and ignores live specs.
  - `package.json`: description and 4 scripts only; dependencies unchanged; `package-lock.json` unchanged.
  - `tsconfig.json`
  - `README.md`: F03 section.
- **54 files added** in commit 2:

| Area | Files |
|---|---|
| `src/live/api/` | `client.ts`, `client.test.ts`, `decode.ts`, `decode.test.ts`, `endpoints.ts`, `schemas.ts`, `schemas.test.ts`, `__contract__/mec0402-samples.json` (redacted laboratory responses) |
| `src/live/domain/` | `assurance.ts` (+ test), `inventory.ts` (+ test), `lineage.ts` (+ test), `lists.ts` (+ test), `vocabulary.ts` |
| `src/live/sections/` | `AuditLive`, `CommandLive`, `EvidenceLive`, `HealthLive`, `NotAuthorized`, `ProvenanceLive`, `RegistryLive`, `ReportsLive`, `UnconnectedSection`, `UsersLive`, `VerificationLive` (`.tsx`) |
| `src/live/ui/` | `core.tsx`, `LiveApp.tsx`, `LiveShell.tsx`, `LoginView.tsx` |
| `src/live/` | `main.tsx`, `session.ts`, `session.test.ts` |
| `e2e/` | `live-console.spec.ts`, `live-helpers.ts`, `live-perf.spec.ts` |
| root | `fixture.html`, `playwright.live.config.ts`, `tsconfig.live-core.json` |
| `tools/` | `preview-server.mjs`, `export-inventory.mjs` |
| `tools/session/` | `setup.mjs`, `build.mjs`, `build-unit.mjs`, `bundle-size.mjs`, `check-separation.mjs`, `playwright.{unit,live,regression}.config.mjs`, `shims/{vitest,recharts,playwright-test}.mjs` |

**`docs/cloud/package-f/f03/`: 40 files**

- 15 records: `F03_ENGINEERING_REPORT.md`, `F03_REQUIREMENT_TRACEABILITY.json`, `F03_ACCEPTANCE_MATRIX.json`, `F03_DASHBOARD_INVENTORY.json`, `F03_API_INTEGRATION_MATRIX.json`, `F03_FRONTEND_SECURITY_RESULTS.json`, `F03_ACCESSIBILITY_RESULTS.json`, `F03_BROWSER_TEST_RESULTS.json`, `F03_PERFORMANCE_RESULTS.json`, `F03_REGRESSION_RESULTS.json`, `F03_BACKEND_REQUIREMENTS.md`, `F03_DEMONSTRATION_READINESS.md`, `F03_MASTER_ENGINEERING_HANDOFF.md`, `F03_MEC05_INTEGRATION_REQUIREMENTS.md`, `F03_PUBLICATION_REPORT.md`
- `SHA256SUMS`
- `tools/generate_f03_records.py`
- `evidence/`:
  - `inventory-export.json`, `bundle-size.json`, `live-bundle-separation.json`
  - `test-results/`: `unit-tests.json`, `live-e2e.json`, `regression-e2e.json`, `live-perf.json`, `build-manifest.json`, `session-toolchain.txt`, `backend-e2e-workflow-test-double.txt`, and `live-bundle-separation.json` from the original 01:59 run, kept as history; the current check is `evidence/live-bundle-separation.json` (8 in total)
  - `screenshots/`: 12 PNG

The exact per-file inventory with SHA-256 is `SHA256SUMS`, which covers every published file under both trees except itself.

Publication-time correction: the backend workflow evidence was saved as `.log`, which the repository's root `.gitignore` (`*.log`) excludes, so it was absent from the earlier manifest and the pre-publication archive. It is published as `evidence/test-results/backend-e2e-workflow-test-double.txt` (content unchanged) rather than force-added past the project's ignore rules.

Not published, by design (gitignored or outside the repository): `node_modules/`, `dist/`, `test-results/`, the two local archives, and laboratory credentials under `/var/tmp/veritrace-lab`.

## 3. Regression results on the publication candidate

The candidate is the tree of commit 2 plus these records. The isolated laboratory was recreated with `lab-up.sh fresh --double`, upstream TEST DOUBLE.

| Suite | Unique tests | Result | Exit |
|---|---|---|---|
| Backend e2e workflow (TEST DOUBLE) | 42 steps | 42 passed, 0 failed | 0 |
| Strict `tsc` over DOM-free live modules | — | no errors | 0 |
| F03 unit tests | 75 | 75 passed | — |
| A01–A04 DOM-free unit tests | 327 | 326 passed; **1 not runnable** (`vi.resetModules`, refused by the session adapter; not a pass) | 1 |
| F03 live browser suite | 39 | **38 passed**; 1 opt-in skip (perf, run separately: passed) | 0 |
| A01–A04 browser regression | 422 executions | 151 passed, 0 failed, 271 opt-in skips (screenshot/perf) | 0 |

**Historical failures and corrective iterations are preserved** in `F03_BROWSER_TEST_RESULTS.json` and `F03_REGRESSION_RESULTS.json`:

- the F03-FIND-01 CSP failures (6);
- the 5 failures of the first live run (four test-side defects and the F03-FIND-04 focus defect);
- the 403→404 correction.

**Not executed — and not represented as passed:**

- Vite build
- full TypeScript check including TSX
- ESLint
- `npm audit`
- axe accessibility suites (318 executions)
- 5 jsdom component-test files (172 of the 499 historical Vitest tests)
- 1 DOM-free reference test (`vi.resetModules`)

Substitute-tool results (`tools/session/`) are **not** standard-build qualification.

## 4. Evidence manifest status

| Manifest | Status |
|---|---|
| Pre-publication `SHA256SUMS` (451 entries) | Verified before publication changes |
| Archive digest | `ecd68822…3e63db` verified; contents byte-identical to the pre-publication tree |
| Publication `SHA256SUMS` | Regenerated for this commit; `sha256sum -c` passes (checked before commit and from the pushed remote) |
| Record generation | `tools/generate_f03_records.py` regenerates all JSON records from `evidence/`; a re-run produces no diff |

## 5. Security and licence review

- **Credentials and keys:** all 456 published files (the 455 manifest entries plus `SHA256SUMS`, including the renamed backend evidence) were scanned for:
  - the 16 laboratory secret values (principal passwords and `secrets.env` values) and the laboratory data path;
  - private-key headers, GitHub, AWS and Slack token formats, and long bearer literals;
  - secret-like assignments.

  Result: 0 secrets. One false positive, a test field literally named `secret` holding a fake path. The contract sample's token is the literal `REDACTED-NOT-A-TOKEN`, and the server path in it is a placeholder. Screenshots show only laboratory usernames and synthetic laboratory data; the sign-in screenshot has empty fields.
- **Restricted datasets:** none. No B03 holdout or private evaluation material was used. Contract samples are TEST DOUBLE laboratory responses.
- **Licences:**
  - `package-lock.json` is unchanged and lists 197 packages: MIT 152, MPL-2.0 14, ISC 14, Apache-2.0 8, BSD-3 3, BSD-2 2, BlueOak-1.0.0 2, 0BSD 1, MIT AND ISC AND BSD-3 1.
  - The runtime (non-dev) packages are MIT, ISC and BSD only. The MPL-2.0 packages are dev-only build tooling.
  - No GPL, AGPL, SSPL, BUSL or non-commercial licences.
  - The frontend is `private`/`UNLICENSED`, as in A01–A04; the repository has no LICENSE file.
  - No fonts or third-party binaries are committed. The session shims are original and contain no third-party code; they resolve host packages at run time and are not committed.
- **Frontend findings:** F03-FIND-01 and F03-FIND-04 fixed. F03-FIND-02 (server path in verify report) is mitigated in the console, but the **backend correction obligation stays open as BR-F03-04**, unchanged in MEC05 at `veritrace_verify/core.py:604`. F03-FIND-03 is documented.
- **CSP:** strict `script-src 'self'; style-src 'self'` everywhere the console is served. No directive was relaxed (engineering report §11).
- **Genuine external writes:** 0. No Registry TAR, STIX submission or blockchain transaction was made. The browser suite refuses to run against a backend declaring a genuine upstream.

## 6. Remaining unverified obligations

1. Canonical `npm ci && npm run typecheck && npm run build && npm test && npm run test:e2e && npm run test:live` (Master Engineering, handoff step 2).
2. ESLint, `npm audit` and F04 dependency qualification.
3. The axe suites and a manual or independent accessibility review (P38).
4. MEC05 integration per `F03_MEC05_INTEGRATION_REQUIREMENTS.md`, after the integrated MEC05+F04 candidate and the AD-F03-01 placement decision.
5. Backend requirements BR-F03-01 to BR-F03-14, especially BR-F03-02 (serving) and BR-F03-04 (path exposure).
6. Genuine runtime qualification: no genuine upstream was available, and genuine evidence (BR-F03-09) is unpublished.
7. Browser-verifier format alignment (BR-F03-14). Browser-vs-CLI agreement is not verified. Browser checksum agreement is not authenticity.
8. Formal P33 acceptance: **NOT PASSED** (64 scenarios: 16 PASS, 14 PARTIAL, 28 BLOCKED, 6 NOT_VERIFIED). No canonical phase acceptance is claimed.

## 7. Integration handoff

`F03_MASTER_ENGINEERING_HANDOFF.md`, including its "Publication update" section with exact verification commands, plus `F03_BACKEND_REQUIREMENTS.md` and `F03_MEC05_INTEGRATION_REQUIREMENTS.md`.

## 8. Publication controls

- Push without force to `feature/veritrace-f03-product-frontend` only; the remote branch did not exist before publication.
- No merge and no pull request.
- `main`, `feature/veritrace-v0-foundation`, MEC04/MEC04.02, MEC05 (`ce489385`), F02, F04 and every other branch were only read, or not touched.
