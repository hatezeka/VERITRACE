# A04 publication record (CLAUDE.A04.PUBLICATION)

This record is part of the candidate commit. It therefore contains **pre-commit** verification only. The clean-checkout regression gate runs against the committed SHA after this file exists, and its results are reported in the returned publication report, not here. **Nothing in this file claims that the clean-commit gate has passed.**

A04 completes a **frontend prototype**: 16 developed sections and 0 planned ones, all over synthetic fixtures. It is not an integrated product. It does not complete P24, P33, P34 or any release gate, and it approves no shared production contract.

## 1. Baseline identity

| Item | Value |
| --- | --- |
| Repository | `hatezeka/VERITRACE`. Visibility confirmed private (`private: true`) through the GitHub API. |
| Branch | `feature/veritrace-frontend` |
| Expected parent | `a44a6a413027700d7f76edba5190c1d0e86d5bbb` (A03 publication) |
| Local HEAD and `origin/feature/veritrace-frontend` before commit | `a44a6a4…` for both. No concurrent remote update was observed. |
| Canonical architecture baseline | `28968c9e35f5a7b7231825e94e3bf8bea0950558` |
| Package C reference | `abc5b7a4b4e5594502e04742524b4d075ae79ffb` (read-only) |

**Protected and research refs** (observed read-only with `ls-remote`, unchanged):

| Ref | Head |
| --- | --- |
| `main`, `feature/veritrace-v0-foundation` | `28968c9e35f5` |
| `research/veritrace-mathematics` | `abc5b7a4b4e5` |
| `research/veritrace-ml` | `800250447c86` |
| `research/veritrace-nlp` | `0326e45d7c8f` |
| `research/veritrace-llm` | `be676d6a07d8` |

No concurrent Codex or B03.01 branch exists on the remote, so none was touched.

**Writable scope used:** `prototypes/frontend/` and `docs/cloud/package-a/a04/` only. The repository-wide diff against `a44a6a4` contains no other path.

## 2. Reviewed file inventory: 322 files

The total is 16 modified tracked files, 305 new files reviewed in the engineering phase, and this record. The engineering report's figures (16 modified, 305 new, 46 screenshots) reconcile exactly with `git status` before this record was added.

### 2.1 Modified existing files (16; 85 insertions, 27 deletions)

| File | Change | Why necessary |
| --- | --- | --- |
| `src/app/sections.ts` | DASH-10/11/12/16 `stage: 'A04'`, plus projection capabilities | The sections are developed; all 16 canonical entries and names are kept |
| `src/app/AppShell.tsx` | `React.lazy` routes for the four sections; footer "16 prototyped, 0 planned" | Lazy loading |
| `src/app/Sidebar.tsx` | Footer `A01–A03` → `A01–A04` | Label |
| `src/app/MockBanner.tsx` | Names `A04-FIX-v1` | Mock boundary |
| `src/sections/CommandSection.tsx` | Drops "(planned)" text; adds links to the four new sections | Navigation |
| `src/sections/SimulatedActionDialog.tsx` | Operation union adds `release` | Simulated report release |
| `src/data/adapters/types.ts` | `DataAdapter extends A04Methods`; `release` operation | Adapter boundary |
| `src/data/adapters/synthetic/syntheticAdapter.ts` | Lazy A04 methods | Keeps A04 fixtures and crypto out of the initial bundle |
| `src/data/adapters/production/unconfiguredProductionAdapter.ts` | 8 A04 methods return `unavailable` | No production source configured |
| `src/styles.css` | `@media print` rules for the A04 print dialog | Print view |
| 6 historical test files | Planned-count and developed-set expectations | See §3 |

### 2.2 New frontend source and tests (36 files, `prototypes/frontend/`)

| Area | Files |
| --- | --- |
| Sections | `src/sections/IndependentVerificationSection.tsx`, `ReportsSection.tsx`, `AuditSection.tsx`, `SystemHealthSection.tsx` |
| Shared components | `src/components/a04/A04.tsx` |
| Domain | `src/domain/a04.ts`, `a04ViewModels.ts`, `src/domain/a04/{bytes,jcs,ed25519,hashchain,merkleProofs,outcomes,verifier,auditChain,exports}.ts` |
| Adapter and fixtures | `src/data/adapters/synthetic/{syntheticA04.ts,a04Fixtures.ts,a04FixtureSet.ts}`, `src/data/adapters/synthetic/a04/{verificationFixtures.json,auditFixtures.json}` |
| Vitest | `src/domain/a04/{verifier,crypto,auditExports}.a04.test.ts`, `syntheticA04.test.ts`, `sections.a04.test.tsx` |
| Playwright | `e2e/a04.spec.ts`, `a04-a11y.spec.ts`, `a04-responsive.spec.ts`, `a04-screenshots.spec.ts` (opt-in), `a04-perf.spec.ts` (opt-in) |
| Reference evidence | `src/test/a04/packageCReference.json` (Package C outputs), `src/test/vectors/sha256_kat.json`, `src/test/vectors/PROVENANCE.json` |
| Generators | `scripts/a04/generate_fixtures.py`, `generate_audit_fixtures.py`, `run_package_c_reference.py` |

### 2.3 Vendored third-party vectors (213 files, `src/test/vectors/third_party/`)

See §4.2.

### 2.4 Documentation (10, `docs/cloud/package-a/a04/`)

- `CLAUDE.A04_ENGINEERING_REPORT.md`
- `A04_RESULTS.json`
- `A04_INTEGRATION_HANDOFF.md`
- `A04_COMPONENT_CATALOG.md`
- `A04_PERFORMANCE_RESULTS.json`
- `A04_PERFORMANCE_RAW.json`
- `A04_VERIFICATION_REFERENCE_RESULTS.json`
- `PACKAGE_A_CUMULATIVE_HANDOFF.md`
- `PACKAGE_A_SECTION_COVERAGE_MATRIX.json`
- this record

### 2.5 Screenshots (46 PNG, `docs/cloud/package-a/a04/screenshots/`)

- desktop 28, tablet 9, mobile 9;
- captured from the final production build;
- synthetic data only.

### 2.6 Excluded or absent

No `node_modules`, `dist`, `test-results`, Playwright report, temporary environment, cache or scratch file is in the candidate; `.gitignore` covers them. The temporary comparison script used for §5 was outside the candidate and was deleted.

## 3. Historical test changes (exact)

Only navigation-count and developed-set expectations changed. Each change carries an in-place `A04 (CLAUDE.A04)` comment giving the A03 value.

| File | Before (A03) | After (A04) |
| --- | --- | --- |
| `src/app/app.test.tsx` (count) | `getAllByText('Planned')` length 4 | `queryAllByText('Planned')` length 0 |
| `src/app/app.test.tsx` (navigation) | Click System Health; assert heading present and planned text present | Click System Health; assert heading **has focus** and planned text absent. The `PlannedSection` component is now tested directly in `sections.a04.test.tsx`. |
| `src/sections/sections.a02.test.tsx` | 12 developed listed, 4 planned | All 16 developed; 0 not developed |
| `src/sections/sections.a03.test.tsx` | Planned `['DASH-10','DASH-11','DASH-12','DASH-16']` | Planned `[]`; added assertion that those four are stage A04 |
| `e2e/a02.spec.ts` | Planned nav count 4 | 0 |
| `e2e/a03.spec.ts` | Planned nav count 4 | 0 |
| `e2e/navigation.spec.ts` | Developed set of 12 | Developed set of 16; console-error assertion over all 16 unchanged |

No security, behavioural or accessibility assertion was removed or weakened. The System Health focus assertion is stricter than the presence assertion it replaces.

Historical findings, including the earlier stale-build and incomplete-run findings in the A01–A03 records, are preserved in those unchanged files.

## 4. Security and licence review (pre-commit)

### 4.1 Secret, path and personal-data scan

All 275 non-image candidate files were scanned.

**Patterns searched:**
- private-key headers;
- API key, secret, password and token assignments;
- GitHub, AWS, Slack and OpenAI-style token prefixes;
- e-mail addresses;
- developer-machine and temporary paths (`/home/`, `/root/`, `/tmp/`, `C:\`, `/Users/`, scratch directories).

**Result:** no match outside the vendored vectors. The only hit is a test title asserting that the fixtures contain no private key material.

**Synthetic signing keys:** the Ed25519 test keys are derived by `scripts/a04/generate_fixtures.py` from public, labelled seed strings ("public test seed – NOT SECRET, NOT A TRUST ANCHOR"). They are deliberately reproducible synthetic laboratory material, not credentials. The fixture JSON contains only public keys, and a test asserts that it contains no private or seed material.

**Package C script:** `run_package_c_reference.py` takes the Package C extraction root as a command-line argument and embeds no host path.

**Screenshots:**
- All 46 contain only chunks `IHDR`/`IDAT`/`IEND` and standard colour chunks; there is no text or EXIF metadata.
- They are captured from the synthetic adapter only. Samples were inspected visually.
- Every page shows the MOCK MODE banner, synthetic identifiers (`TEN-SYN-*`, `PKG-SYN-*`, `SVC-SYN-*`, `PRN-SYN-*`) and the synthetic badge.
- No real incident, identity, key, commitment or telemetry appears.

### 4.2 Third-party material and licences

| Directory | Upstream | Commit | Licence | Files |
| --- | --- | --- | --- | --- |
| `third_party/jcs-cyberphone` | github.com/cyberphone/json-canonicalization (`testdata/input`, `testdata/output`, `LICENSE`) | `32a48195b9b2` | Apache-2.0 (© 2018 Anders Rundgren) | 13 |
| `third_party/merkle-transparency-dev` | github.com/transparency-dev/merkle (`testdata/inclusion`, `testdata/consistency`, `testonly/constants.go`, `LICENSE`) | `29b90f24a06d` | Apache-2.0 (© Google LLC; header retained in `constants.go`) | 198 |
| `third_party/wycheproof-ed25519` | github.com/C2SP/wycheproof (`testvectors_v1/ed25519_test.json`, `LICENSE`) | `c0cfeee06548` | Apache-2.0 | 2 |

**Integrity and redistribution:**
- Every vendored file matches the SHA-256 recorded in `PROVENANCE.json` (213/213).
- At publication review, three files were re-fetched from the upstream commits and found byte-identical: the Wycheproof vector file, a cyberphone output file and a transparency-dev consistency file. All three upstream `LICENSE` files are also byte-identical to the vendored copies.
- None of the three upstream commits has a `NOTICE` file (HTTP 404 at the pinned commit for `NOTICE`, `NOTICE.txt` and `NOTICE.md`).
- The files are unmodified, so Apache-2.0 §4 is met by the included licence copy and the retained notices. Redistribution in this private repository is permitted.

**Other reference material:**
- `sha256_kat.json`: FIPS 180-2 / NIST CSRC SHA-256 examples, transcribed. These are U.S. Government reference values (public domain). The four transcribed values were re-checked at publication review against Python `hashlib` (all 4 match). Separately, the implementation is compared against `node:crypto` on 200 inputs.
- `P04_JCS_VECTORS.json`: the repository's own file, used read-only.
- `packageCReference.json` and `A04_VERIFICATION_REFERENCE_RESULTS.json`: outputs of this repository's Package C at `abc5b7a`, produced by running it read-only. No Package C file is copied or modified.

### 4.3 Dependencies

- `package.json` and `package-lock.json` are identical to `a44a6a4`; no dependency was added, removed or updated.
- `npm ci` from the lock file succeeded.
- `npm audit` found 0 vulnerabilities (exit 0). Zero reported advisories is not proof of complete security.

## 5. Cryptographic verification and comparison limits

### 5.1 Computations and independent expected values

| Computation | Implementation | Independent expected values |
| --- | --- | --- |
| SHA-256 | WebCrypto | FIPS KAT, `node:crypto` (200 inputs), Python fixture digests, Package C |
| RFC 8785 manifest hash | Strict canonicalizer (no `JSON.stringify` substitution) | cyberphone vectors, P04 vectors, Python `rfc8785`, Package C |
| Ed25519 | WebCrypto (no local curve arithmetic) | Wycheproof, `node:crypto`, Python `cryptography` |
| Hash chain | `SHA-256(C_(i-1) ‖ H_M)` | `node:crypto` oracle, Package C |
| RFC 9162 Merkle inclusion and consistency | Leaf `SHA-256(0x00 ‖ H_M)` | transparency-dev vectors, Package C |

**Exact encodings are checked**, in particular:
- the 54-byte Ed25519 message `"VERITRACE/MANIFEST/v1" ‖ 0x00 ‖ H_M`;
- the `0x00` / `0x01` Merkle domain-separation prefixes;
- big-endian sizes;
- digests compared as 32 decoded bytes.

No expected value is generated by the implementation under test.

**Coverage limit:** the browser port covers Engine K's local checks and its disposition rule. It does **not** cover the entire Engine K contract:
- Engines G (provenance) and H (completeness) and custody attestation are not ported (OD-A04-05). Their dimensions are NOT_APPLICABLE or MISSING, never VALID.
- There is no live chain or Registry read.
- The Registry representation remains unresolved (OD-K-6).

### 5.2 Package C comparison (96 recorded runs; not repeated at publication)

The comparison covers 16 packages × 2 policies (`POL-SYN-LOCAL`, `POL-SYN-ANCHORED`) × 3 trust configurations (`TC-SYN-LAB-A`, `TC-NONE`, `TC-SYN-CONFLICT`).

**At the check level (1,632 check cells):**
- **64 not comparable:** `external_chain_identity` and `external_contract_binding` in the 32 `TC-SYN-CONFLICT` runs. The two engines receive different inputs here (see PKG-0013 below). 4 of these cells agree anyway.
- **1,568 comparable:** 1,562 identical, 6 different. All 6 are PKG-SYN-0016 `merkle_inclusion`:
  - in 4 runs, browser `INDETERMINATE/BOUND_EXCEEDED` vs Package C `INVALID/INVALID_PROOF`;
  - in 2 `TC-SYN-CONFLICT` runs, browser `BOUND_EXCEEDED` vs Package C `INDETERMINATE/CONFLICTING_EVIDENCE`.

**At the disposition level, 12 of 96 runs differ:**
- 7 are `POL-SYN-ANCHORED × TC-SYN-CONFLICT` runs (PKG-SYN-0001, 0008, 0009, 0010, 0011, 0013, 0014): browser UNRESOLVED vs Package C FAILED_UNTRUSTED. This comes from the differing external-reference inputs.
- 5 are PKG-SYN-0016 runs: browser UNRESOLVED or FAILED_UNTRUSTED vs Package C FAILED_INVALID or FAILED_UNTRUSTED.

**No difference produces VERIFIED in either engine, and no difference converts a failure into success.** The earlier engineering documents name only the two default-configuration differences (PKG-0013 and PKG-0016). The precise counts above supersede that shorthand; nothing was hidden, because the full per-run evidence is in `A04_VERIFICATION_REFERENCE_RESULTS.json`. Full verifier equivalence is **not** claimed.

### 5.3 PKG-SYN-0016 (scenario `RESOURCE_LIMITED`; default `POL-SYN-LOCAL`, `TC-SYN-LAB-A`)

**The package:** a 65-node inclusion proof for leaf 3 of a tree of size 8, against the trusted root `bd14cb09…`.

**The two results:**
- **Browser:** enforces its 64-node bound **before** any hashing and returns `INDETERMINATE/BOUND_EXCEEDED`, giving disposition UNRESOLVED.
- **Package C:** processes the proof and returns `INVALID/INVALID_PROOF`, giving FAILED_INVALID.

**What the proof actually is:** an RFC 9162 inclusion proof for size 8 has exactly 3 nodes, so this proof is **structurally invalid for its declared tree size as well as oversized**. Package C's INVALID is therefore the more precise classification. The browser's answer is a conservative resource-limit refusal: never success, but less specific. It does not distinguish "invalid" from "too large to evaluate".

**Status:** retained as a documented limitation (OD-A04-03, A04-15 PARTIAL). Not changed during publication. A possible alignment, checking the expected proof length against size and index before the resource bound, is left for Codex and developer decision.

### 5.4 PKG-SYN-0013 (scenario `CONFLICTING_EXTERNAL_REFERENCES`; default `POL-SYN-ANCHORED`, `TC-SYN-CONFLICT`)

**The configuration:** `TC-SYN-CONFLICT` contains:
- two key bindings;
- conflicting Merkle checkpoints for `MB-SYN-0741` at size 8;
- **two** external references: chain 990001, same genesis, contracts `0x1c5bff29…cd7a` and `0xabf2e94a…2dcf`.

**What each engine receives:**
- The **browser** receives both references and reports `external_chain_identity` and `external_contract_binding` as `INDETERMINATE/CONFLICTING_EVIDENCE`, giving UNRESOLVED.
- **Package C** accepts one trusted external reference. `run_package_c_reference.py` passes it only the **first** reference, and it reports these checks as `UNTRUSTED/UNTRUSTED_OBSERVATION`, giving FAILED_UNTRUSTED.

The Merkle conflict is given to both engines, and both report `INDETERMINATE/CONFLICTING_EVIDENCE`.

**Interpretation:** the outcomes come from **different inputs**. They are not a demonstrated algorithmic defect in either engine (OD-A04-04). Both are non-success.

## 6. Trust boundary, import, tamper and section review (verified in source and tests)

### Trust references

- Trust configurations are a separate input from the package; `verifyPackage(text, policy, trustConfig)` takes them separately.
- Package-carried public keys, Merkle roots, chain heads and external observations are recorded as `PACKAGE_ASSERTED` / `UNTRUSTED_OBSERVATION` and never trusted.
- `TC-NONE` never yields VERIFIED; missing references give MISSING or INDETERMINATE.
- Conflicting references are shown as CONFLICTING_EVIDENCE.
- INVALID takes precedence over every positive outcome.
- An imported package cannot add or alter a trust configuration: imports pass only the package text, and the trust picker lists fixed synthetic configurations plus the non-selectable production configuration (`NOT_CONFIGURED`).

### Package import

- **Size limits:** file 2 MiB, refused before reading; evidence 1 MiB; manifest 64 KiB.
- **Structural limits:** JSON depth 12, 2048 members, 1.5 MB strings, 64 proof nodes, 1024 chain entries, 5 s, report 2 MiB.
- **Strict parsing:** strict UTF-8; strict JSON (duplicate keys, BOM, lone surrogates, non-finite numbers); unknown members rejected; unsupported format refused.
- **Handling:** ephemeral; no network (Playwright asserts no foreign request); no HTML, script or URL execution (XSS fixture rendered as text).
- The prototype format is not the P24 encoding.

### Tamper demonstration

1. One byte is changed in a **working copy**.
2. The SHA-256 is actually recomputed and mismatches.
3. The original fixture is re-hashed at every step and stays unchanged (`data-unchanged`); the expected digest never changes.
4. Restoring the bytes restores the matching digest, and re-verification succeeds in the declared scope only.
5. The exported report labels the actual computations separately from fixture-declared values.

The UI states that a matching hash is not factual truth, admissibility or complete provenance, and there is no live anchoring claim.

### Reports

- Real JSON (with content digest), CSV (formula-neutralised) and print exports.
- Each export says "not signed, certified or submitted" and lists its limitations.
- CAP-23-05 is not implemented; the competition dossier is out of scope.

### Audit

- Read-only.
- Projections: FULL (CAP-23-01 read), METADATA_ONLY (observe), CUSTODY_ONLY (CAP-11-01).
- States shown: gap, duplicate, conflict, invalid chain, unavailable, partial.
- Actual chain recomputation in the browser.
- *Continuous without checkpoint* (MISSING) is distinguished from *continuous against a trusted checkpoint*; the checkpoint is synthetic.
- No tamper-proof claim.

### System Health

- `SVC-SYN-*` identities.
- Missing and stale telemetry are never healthy.
- Effective vs reported status.
- Unconfigured or unavailable external integrations.
- Simulated recovery and reconciliation; requests are simulated only, with no operational side effect.
- Frontend rendering is not presented as backend health.

## 7. Acceptance inventory

### Historical engineering results (preserved unchanged)

| Package | Result |
| --- | --- |
| A01 | `A01_RESULTS.json` 28 PASS; reconciled at publication to **24 PASS / 4 PARTIAL** (A01-07, A01-08, A01-16, A01-24) |
| A02 | **32 PASS / 3 PARTIAL** (A02-09, A02-24, A02-31) |
| A03 | **38 PASS / 2 PARTIAL** (A03-29, A03-36) |
| A04 | `A04_RESULTS.json` **42 PASS / 4 PARTIAL** (A04-04, A04-15, A04-25, A04-35) |

### Reconciliation at A04 publication (one reclassification)

| Criterion | Historical | Reconciled | Justification |
| --- | --- | --- | --- |
| A04-42 Dependency security and reproducibility | PASS | **PARTIAL** | Assessed only in this cloud workspace: clean `npm ci`, plus a fresh clone of the exact commit in the same workspace. **No reproduction on an independent machine.** Same rule already applied to A01-24, A02-31 and A03-36. |

**A04 reconciled: 41 PASS / 5 PARTIAL / 0 FAIL / 0 BLOCKED / 0 NOT_VERIFIED.**

No PARTIAL criterion was promoted. A04-15 additionally gains the precise comparison counts in §5.2; its grade is unchanged.

### Cumulative Package A

149 criteria in total (A01 28 + A02 35 + A03 40 + A04 46): **135 PASS / 14 PARTIAL / 0 FAIL**.

The directive expected 136 / 13. The difference is exactly the A04-42 reclassification above.

## 8. Performance evidence

The performance file is `A04_PERFORMANCE_RESULTS.json`, measured on the final engineering build, dist tree sha256 `c8e6655a1b076050d140b2703eeaf0773f225ddf3fe771b128212ea5e4649139`.

**Results:**
- FCP median 128 ms;
- local verification 0.7–1.8 ms per package;
- section navigation 260–584 ms, including a deliberate 250 ms synthetic latency.

These were not re-measured at publication, because no measured source changed: only documents changed after the measurement. The clean-checkout gate re-checks the build digest. The figures are synthetic, mock-mode, single-host values and are not extrapolated to production.

## 9. Cumulative status and open integration obligations (nothing approved here)

`PACKAGE_A_CUMULATIVE_HANDOFF.md` and `PACKAGE_A_SECTION_COVERAGE_MATRIX.json` cover all 16 sections. They distinguish:
- completed frontend views;
- synthetic fixture behaviour;
- genuine local computations;
- missing production adapters (the unconfigured adapter returns `unavailable`);
- unapproved interfaces;
- required backend modules;
- required server-side authorization;
- required integration tests;
- remaining accessibility and reproducibility obligations.

**Still open:**
- **Proposed requirements:** IR-01..IR-52 are proposed and unapproved.
- **Interfaces:** IF-31 is unresolved; IF-28..IF-32 are unapproved.
- **Design decisions:** OD-A04-01..10; OD-K-6; the trust-reference format; the P24 package format (PD-04 / OD-K-2); all earlier OD-A01/A02/A03 decisions.
- **Package limitations:** Package B and Package C limitations; no B03.01 completion is assumed.

## 10. Production limitations

There is:
- no backend, persistence or production adapter;
- no production trust configuration, signed checkpoint or live Registry, chain or BCBCTI read;
- no real telemetry, and no ML, NLP or LLM service integration;
- no server-side authorization (the projection is presentation-only);
- no manual or assistive-technology accessibility audit, and no WCAG conformance claim;
- no reproduction on an independent machine.

## 11. Pre-commit verification results (actual, working tree, 2026-12-06)

The full in-place regression ran from `prototypes/frontend/` starting 2026-12-06T17:24Z: Node v22.23.5, npm 10.9.9, after `rm -rf node_modules dist`.

| Step | Result | Exit |
| --- | --- | --- |
| `npm ci` | OK | 0 |
| `npm run typecheck` | OK | 0 |
| `npm run build` | dist tree `c8e6655a…49139` | 0 |
| `npx vitest run` | 18 files, 499 passed / 499 | 0 |
| `npx playwright test --trace off` | 461 passed, 279 skipped, 0 failed, 0 flaky | 0 |
| `npm audit` | 0 vulnerabilities | 0 |

**Test split:**
- **Vitest:** A01 116, A02 96, A03 91, A04 196.
- **Playwright:** A01 72, A02 110, A03 142, A04 137.

**Skips (all expected):**

| Group | Opt-in screenshots | Opt-in perf | Desktop-only accessibility | Total |
| --- | --- | --- | --- | --- |
| Historical | 183 | 3 | 4 | 190 |
| A04 | 84 | 1 | 4 | 89 |

That is 279 expected skips and 0 unexpected.

**Separate runs on the same build, not counted as functional tests:**
- opt-in A04 screenshot capture: 46 passed, exit 0;
- perf run: 1 passed, exit 0.

**Changes after this run** were documentation only, under `docs/cloud/package-a/a04/`: the engineering report, results, performance summary and this record. The clean-commit gate must confirm the same counts on a fresh checkout of the committed SHA. Its results are reported separately.
