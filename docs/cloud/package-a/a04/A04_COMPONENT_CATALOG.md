# A04 component catalog additions

These components extend the A01–A03 catalogs (`../a01`, `../a02`, `../a03`), which are unchanged.

- **Shared A04 components:** `prototypes/frontend/src/components/a04/A04.tsx`.
- **Verification domain:** `src/domain/a04/`.
- **Vocabularies:** `src/domain/a04.ts`.
- **Section-local components:** `src/sections/{IndependentVerification,Reports,Audit,SystemHealth}Section.tsx`.

They are presentation interfaces only and define no backend response format. Untrusted values are parsed against vocabularies with `parseToken`; an unrecognised token renders as *Unrecognised value* and is never coerced. All text renders as React text: there is no `dangerouslySetInnerHTML`, and no URL is resolved from data. Status is never shown by colour alone; every badge has an icon and a text label.

## Verification domain (`src/domain/a04/`, browser port of Package C Engine K, commit abc5b7a)

| Module / function | Rule | Independent test basis |
| --- | --- | --- |
| `bytes.sha256`, `parseDigest`, `digestsEqual` | WebCrypto SHA-256. Digests are compared as 32 decoded bytes; any other width is refused. | FIPS 180-2 KAT (`sha256_kat.json`) and `node:crypto` on 200 inputs |
| `jcs.parseStrict`, `canonicalize`, `jcsSha256` | RFC 8785 with a strict parser: rejects duplicate keys, BOM, lone surrogates, invalid UTF-8, non-finite numbers and silently rounded integers, and is bounded in depth, members, string length and total size. Objects have no prototype. **No `JSON.stringify` substitution.** | cyberphone vectors (6), repository `P04_JCS_VECTORS.json`, Python `rfc8785` |
| `ed25519.verifyManifestSignature` | Ed25519 over `"VERITRACE/MANIFEST/v1" ‖ 0x00 ‖ H_M` (54 bytes) using platform WebCrypto only; there is no local curve arithmetic. An unsupported platform gives INDETERMINATE / PLATFORM_UNSUPPORTED, never VALID. | Wycheproof (all valid and invalid cases; 29 "acceptable" cases recorded), `node:crypto` signatures, Python `cryptography` fixture signature |
| `hashchain.verifyChain` | `C_i = SHA-256(C_(i-1) ‖ H_Mi)` from a zero genesis. VALID only against an independently trusted head and length. | `node:crypto` oracle |
| `merkleProofs.verifyManifestInclusion`, `verifyConsistencyCheck` | RFC 9162 inclusion and consistency, VERITRACE leaf `SHA-256(0x00 ‖ H_M)`. Bounded to 64 proof nodes. A root is VALID only against a trusted checkpoint. | transparency-dev vectors (roots, inclusion, consistency; one documented stricter case as in Package C), generated proofs up to 12 leaves |
| `verifier.verifyPackage` | Deterministic check order: format → manifest → raw → signature → Merkle → consistency → chain → not-ported → external → live. Producer assertions are recorded and ignored. Package-carried keys, roots, commitments and observations are never trusted. | 96 Package C reference runs (16 packages × 2 policies × 3 trust configurations), compared check by check |
| `verifier.composeDisposition` | INVALID › UNTRUSTED › MISSING / UNAVAILABLE / INDETERMINATE › all VALID. No applicable required check → INDETERMINATE_NO_APPLICABLE_REQUIRED_CHECK. Unreadable input → FAILED_INPUT. | Recomposed from substituted reference checks |
| `verifier.DIMENSIONS`, `dimensionOutcome` | Ten independent dimensions: content, manifest, signature, key trust, chain, Merkle, external, provenance, custody, completeness. Per-dimension precedence is INVALID › UNTRUSTED › INDETERMINATE › UNAVAILABLE › MISSING › VALID › NOT_APPLICABLE. **No aggregate score.** | verifier.a04 |
| `auditChain.verifyAuditSegment` | Prototype audit model: `entryDigest = SHA-256(JCS(entry without integrity))`, `head_i = SHA-256(head_(i-1) ‖ entryDigest_i)`. Classes in precedence order: UNAVAILABLE › INVALID_CHAIN › CONFLICT › GAP › DUPLICATE › PARTIAL_PROJECTION › CONTINUOUS_AGAINST_CHECKPOINT (VALID) / CONTINUOUS_NO_CHECKPOINT (MISSING). Scope note is always shown; never "tamper-proof". | Python-generated digests (`generate_audit_fixtures.py`) |
| `exports.buildReport`, `toCsv`, `csvCell` | JSON envelope = content + SHA-256 over the RFC 8785 content (disclaimer included) + runtime metadata outside the digest. CSV is CRLF with every cell quoted; `= + - @ TAB CR` leading cells get an apostrophe. 2 MiB cap. | auditExports.a04 (independent digest, determinism, injection) |
| `a04.effectiveHealth` | NOT_CONFIGURED → NO_TELEMETRY → invalid or future timestamp = UNKNOWN → STALE → reported ENT-HEALTH status (an unrecognised status is UNKNOWN). Missing or stale telemetry is never healthy. | sections.a04 |

## Shared components (`src/components/a04/A04.tsx`)

| Component | Interface (props) | Behavior and accessibility | Tests |
| --- | --- | --- | --- |
| `A04BasisChip` | `basis: unknown` | Dashed chip naming the value source: actual computation, trusted-configuration comparison, policy, not evaluated, fixture-declared, simulated, not configured, unavailable or pending (`data-a04-basis`). | sections.a04, e2e |
| `A04Boundary` | `children` | Synthetic-fixture boundary statement (A04-FIX-v1) at the top of every A04 section | e2e |
| `DispositionBanner` | `report: VerificationReport` | Overall outcome with SM-02 run state. Uses `role="alert"` for failures and `status` otherwise. States "precedence rule, not a score". | sections.a04, e2e |
| `DimensionGrid` | `checks`, `highlight?: Set` | Ten dimension cards with outcome badges and their contributing checks. Highlighted cards carry `data-affected="true"` and a text "(affected)". | e2e tamper |
| `CheckTable` | `checks`, `caption?` | Accessible table: check, outcome, reason, basis, detail and observed values | sections.a04 |
| `ExportControls` | `name`, `content()`, `csv?()`, `printTitle`, `printBody()` | Download JSON / CSV and Print view. Results are announced through toasts. Says "not signed, certified or submitted". | e2e reports |
| `PrintView` | `title`, `onClose`, `children` | Modal dialog (focus trapped, Escape returns focus). `window.print()` prints only the dialog (`body.a04-printing` print CSS). | e2e a11y |
| `OutcomePill` | `outcome: unknown` | Check outcome or disposition badge; `null` renders "No outcome claimed" | sections.a04 |

## Section-local components

| Section | Components |
| --- | --- |
| DASH-10 | `PackageList`, `PackageDetail` (policy and trust pickers; production trust shown and not selectable), `ImportView` (size refused before reading, strict UTF-8, ephemeral), `TamperDemo` (ten steps on a working copy; the original is re-hashed every step, `data-unchanged`), `TrustView`, `PlatformNote` |
| DASH-11 | `ReportList` (URL-backed search, category, state and date filters; pagination of 10), `ReportDetail` (versions nav, claims with cross-links, limitations, sources, history, export, simulated workflow), `CategoryLabel` |
| DASH-12 | `EntryList` (filters, pagination of 15, projection note, page export), `SegmentList`, `EntryDetail` (digest recomputed, `data-digest-match`), `SegmentDetail` (class, findings, per-entry table, export) |
| DASH-16 | `Overview` (counts by effective state, not a score; component table; recovery card), `ServiceDetail` (effective vs reported status, age, freshness bound, dependencies, metrics, history, simulated requests), `EffectiveBadge` |

`SimulatedActionDialog` (A01) now also accepts operation `release`.
