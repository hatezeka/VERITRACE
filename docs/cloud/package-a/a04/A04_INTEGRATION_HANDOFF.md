# A04 integration handoff (for Codex review; nothing here is approved)

This covers DASH-10 Independent Verification, DASH-11 Reports, DASH-12 Audit and DASH-16 System Health. The views read only through the `DataAdapter` interface (`prototypes/frontend/src/data/adapters/types.ts`). A04 extends it with 8 methods (`A04Methods`, `src/data/adapters/synthetic/syntheticA04.ts`):

- **Verification:** `getVerificationCatalog`, `getVerificationPackage`
- **Reports:** `listReports`, `getReport` (key `id` or `id@version`)
- **Audit:** `listAuditEntries`, `getAuditEntry`, `getAuditSegment`
- **Health:** `getSystemHealth`

The synthetic adapter serves A04-FIX-v1 and loads on first use, like A03. The unconfigured production adapter returns `unavailable` for all 8 methods; this is tested.

**No endpoint, wire format, database field or API path is defined here.** The method shapes are prototype view models (`src/domain/a04ViewModels.ts`), and field names are a Codex decision. This package approves none of the following:

- IF-28, IF-29, IF-30, IF-31 or IF-32;
- the P24 package format (PD-04, OD-K-2);
- a trusted-reference format;
- the Registry checksum representation (OD-K-6).

The canonical interface register (`docs/product/INTERNAL_INTERFACE_SPECIFICATION.md`, sha256 `6cd196c6…e7e0d`) is unchanged.

## 1. Canonical requirements the views rely on (quoted, not extended)

| Canonical ID | What the frontend depends on | Where used |
| --- | --- | --- |
| IF-28, CAP-22-01..03 | Runs local and external checks without producer verdict authority. Takes an exact package with an independently configured trust/policy. Returns per-check statuses and a process disposition. Invalid, missing, untrusted, unavailable and indeterminate stay distinct. Bounded input sizes. | DASH-10 (browser port of Engine K) |
| INDEPENDENT_VERIFIER_SPECIFICATION | Deterministic check sequence, outcome table and composition rule (INVALID › UNTRUSTED › unresolved › verified-in-declared-scope) | `composeDisposition`, `DispositionBanner` |
| SM-02 | Verification run states CREATED, LOCAL_CHECKED, EXTERNAL_PENDING, COMPLETED, FAILED, ABORTED | `RUN_STATE` badge |
| IF-29, CAP-23-02 | Exact package slice for a bound recipient grant. Recipient grant does not expose source tenant listing. | Package catalogue scope (recipient: EV-SYN-000310@3 only) |
| IF-30, CAP-23-01/03/05 | Versioned report/audit projection. Read scope and redaction enforced per included reference. Approval required for consequential publication. Publication versioned, never overwritten. Missing evidence reported as incomplete or withheld. | DASH-11 and DASH-12 |
| ENT-REPORT | Lifecycle draft / reviewed / released / withdrawn / superseded; type product / audit / submission | `REPORT_STATE`, category → type mapping |
| ENT-AUDIT | Append-only; actor, action, purpose, policy, correlation, evidence reference, time, outcome | Audit entry fields |
| IF-32, CAP-24-01/02/04 | Sanitized readiness status with no evidence payload. A restore without application-consistent proof is held or blocked. Separated approval. | DASH-16 |
| ENT-HEALTH | ok / degraded / unavailable / unknown; stale labelled separately | `HEALTH_STATUS`, `effectiveHealth` |
| IF-17, CAP-24-02 | Outbox and job effects; uncertain external writes reconcile | Outbox and reconciliation components |
| IF-31, CAP-23-04 | Scoped projection per DASH ID. Hidden data absent from counts and search. Sanitized, differentiated states. | All four sections |

## 2. Proposed frontend needs (pending Codex approval)

These continue the A01–A03 numbering. IR-01 to IR-37 remain pending and unchanged.

| ID | Proposed need | Maps to | Open point |
| --- | --- | --- | --- |
| IR-38 | **Verification package delivery.** The exact package bytes as one immutable object, with an advertised format identifier, file digest and size. The UI verifies bytes, never a parsed server view. | IF-28, IF-29 | Package encoding (PD-04, OD-K-2). The prototype uses `veritrace-a04-prototype-package/0` (OD-A04-01). |
| IR-39 | **Trust configuration, separate from the package.** Delivered or selected independently of the package: key bindings (key reference, tenant, purpose, public key), trusted Merkle checkpoints (batch, size, root), trusted chain checkpoints (stream, epoch, length, head) and external references, each with its basis. The production configuration is **not configured**, and the UI must show that. | IF-28 | Trust-reference format; who signs and distributes it. The prototype uses synthetic `TC-SYN-*` labelled as laboratory roots. |
| IR-40 | **Verification policy.** Policy ID and version, required checks, signing purpose, and the approved Registry representation (`null` today) | IF-28 | Policy registry and versioning; OD-K-6 |
| IR-41 | **Verification run record.** Run ID, SM-02 state and history, verifier identity and version, policy, trust configuration, trust assumptions, and per-check {check, outcome, reason, basis, observed}. Also: disposition, ignored producer assertions, computed manifest digest and package digest, with timings kept **outside** the reproducible content. Prior runs are kept; new observations create linked runs. | IF-28, SM-02 | Whether a server-side run is stored or the client run is authoritative for the recipient |
| IR-42 | **Verifier resource bounds** advertised with the package. Prototype values: file 2 MiB, evidence 1 MiB, manifest 64 KiB, JSON depth 12, 2048 members, 64 proof nodes, 1024 chain entries, 5 s, report 2 MiB. Any exceeded bound gives INDETERMINATE / BOUND_EXCEEDED, never success. | IF-28, IF-31 | Server and client bounds must agree; Package C uses wider bounds (OD-A04-03) |
| IR-43 | **External observation channel,** kept separate from the package. Chain identity and contract binding come only from an approved independent reader (Registry/RPC). A package-carried observation is always PACKAGE_ASSERTED. Several disagreeing references give CONFLICTING_EVIDENCE. | IF-15, IF-16, IF-28 | OD-A04-04 differs from Package C (first reference only); live-read contract undefined |
| IR-44 | **Report record per exact version.** ID, version, title, canonical type, state, tenant, capability, and preparer / reviewer / approver principals. Also: created and updated times, summary, claims (text, reference {section, id, version}, outcome, basis, qualification), limitations, sources, supersedes / supersededBy, withdrawal reason and state history. Drafts and reviewed versions are visible to participants only. | IF-30, ENT-REPORT | Report category vocabulary (OD-A04-06); draft visibility (OD-A04-09) |
| IR-45 | **Report export service** or contract: canonical JSON content with a content digest over RFC 8785 text, runtime metadata outside the digest, CSV with formula neutralisation, and a mandatory disclaimer. A signed or certified export needs a separate approved signing and attestation flow. | IF-30 | Whether exports are client-generated (prototype) or server-generated and signed |
| IR-46 | **Report workflow actions** (prepare, review, approve, release) routed to the domain operation. Each carries the SoD subject (preparer) so self-approval is refused. CAP-23-05 competition dossier excluded. | IF-30, IF-31, CAP-23-02/03 | Release approval binding a digest (IF-29) |
| IR-47 | **Audit entry projection:** audit ID, tenant, time, actor principal and role, action, target, purpose, policy, outcome kind (RECORDED / ATTEMPTED / DENIED / FAILED / SIMULATED), correlation ID, before/after references and integrity references. Field redaction is per projection: FULL (CAP-23-01 read), METADATA_ONLY (observe) and CUSTODY_ONLY (CAP-11-01). | IF-30, ENT-AUDIT | Redaction rules per role (OD-A04-09); outcome-kind vocabulary is a prototype token set |
| IR-48 | **Audit segment and checkpoint:** stream, segment ID, declared length, availability, entries with their integrity references, and an independently trusted checkpoint (length, head, signer). The production encoding and chain scope are undefined (OD-A04-07). | IF-30 | Checkpoint signing and distribution; whether clients recompute |
| IR-49 | **Health observation per component:** component identity, kind, module, configuration (configured / not configured), reported status (ENT-HEALTH tokens), last observation time, freshness bound, dependencies, metrics with basis, limitations and observation history. Missing telemetry must be distinguishable from a reported status. | IF-32, ENT-HEALTH | Freshness bounds per component (OD-A04-08); canonical service identities are not enumerated, so the prototype uses `SVC-SYN-*` |
| IR-50 | **Recovery and reconciliation projection:** backup records, restore-validation state (never performed means unknown) and open reconciliations with their references | IF-32, IF-17, SM-05 | Recovery-only projection for the custodian (CAP-24-04 approve) |
| IR-51 | **Operational requests** (diagnostic review CAP-24-02, restore validation CAP-24-04) as intents with separated approval. No restart, container, database, Registry, chain or credential action is exposed to the UI. | IF-32 | Which requests the UI may raise at all |
| IR-52 | **A value basis on every A04 outcome** (actual computation, trusted-configuration comparison, policy, not evaluated, fixture-declared, simulated, not configured, unavailable, pending), so the client can show where a value came from. This extends IR-37. | IF-31 | Basis vocabulary (prototype: `A04_BASIS`) |

## 3. Authorization the views assume (canonical matrix, unchanged)

The canonical matrix is `docs/product/ROLE_CAPABILITY_MATRIX.csv`, sha256 `42fa308a…931e9a`.

| Section | Read-class grants used | Actions (all simulated) |
| --- | --- | --- |
| DASH-10 | CAP-22-01..03, any READ_OPS operation. Verify requires a `verify` grant (verifier, auditor, custodian). | Local computation only; no write |
| DASH-11 | CAP-23-02 / CAP-23-03 per report: participants (prepare / review / approve / release) see DRAFT and REVIEWED; readers see released, withdrawn and superseded | prepare, review, approve and release as simulated requests, with SoD on approve |
| DASH-12 | CAP-23-01 read → FULL; CAP-23-01 observe → METADATA_ONLY; CAP-11-01 → CUSTODY_ONLY. A custody-only view is a filter, not a segment, so segment recomputation is refused. | None (read-only) |
| DASH-16 | CAP-24-01..03 → FULL; CAP-24-04 only → RECOVERY_ONLY | CAP-24-02 and CAP-24-04 `request`, simulated |

Hidden, foreign, missing and malformed identifiers return the same `denied` result in every A04 method. This is tested in Vitest and Playwright.

## 4. Security and resource limits implemented in the client (must be re-enforced server-side)

**Package files:**
- Size is refused before reading.
- Strict UTF-8.
- Strict JSON: no duplicate keys, BOM, lone surrogates or non-finite numbers, and bounded depth, member count and string length.
- Unknown package members are rejected.
- `__proto__` is ordinary data.
- No HTML, URL or script in a package is executed or resolved.

**Exports:**
- JSON is RFC 8785 content plus a SHA-256 digest, with runtime metadata excluded.
- CSV quotes every cell and prefixes an apostrophe to cells starting with `=`, `+`, `-`, `@`, TAB or CR.
- Reports are capped at 2 MiB.
- Downloads are local Blob URLs.

**No network:** no request leaves the origin during any A04 view. Playwright asserts this.

## 5. Open points for Codex

- PD-04 / OD-K-2 package format; OD-K-6 Registry representation; trust-reference format and distribution.
- OD-A04-03 and OD-A04-04: align browser and server bounds and the conflicting-reference rule with Engine K.
- OD-A04-05: Engines G and H, and custody attestation, are not evaluated in the browser. Their dimensions are NOT_APPLICABLE or MISSING, never VALID.
- Audit encoding, checkpoint signing (OD-A04-07); health freshness bounds and service identities (OD-A04-08).
- IF-31 remains unresolved.
