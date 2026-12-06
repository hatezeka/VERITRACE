# A01 integration handoff (for Codex approval)

**Status:** this handoff is prepared but nothing in it is approved. It lists what the A01 frontend prototype needs from future backend contracts. It defines **no API contract, authorization rule or database schema**. The canonical owner of the dashboard projection is [IF-31](../../../product/INTERNAL_INTERFACE_SPECIFICATION.md#if-31-dashboard-authorized-projection) (provider M23). The prototype adapter only states what the UI needs.

## 1. Adapter boundary in place

```text
sections (React) ──► DataAdapter  (prototypes/frontend/src/data/adapters/types.ts)
                        ├── synthetic adapter         A01 fixtures A01-FIX-v1 (active)
                        └── production adapter        unconfigured placeholder: every read → unavailable,
                                                      every action → denied, no endpoint configured
```

- View models live in `src/domain/viewModels.ts`. They are presentation shapes, not response formats. A future production adapter must map approved IF-31 projections onto them, or the view models must change through review.
- Every read returns a discriminated `ViewResult`: `ready`, `partial` (with `missingParts`), `empty`, `unavailable` (with `dependency` and `lastObserved`), `error` (with a sanitized `message` and `correlationId`) or `denied`. Each IF-31 outcome needs to map onto one of these without loss.
- No host, port, loopback address or credential is configured. The developer's Windows loopback endpoints and the Compellio laboratory are not referenced or accessed.

## 2. Interface requirements needing approval

| ID | Need | Used by | Canonical anchor | Open question for Codex |
| --- | --- | --- | --- | --- |
| IR-01 | Section projection read per DASH ID, scoped to the session's tenant or recipient context, with `asOf` and a version or snapshot cursor | All four sections | IF-31, CAP-23-04 | Cursor and snapshot semantics. How stale or cached results are marked. |
| IR-02 | Distinct typed outcomes for partial, empty, unavailable (with named dependency and last observation), error (sanitized, correlation ID) and denied/not-visible (indistinguishable from not-found) | `ViewStates` | IF-31 error row, FRONTEND_FUNCTIONAL_SPECIFICATION | Exact error taxonomy and field names. |
| IR-03 | Verification and trust outcome vocabulary per check and per dimension, with check kind (deterministic, external, model-assisted) and a required flag | Command, `VerificationResult` | SM-02, CAP-21-01 | Final enum. Whether the backend or the UI computes the noncompensating summary. The UI must never be the authority. |
| IR-04 | Separate operational-risk field and separate model-confidence fields that carry model, version and cohort | Command | CAP-21-02, M18 | Field naming. Confidence semantics per model. |
| IR-05 | Per-field and per-action permission projection: for each visible action, whether it is permitted and a sanitized reason | All actions | IF-31 validation row, ACTORS_AND_PERMISSIONS grant evaluation | The UI currently derives this from the static matrix. Production must use the authoritative runtime decision (M03). |
| IR-06 | Mock actions must route to the original domain operation with intent ID, purpose, expiry and idempotency key | Simulated action dialog | IF-31 idempotency row, CAP-01-02, CAP-02-02, CAP-03-02 | Request shapes per operation. How separation-of-duties rejections are reported. |
| IR-07 | Asset list and detail with alias history (effective from and to, asserting actor, revision, conflict), collector and source links, and evidence references with integrity outcome | Assets | CAP-04-01, CAP-04-02, IF for M04 | Paging and filter parameters. As-of time query. |
| IR-08 | Organization projection: status, policy version, service scopes, membership summary only when entitled, pending approvals with requester identity | Organizations | CAP-02-01, CAP-02-02 | How platform-level safe metadata is separated from tenant-entitled detail. |
| IR-09 | Principal projection: kind, status, issuer, role and grant expiry, approval reference, credential-rotation state, with no secrets | Users and Roles | CAP-01-02, CAP-03-01 | Rotation-status vocabulary. MFA disclosure policy. |
| IR-10 | External dependency status (Registry, chain, BCBCTI, Explorer) with last observation and scope | Command, Organizations | M12, M17, M24, CAP-24-02 | Source of truth and refresh policy. Requires genuine integrations before any non-unavailable display. |
| IR-11 | Session context: active tenant, recipient scope, principal and display name, replacing the simulated selectors | Header | CAP-01-01, IF-02 | Tenant switching flow. Session-expiry handling. |
| IR-12 | Audit hooks for material drill-down, recompute requests and sensitive reads | Command, detail views | DASH-01 and DASH-12 audit rows | Whether the UI emits explicit audit intents or the API audits reads implicitly. |

## 3. Behavior the backend must preserve

These are guaranteed by the UI and covered by tests. The backend must not undermine them:

1. The UI never shows `VERIFIED` when any required check is missing, unavailable, unknown, pending or invalid. Unrecognised status strings render as Unknown.
2. Model confidence is informational only and never changes a deterministic result.
3. Missing (expected and absent) and unavailable (could not check) are separate states.
4. Denied and not-found responses look the same, and hidden records are excluded from counts and search.
5. Untrusted text is rendered as text. The UI does not use `dangerouslySetInnerHTML`.

## 4. Experimental implementation decisions to record

The canonical frontend stack is unresolved. ARCH-14 is CATALOGUED_PLANNED and no specification names a framework. The A01 stack is therefore an **experimental implementation decision**, not a change to Master Architecture V3.0: React 19.3.1, TypeScript 6.0.3 (strict), Vite 8.4.1, Tailwind CSS 4.3.5, Lucide 1.88.0, Recharts 3.11.3, Vitest 5.1.2 and Playwright 1.63.0. Accessible components were written locally instead of adding shadcn/ui or Radix. Cytoscape.js is deferred because no A01 section has a graph (DASH-03 is planned).

## 5. Next actions requiring separate authorization

- Codex review and approval of IR-01 to IR-12, or replacement by approved IF-31 contracts.
- Publication of this branch. Nothing has been committed or pushed.
- Any A02 work.
