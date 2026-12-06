# A02 integration handoff (for Codex review; nothing here is approved)

This covers DASH-02 Evidence Vault, DASH-03 Evidence Provenance, DASH-04 Chain of Custody and DASH-05 Incident Management. The views read only through the `DataAdapter` interface (`src/data/adapters/types.ts`), which A02 extends with eight methods:
- Evidence: `listEvidence` and `getEvidence`.
- Provenance: `listProjections` and `getProjection`.
- Custody: `listCustody` and `getCustody`.
- Incidents: `listIncidents` and `getIncident`.

The synthetic adapter serves A02-FIX-v1. The unconfigured production adapter returns `unavailable` for all eight. **No endpoint, wire format or database field is defined here.** The method shapes are prototype view models (`src/domain/forensicViewModels.ts`). Section 2 lists the needs; field names are a Codex decision. IF-31 and every other shared interface stay unapproved by this package, and the canonical interface register is unchanged.

## 1. Canonical requirements the views already rely on (approved sources, quoted not extended)

| Canonical ID | What the frontend depends on | Where used |
| --- | --- | --- |
| IF-31, CAP-23-04 | A scoped projection per DASH ID, with hidden data absent from counts, search and navigation. Partial, authorization and external errors are differentiated through sanitized states. | All four sections; search palette |
| Common contract, *Results* row | Distinct result classes: NOT_VISIBLE, NOT_FOUND, DENIED, MISSING, UNAVAILABLE, INDETERMINATE, INVALID_PROOF, UNTRUSTED, PENDING_EXTERNAL_CONTRACT and the others listed there. Denials are sanitized outward. | `ViewStates`; uniform denied state |
| IF-08, CAP-08-01/02/03 | Exact-version retrieval; object/tenant/class/case denial; retention and hold under guard and audit | Vault list/detail; legal-hold request |
| IF-09, IF-10 | Signed-manifest and historical-key resolution; chain append and Merkle inclusion proof | Authenticity and chain/Merkle check dimensions, as references only |
| IF-12, CAP-10-01/02 | A constrained, versioned projection with truncation; authorization at every hop; disputed claims preserved; cyclic and foreign nodes rejected | Provenance graph, table and analysis |
| IF-13, CAP-11-01/02 | Custody events with predecessor guard. Requester, approver, actor and counterpart are kept distinct. Recorded disclosure is separate from the acknowledgment receipt. | Custody timeline and simulated request/approve |
| IF-14 | Registry intent and observed status kept separate from a verified binding | External-commitment dimension (shown UNAVAILABLE/MISSING) |
| IF-19, CAP-14-01/02/03 | Gap classification with basis, plus permissible transition; sequence/health and statistical assertions distinct | `GapList` in incidents |
| IF-20, CAP-15-01/02 | Case revision guard (stale version produces conflict), exact evidence references, separated duties | Incident detail, transitions, stale alert |
| IF-28, CAP-22-01/02/03 | Per-check structured statuses; invalid, missing, untrusted, unavailable and indeterminate kept distinct; no producer verdict | Check dimensions, verification history, verifier slice |
| SM-01, 02, 06, 07, 08, 09, 15 | The canonical state tokens, used verbatim | All badges |

## 2. Proposed frontend needs (pending Codex approval; continue A01 numbering)

IR-01 to IR-12 from A01 remain pending and unchanged.

| ID | Proposed need | Maps to | Open point |
| --- | --- | --- | --- |
| IR-13 | Evidence list: exact `id@version`, type, kind (original/derived), source and collector reference, acquired/ingested times with clock qualification, classification, SM-01 and SM-15 state, per-dimension disposition inputs, an incident reference, and the cursor and total within the visible scope only | IF-08, IF-31 | Cursor versus page; whether totals may be shown to scoped roles |
| IR-14 | Evidence detail: the digest set with authority per digest (H_E, H_M, derived, chain position, Merkle root, Registry checksum). A missing value must be explicit. Signature, chain, Merkle and TAR references come as references, not verdicts. | IF-08, IF-09, IF-10, IF-14 | Registry checksum representation (P04) |
| IR-15 | Per-check results, each with dimension, `required`, outcome from the verifier vocabulary, **basis/producer** and reason. Verification runs are listed as history, without overwriting. | IF-28 | Who may produce each basis; how a re-run links to prior runs |
| IR-16 | Graph projection: typed nodes and edges, `support_status`, asserting principal, interval, conflict records, supplied completeness and truncation reason, graph version, and per-node visibility (`notVisible` indistinguishable from nonexistent) | IF-12, OD-G-1, OD-G-6 | ACTIVITY node type (SD-C02-3); endpoint-type sets (OD-G-1); support precedence (OD-G-6) |
| IR-17 | Traversal request: start node, direction, depth budget, node budget and edge/support filters. The result reports its completeness reason (depth, node or render bound) | IF-12 | Server versus client analysis; this prototype computes highlights client-side over the supplied projection only |
| IR-18 | Custody timeline per exact version: event ID, action, SM-07 state, actor, role and profile, requester and approver, predecessor reference, link finding, signature outcome with basis, transfer recipient, receipt kept separate, dispute and correction records, and a `complete` flag | IF-13 | Whether link findings come from the server or are recomputed |
| IR-19 | Incident list and detail: SM-09 state, severity, operational risk and uncertainty kept as separate fields, owner and assignee, case version, alert (SM-08), evidence and gap references, CTI references, a timeline, and review requirements | IF-20, IF-19, IF-21 | Visibility rule (OD-A02-05) |
| IR-20 | Per-action permission projection, carrying the SoD subject (requester or submitter) so the UI can disable self-approval with a sanitized reason | IF-03, IF-31 | Same as IR-05 |
| IR-21 | Gap records: SM-06 state, scope (source/stream/epoch), unobserved sequence interval, basis, transition history and limitations. **No heartbeat values unless they are measured.** | IF-19 | Engine H output mapping (SD-C02-1) |
| IR-22 | External commitment: TAR version, payload digest and on-chain observation as separate fields, each `UNAVAILABLE`/`PENDING_EXTERNAL_CONTRACT` until genuine integration | IF-14, IF-15, IF-16 | P04 blockers |
| IR-23 | Resource bounds advertised by the server: page maximum, timeline maximum, traversal budget maximum and render limit | IF-31, IF-12 | Values. The prototype uses 25/100, 50, depth 8 × 400 and 1,200 |
| IR-24 | Search across evidence and incidents that returns only visible records and counts | IF-31 | Index ownership |

## 3. Mappings the backend must preserve

- **Verification.** Outcomes stay per check and per dimension. No component produces an overall "verified". Fixture outcomes are labelled `FIXTURE_DECLARED`. The browser recompute is labelled separately and is never merged into the fixture value. The UI never shows a Compellio, Registry or Anvil result.
- **Missing evidence.** The six SM-06 states (`PENDING`, `DELAYED_RESOLVED`, `UNKNOWN`, `CONFIRMED_OBSERVABLE`, `REOPENED`, `CLOSED_SCOPE`) are not reduced to present/absent. A gap does not prove deletion.
- **Authorization.** Foreign, missing, malformed and unauthorized identifiers produce one indistinguishable denied state. Frontend permission projection is not enforcement.
- **External commitments.** Always `UNAVAILABLE` or `MISSING` in A02. A placeholder TAR reference is labelled as such.

## 4. Unresolved contract decisions

OD-A02-01 to OD-A02-10 are listed in `A02_RESULTS.json` under `OPEN_DESIGN_DECISIONS`. Package C items OD-G-1, OD-G-2, OD-G-6, OD-MERKLE-1 and SD-C02-1/3 remain open upstream.
