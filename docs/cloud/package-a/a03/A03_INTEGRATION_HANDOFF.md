# A03 integration handoff (for Codex review; nothing here is approved)

This covers DASH-06 SOC, DASH-07 Threat Intelligence, DASH-08 Artificial Intelligence and DASH-09 Registry. The views read only through the `DataAdapter` interface (`src/data/adapters/types.ts`), which A03 extends with 13 methods (`A03Methods`, `src/data/adapters/synthetic/syntheticA03.ts`):
- SOC: `getSocObservations` and `getSocRecord`.
- Threat Intelligence: `listCti`, `getCti` (key `id@version`) and `getCtiSharing`.
- Artificial Intelligence: `getAiAvailability`, `listAiJobs(kind)` and `getAiJob`.
- Registry: `listRegistryCommitments`, `getRegistryCommitment`, `listMerkleBatches`, `getMerkleBatch` and `getChecksumEvidence`.

The synthetic adapter serves A03-FIX-v1. The unconfigured production adapter returns `unavailable` for all 13 (tested).

**No endpoint, wire format, database field or API path is defined here.** The method shapes are prototype view models (`src/domain/a03ViewModels.ts`), and field names are a Codex decision. IF-31 and every other shared interface stay unapproved by this package. The canonical interface register (`docs/product/INTERNAL_INTERFACE_SPECIFICATION.md`, sha256 `6cd196c6…e7e0d`) is unchanged.

## 1. Canonical requirements the views already rely on (approved sources, quoted not extended)

| Canonical ID | What the frontend depends on | Where used |
| --- | --- | --- |
| IF-31, CAP-23-04 | Scoped projection per DASH ID. Hidden data is absent from counts, search and navigation. Partial, authorization and external errors are differentiated through sanitized states. | All four sections; search palette (CTI results scope-aware) |
| IF-18, CAP-13-01/02 | Queries over a permitted scope and a fixed window, with an approved rule version. Typed detection carries evidence references and **observed coverage**. Lag or unsupported input gives a classified, scoped incomplete result. | SOC observation window, `CoverageNotice`, rule and inputs |
| IF-19, CAP-14-01/02 | Deduplicated alert with permissible transition. Sequence/health assertions are kept apart from statistical ones. Missing signals produce unknown/hold. | SOC alerts, gaps, SM-08 simulated transitions |
| IF-21, CAP-16-01/02/03 | Private CTI versions: accepted or quarantined, factor assessment, conflicts stored with a version reference, trusted vs untrusted distinctions | CTI list and detail |
| IF-22, IF-23, CAP-17-02 | Genuine BCBCTI TAXII communication. An exact object-to-TAR binding with digest results, or missing/unavailable/ambiguous. Unverified status causes a hold. | CTI sharing view (shown as not configured; fixture states guarded) |
| IF-24, CAP-18-02/03 | Inference from an approved model only, or abstention / explicit unknown. No automatic promotion. | ML view |
| IF-25, CAP-19-01/02 | Typed spans with character offsets. Uncertainty, abstention or partial/error status. Fallback records method and scope. | NLP view |
| IF-26, CAP-20-01/02 | Versioned quotes and source spans, grounded claims or refusal, review attestation, or unavailable. Invalid citations are withheld. Human approval for consequential use. | LLM/RAG view |
| IF-27 | Immutable trust vector T with separate risk, reasons, unknowns and failed states. Proof failure is not compensated. | `TrustVectorPanel`, `RiskPanel` on alerts |
| IF-14, CAP-12-01/03/04 | Immutable intent, scoped status and attempt references, verified binding or unresolved category. Unknown effect opens SM-05. | Registry commitments, reconciliation |
| IF-15 | Observed wire response and exact reference, or a classified unresolved dependency. No authoritative local result until checked. | Registry representations: `REGISTRY_STORED_TEXT`, `TRANSACTION_REF` and `CONTRACT_REF` are `NOT_AVAILABLE` |
| IF-16, CAP-22-02 | Independent chain observation of the exact checksum, or invalid/missing/unavailable/indeterminate | Never shown as observed; a fixture `ANCHORED` is refused |
| SM-03, 04, 05, 08, 10, 11, 12 | Canonical state tokens, used verbatim | All A03 badges |

## 2. Proposed frontend needs (pending Codex approval; continue the A01/A02 numbering)

IR-01 to IR-24 from A01 and A02 remain pending and unchanged.

| ID | Proposed need | Maps to | Open point |
| --- | --- | --- | --- |
| IR-25 | SOC observation query result carrying the window, scope and an **observed-coverage class** (complete / parser lag / source unavailable / query error) with the sources responsible, so the UI can tell a true no-match from an incomplete one | IF-18, IF-31 | Coverage vocabulary is not canonical; prototype tokens `COMPLETE`, `PARSER_LAG`, `SOURCE_UNAVAILABLE`, `QUERY_ERROR` (OD-A03-06) |
| IR-26 | Event revision: stream, epoch, sequence, parse state, clock quality, raw-payload reference, and per-rule evaluation results with rule ID and version | IF-18 | Raw payload exposure by role; rule ID namespace (no canonical rule IDs exist; prototype uses `RULE-SYN-*`) |
| IR-27 | Alert: SM-08 state and history, rule and version, input event revisions, gap and evidence references, severity, and a **separate** trust-vector reference and risk record, plus the permitted transitions for the caller | IF-19, IF-27, IF-31 | SM-08 capability/operation mapping (OD-A03-04) |
| IR-28 | Source health timeline per source/stream/epoch, with measured intervals only | IF-19 | Heartbeat ownership (SD-C02-1, unchanged) |
| IR-29 | CTI object at exact `id@version`, including the version list, normalization steps, assertion kind, attributed disposition claims, a quality factor vector with missing and conflict flags, relationships typed as asserted vs co-occurrence, and textual references | IF-21 | Quality factor vocabulary (CTI_RESEARCH); co-occurrence representation |
| IR-30 | CTI share record per exact version: SM-11 state, and a binding state that stays unresolved until a genuine BCBCTI observation exists | IF-22, IF-23 | BCBCTI blockers P04.02.01/02 |
| IR-31 | AI availability per kind (ML, NLP, LLM/RAG), each independent: model state, index state and source reference | IF-24, IF-25, IF-26 | Whether availability is a projection or a health endpoint |
| IR-32 | ML result: B01 result contract fields, including decision, score semantics, raw and calibrated score, threshold, policy ID and status, uncertainty, reason codes and integrity override = false | IF-24 | Abstention policy v1/v2 approval (D-B01-01); PD-06/07 |
| IR-33 | NLP result: status, method, mentions with character offsets and confidence semantics, attributed relations, fallback reasons and limitations | IF-25 | Bytes-to-character mapping; the B02 limitation for text without sentence boundaries |
| IR-34 | LLM/RAG result: generator class (genuine / extractive baseline / none), outcomes, claims with citations and citation status, the review requirement, and retrieval provenance (authorized chunks only). **Drafts are visible to the requester and CAP-20-02 approvers/reviewers only.** | IF-26 | Draft visibility (OD-A03-09); B03.01 availability |
| IR-35 | Registry commitment: SM-04 state with basis, operation and expected prior version, TAR versions (historical preserved), observations, SM-05 reconciliation, and distinct representations (original bytes, RFC 8785 canonical, Registry stored text, Merkle root, transaction reference, contract reference), each with its own availability | IF-14, IF-15, IF-16 | Checksum representation (P04.01: RFC 8785 matched 2/17) |
| IR-36 | Merkle batch: SM-03 state with basis, policy, leaf inputs (`H_M`), root, inclusion paths, and **actual** cost/latency only when observed | IF-14, IF-16 | PD-08 batch and gap timing policies |
| IR-37 | A value basis on every state the UI may render as success (`VERIFIED`, `ANCHORED`, `RESOLVED_MATCHED_EFFECT`, `APPROVED`), so the client can refuse non-genuine claims | IF-31 | Basis vocabulary (prototype: `VALUE_BASIS`) |

## 3. Mappings the backend must preserve

- **Detection vs finding.** An alert is a detection signal. Closing an alert is not a finding that no attack occurred.
- **Coverage.** A no-match is a true negative only under complete coverage within the window and scope.
- **Trust and risk.** T stays a six-dimension vector with no aggregate score. Risk and severity are separate axes. A proof failure yields failed regardless of ML, CTI or LLM confidence. Unavailable proof is not failure evidence.
- **Indicators.** Extraction is not maliciousness. Disposition claims remain attributed. Co-occurrence is never a relationship. Indicators are inert and never resolved or fetched.
- **AI.** ML, NLP and LLM availability and evidence are reported separately. ML confidence is never integrity. NLP extraction is not factual verification. A valid citation is not proof of semantic support. No AI output overrides a deterministic failure or has execution authority.
- **Registry.** Representations are not interchangeable. A matching stored-text hash is not proof of RFC 8785. Missing, unavailable or indeterminate commitments are never verified. Simulated batching values are never actual costs or latencies.
- **Authorization.** Foreign, missing, malformed and unauthorized identifiers produce one indistinguishable denied state. Frontend permission projection is not enforcement.

## 4. Unresolved contract decisions

- OD-A03-01 to OD-A03-14 are listed in `A03_RESULTS.json` under `OPEN_DESIGN_DECISIONS`.
- Upstream items stay open: PD-06, PD-07, PD-08, D-B01-01, the B02 sentence-boundary limitation, P04.01 checksum representation, P04.02.01/02, and OD-MERKLE-1.
