# A03 component catalog additions

These components extend the A01 and A02 catalogs (`../a01/A01_COMPONENT_CATALOG.md`, `../a02/A02_COMPONENT_CATALOG.md`), which are unchanged. Shared A03 components are in `prototypes/frontend/src/components/a03/A03.tsx`. Section-local components are in `prototypes/frontend/src/sections/{Soc,ThreatIntel,Ai,Registry}Section.tsx`.

They are presentation interfaces only and define no backend response format. Untrusted inputs are typed `unknown` and parsed against canonical vocabularies with `parseToken`. Unrecognised values render as an explicit *Unrecognised value* state. All text renders as React text: there is no `dangerouslySetInnerHTML` and no HTML injection path.

## Domain guards (`src/domain/a03.ts`, `src/domain/merkle.ts`)

| Function | Rule | Tests |
| --- | --- | --- |
| `guardGenuineState(state, basis)` | `VERIFIED`, `ANCHORED`, `RESOLVED_MATCHED_EFFECT` and `APPROVED` are shown only with basis `GENUINE_OBSERVATION`. Any other basis returns `{ shown: null, refusedClaim }`, and the UI shows the refusal instead. No A03 fixture has that basis. | a03.domain, sections.a03 |
| `proofGate(inputs)` | Noncompensatory. Any `INVALID` or `UNTRUSTED` input gives `FAILED`. `MISSING`, `UNAVAILABLE`, `INDETERMINATE`, unknown tokens or no inputs give `UNRESOLVED`. Only all-`VALID` gives `PASSED_DECLARED_SCOPE`. | a03.domain |
| `applyDeterministicPrecedence(inputs)` | A `FAILED` gate suppresses ML, CTI and LLM signals (A03-26). Unavailable proof is not failure evidence, and AI output is never integrity evidence. | a03.domain, sections.a03 |
| `resolveLlmOutcome(outcomes)` | Picks the displayed B03 outcome by `OUTCOME_PRECEDENCE`. Unknown tokens are reported, never coerced. `LLM_OUTCOME_TO_STATE` mirrors B03 `contracts.py`. | a03.domain |
| `isUnsupportedClaim(claim)` | A claim with no `VALID` citation, or one that is withheld, is unsupported. A valid citation still does not prove semantic support. | a03.domain, sections.a03 |
| `SM08_TRANSITIONS` | SM-08 transitions from STATE_MACHINE_SPECIFICATION, gated by CAP-14-01 `adjudicate` or `manage` (OD-A03-04). | a03.domain, sections.a03, e2e a03 |
| `defang(value)`, `isReservedDocumentationValue(value)` | Display-only defanging (`hxxp`, `[://]`, `[.]`, `[@]`), capped at 512 characters. The fixture guard accepts RFC 5737 and RFC 3849 ranges and reserved names (`example`, `.invalid`, `.test`), including the host part of URLs. | a03.domain, syntheticA03 |
| `merkleTreeHash`, `inclusionPath`, `verifyInclusion` | RFC 9162 §2.1 MTH and audit path over WebCrypto SHA-256. Malformed input fails closed (`false`). Tested against an independent `node:crypto` oracle for 1–17 leaves and against the empty-tree and empty-leaf vectors. | a03.domain, sections.a03, e2e a03 |

## Shared components (`src/components/a03/A03.tsx`)

| Component | Interface (props) | Behavior and accessibility | Tests |
| --- | --- | --- | --- |
| `ValueBasisChip` | `basis: unknown` | Dashed chip naming the value source: `FIXTURE_DECLARED`, `BROWSER_COMPUTED`, `SIMULATED`, `CITED_PUBLISHED_EVIDENCE`, `GENUINE_OBSERVATION` or `NOT_AVAILABLE` (`data-value-basis`). | sections.a03 |
| `GuardedStateBadge<K>` | `vocab`, `state: unknown`, `basis: unknown`, `context?` | Applies `guardGenuineState`. A refused claim renders as *Claim refused* with the reason in `title`, and carries `data-refused-claim`. It never renders the success token. | sections.a03, e2e |
| `RefusedClaimNote` | `state`, `basis` | Visible note (`role="note"`) explaining why a fixture success is not shown. | sections.a03 |
| `DeterministicPrecedence` | `inputs: DeterministicInput[]`, `subject` | `role="alert"` when the gate fails, otherwise `note`. Carries `data-gate` and `data-suppressed`. | sections.a03 |
| `TrustVectorPanel` | `trust: TrustVectorVM \| null` | Six separate cards: I, A, C, R, Q and U. There is no aggregate score. A missing vector renders `trust-vector-absent` and nothing is inferred. | sections.a03 |
| `RiskPanel` | `risk: { level, basis, uncertainty }` | Operational risk in a separate panel. It is never mixed with trust or with severity. | sections.a03 |
| `FactorList` | `items`, `labels` | CTI quality as a vector with per-factor state (`Assessed`, `Missing`, `Conflicting`, `Not assessed`) and no combined score. | sections.a03 |
| `InertIndicator` | `value: string`, `label?` | Defanged by default; a *Show exact* toggle reveals the exact value. It is never an anchor and never fetched, resolved or executed. | sections.a03, e2e a03 |
| `ViewNav` | `label`, `items[{id,label,to,hidden?}]`, `active` | URL-backed view links (`?view=`) with `aria-current="page"`. Views hidden by projection are omitted, not disabled. | sections.a03, e2e a03 |
| `SyntheticBoundary` | `children` | Dashed boundary statement for the section's mock scope. | sections.a03 |
| `SpanHighlighter` | `text`, `spans[{id,start,end,label}]`, `selected`, `onSelect` | Splits untrusted text by validated offsets into React text. Out-of-range or overlapping spans are skipped here and kept in the table. Each span is a keyboard-operable button with a screen-reader label giving type and offsets. Long tokens wrap (320 px reflow). | sections.a03, e2e a03, a03-a11y |

## Section components

| Section | Component | Notes |
| --- | --- | --- |
| DASH-06 SOC | `CoverageNotice` | `data-coverage`: `COMPLETE`, `PARSER_LAG` or `SOURCE_UNAVAILABLE`. A no-match is labelled `TRUE_NO_MATCH` only under complete coverage, otherwise `NOT_A_TRUE_NEGATIVE`. |
| | `AlertsTable`, `EventsTable`, gap list, `HealthTimeline` | Views `alerts`, `events`, `gaps` and `sources`. Filters cover asset, rule, stream, status, gap, ingestion, time and text. Filters persist in the URL and in back links. |
| | `AlertCard` | *An alert is not a finding*. Shows the trust vector and separate risk, `DeterministicPrecedence`, preserved history and `AlertTransitions`, which issue simulated SM-08 requests through `SimulatedActionDialog`. |
| | `EventCard` | Raw payload is shown as preformatted text (`raw-payload`), along with rule evaluations and clock quality. |
| DASH-07 Threat Intelligence | `CtiList`, `CtiDetail` | Shows exact `id@version` with version navigation and a historical-version alert, normalization steps, attributed disposition claims, a quality vector, `ASSERTED` vs `CO_OCCURRENCE` relationships, textual-only references and correlation links. |
| | `SharingPanel` | Loaded separately (CAP-17-02). BCBCTI is not configured. Bindings use `EXTERNAL_BINDING`, so a fixture `VERIFIED` is refused. Published P04.02.x findings are cited. |
| DASH-08 Artificial Intelligence | `AiOverview`, `MlMetricsTable` | Separate availability cards for ML, NLP and LLM/RAG, and the B01 published metrics table, labelled as research reference. |
| | `JobList`, `JobDetail` | Per-kind job lists with filters and a simulated request. `DeterministicPrecedence` covers job inputs. |
| | `MlResult` | Decision, score semantics, raw score and calibrated probability, threshold, policy card (v1 default with defect D-B01-01; v2 experimental), uncertainty and reason codes. |
| | `NlpResult` | `SpanHighlighter`, span detail with offsets, a mentions table, attributed relations, the *Extraction is not verification* note, fallback reasons and the sentence-boundary limitation. |
| | `LlmResult` | Generator banner (`NONE`, `EXTRACTIVE_BASELINE_NOT_LLM`, `SIMULATED_VALIDATION_FIXTURE`), the outcome by B03 precedence with its SM-12 mapping, the citation-semantics note, per-claim citations with status, an unsupported count, and simulated approve, withhold and review actions with SoD. |
| DASH-09 Registry | `CommitmentList`, `CommitmentDetail`, `RegistryDetail` | `GuardedStateBadge` (SM-04), outcome class, six `Representations` rows (`data-present`), TAR version list (`tar-versions`: historical preserved, current marked), observations and reconciliation (SM-05). |
| | `BatchList`, `BatchDetail` | Browser recomputation (`merkle-recompute`: `MATCH`, `MISMATCH` or `NO_DECLARED_ROOT`) and an inclusion proof for leaf 0. Simulated metrics are kept separate from actual metrics, which are null with PD-08 reasons. Shows SM-03 history. |
| | `ChecksumEvidence` | P04.01 comparison counts with source hash. The contract is `INDETERMINATE`. A stored-text match is not proof of RFC 8785. |
