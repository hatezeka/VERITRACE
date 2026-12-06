# A02 component catalog additions

These components extend the A01 catalog (`../a01/A01_COMPONENT_CATALOG.md`), which is unchanged. They live in `prototypes/frontend/src/components/forensic/` and are presentation interfaces only. They define no backend response format. Untrusted inputs are typed `unknown` or parsed against a canonical vocabulary. Unrecognised values always render as an explicit *Unrecognised value* state and never as success. Text is rendered as React text, so no HTML injection path exists.

## Vocabulary and disposition (domain, `src/domain/forensics.ts`)

- **`parseToken(vocab, input)`** accepts exact canonical tokens only. Vocabularies:
  - Verifier check outcomes: `VALID`, `INVALID`, `UNTRUSTED`, `MISSING`, `UNAVAILABLE`, `INDETERMINATE`, `NOT_APPLICABLE`.
  - State machines: SM-01 ingestion, SM-06 gap, SM-07 custody, SM-08 alert, SM-09 incident, SM-15 retention.
  - Engine G node types, edge types, support status, completeness and availability.
- **`composeDisposition(checks)`** composes one disposition **per dimension**: integrity, authenticity, chain and Merkle, external commitment, custody and provenance. The rule is non-compensating:
  - Any required `INVALID` or `UNTRUSTED` fails the dimension.
  - `MISSING`, `UNAVAILABLE`, `INDETERMINATE`, an unrecognised value or a check not yet run all hold it as *Unresolved*.
  - A dimension with no applicable required check is *Indeterminate*, never valid.
  - No overall "verified" value exists.
- **`CHECK_BASIS`** labels where an outcome comes from:
  - `FIXTURE_DECLARED`: a synthetic value, not a verification.
  - `BROWSER_RECOMPUTED`: a genuine SHA-256 computed in this browser over the synthetic preview bytes.
  - `NOT_LOADED`: the partial projection did not include the check.

## Components

| Component | Interface (props) | Behavior and accessibility | Tests |
| --- | --- | --- | --- |
| `TonePill` | `tone`, `label`, `testValue`, `context?`, `square?` | Icon, text and colour together. `context` adds a screen-reader prefix. The label wraps below the `sm` breakpoint (320 px reflow). | sections.a02, e2e a02-responsive |
| `TokenBadge<K>` | `vocab: Vocab<K>`, `value: unknown`, `context?` | Canonical token badge with the description as `title`. Unrecognised input renders `data-token="UNRECOGNISED"`. | forensics.a02, sections.a02 |
| `OutcomeBadge` | `outcome: unknown`, `context?` | `null` renders *Not run*, which differs from `INDETERMINATE`. | forensics.a02 |
| `BasisChip` | `basis: unknown` | Dashed chip stating the outcome's source (`data-basis`). | sections.a02 |
| `DispositionBadge` | `disposition`, `context?` | Per-dimension disposition. | sections.a02, e2e |
| `SeverityBadge` | `severity: unknown` | Square badge for the operational severity axis only. It is never mixed with trust or with operational risk. | sections.a02 |
| `DigestField` | `digest: DigestVM`, `recompute?` | States which component computed the digest (`authority`). `syn-` placeholders are labelled *synthetic placeholder: not a digest* and have no copy button. A `null` value reads *Not recorded in this projection*. | sections.a02 |
| `CheckDimensions` | `checks`, `browserRecompute?` | One labelled section per dimension (`data-dimension`, `data-disposition`). Each check shows its outcome, its basis and *(optional)* where applicable. | sections.a02, e2e a02 |
| `ClaimSeparationNote` | none | States that integrity, authenticity and factual correctness are separate claims. It also states that no Compellio or Anvil result is shown. | sections.a02 |
| `GapList` | `gaps: GapVM[]`, `caption?` | SM-06 table showing state, basis, transition history and limitations. It states that a gap does not prove deletion. No heartbeat measurements are shown. An empty list says *not proof of completeness*. | sections.a02 |
| `KeyValue`, `BoundNote` | `label`, `children` | `dt`/`dd` pair, and an explicit statement of a resource bound. | sections.a02 |
| `GraphCanvas` | `nodes`, `edges`, `positions`, `selectedId`, `selectedEdgeId?`, `highlight`, `hidden*`, `theme`, `reduceMotion`, `label`, `onSelect`, `onSelectEdge?`, `onMetrics?`; handle `fit`, `zoomBy`, `reset`, `center` | Cytoscape 3.35.0, lazy-loaded with preset positions; it computes no provenance. Interaction details are listed after this table. | sections.a02 (mocked), e2e a02, a02-a11y, a02-perf |
| `GraphLegend`, `ShapeIcon` | none / `shape` | Shapes encode node type, borders encode integrity and line styles encode support. | e2e a02-a11y |

`GraphCanvas` interaction and accessibility:
- Pointer: tap a node or an edge to select it; drag to pan; use the wheel or the buttons to zoom.
- Keyboard, when the canvas is focused (`role=img` with a summary label): arrow keys pan, `+` and `-` zoom, and `0` fits.
- Missing endpoints are drawn as dashed `∅missing:` placeholders.
- Viewport animation is off under either the in-app setting or the OS `prefers-reduced-motion`.
- A read-only metrics probe is available only when `localStorage['vt.e2eProbe']==='1'`.

## Section-level patterns (`src/sections/`)

- **Bounded lists.** The vault pages 25 rows at a time. Custody renders 50 timelines per step, with an explicit *Show 50 more*. The relationship table pages at 50 and the node list is capped at 200. Graph search returns at most 20 hits and path enumeration at most 20. Every bound is stated on screen.
- **URL-held state.** Filters, the selected version (`?v=`), tab (`?tab=`), node (`?node=`), relationship (`?edge=`), highlight mode, depth and node budget all live in the URL. Deep links, back/forward and a return to a filtered list all work.
- **Uniform denial.** A foreign, missing, malformed or unauthorized ID renders the same `DeniedState`, which reveals neither existence nor counts.
- **Simulated actions.** Legal hold, access request, custody request and approval, and incident transitions all use the A01 `SimulatedActionDialog`. Each records a SIM-REQ only, checks the canonical capability and separation of duties, and changes no record.
