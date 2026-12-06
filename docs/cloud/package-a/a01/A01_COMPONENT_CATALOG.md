# A01 component catalog

These are the actual interfaces of the reusable components in `prototypes/frontend/src/components/`. They are presentation interfaces only. None of them defines a backend response format. Status inputs are typed `unknown` wherever untrusted data reaches the UI. Each component is covered by the tests named in the last column.

## Status and trust semantics

The display vocabulary comes from the typed outcomes in [SM-02](../../../product/STATE_MACHINE_SPECIFICATION.md): `VERIFIED`, `INVALID`, `MISSING`, `UNAVAILABLE`, `INDETERMINATE` (shown as *Unknown*), `PENDING`, `STALE` and `NOT_APPLICABLE`. It is defined in `src/domain/status.ts` and is not a final contract (handoff OD-02).

- **`parseOutcome(input: unknown)`** accepts exact upper-case tokens only. Every other value becomes `INDETERMINATE` with `unrecognized: true`. That includes `"verified"`, `"VERIFIED "`, numbers, markup and `null`.
- **`summarizeChecks(checks)`** produces a noncompensating summary. A summary needs at least one required check. A required deterministic `INVALID` always wins. Model-assisted checks can only lower the result. A required `NOT_APPLICABLE` counts as not passing. Precedence is `INVALID` > `MISSING` > `UNAVAILABLE` > `INDETERMINATE` > `STALE` > `PENDING` > `VERIFIED`.
- Operational risk (`RiskBadge`, square shape) is a separate axis from trust and verification (`StatusBadge`, pill shape).
- Every status uses an icon, a text label and a colour. Unavailable states also use a dashed border.

## Components

| Component | Interface (props) | Behavior and accessibility | Tests |
| --- | --- | --- | --- |
| `Button` | `variant?: 'primary'\|'secondary'\|'ghost'\|'danger'`, `size?: 'sm'\|'md'`, `icon?`, `disabledReason?: string`, plus native button props | `disabledReason` renders `aria-disabled` and keeps the button focusable. The reason is announced through `aria-describedby` and clicks are suppressed. | components.test |
| `Input`, `Textarea` | Native props | Invalid styling is driven by `aria-invalid`. | components.test |
| `Select` | `options: {value,label}[]`, plus native select props | Native select, so the platform provides keyboard and screen-reader support. | app.test |
| `SearchInput` | `value`, `onChange(value)`, `label` (required accessible name) | `type=search`, `maxLength` 200, labelled clear button. | components.test |
| `FormField` | `label`, `children` (one control), `hint?`, `error?`, `required?` | Wires `id`, `aria-describedby`, `aria-invalid` and `aria-required`. The error uses `role=alert`. The child's own `id` is kept so focus-on-error works. | components.test, app.test |
| `FilterBar` | `label`, `children`, `activeCount`, `onReset`, `summary?` | Labelled group. The result summary is announced with `aria-live=polite`. | app.test |
| `DataTable<T>` | `caption` (required), `columns: Column<T>[]` (`key`, `header`, `render`, `sortValue?`, `rowHeader?`, `className?`), `rows`, `rowKey`, `empty?`, `initialSort?`, `dense?`, `selectedKey?` | Semantic `<table>` with caption, `scope=col` headers and row headers. Sorting uses header buttons with `aria-sort`. The table sits in a focusable, labelled scroll region that contains its own overflow. | components.test |
| `Pagination` | `page` (1-based), `pageSize`, `total`, `onPageChange`, `label?` | Labelled `nav`. Previous/next are disabled at the bounds. Shows the row range. | components.test |
| `Card`, `Stat` | `title?`, `subtitle?`, `actions?`, `level?: 2\|3`, `children` | `<section aria-labelledby>` with a real heading level. | app.test (axe) |
| `Tabs` | `label`, `items: {id,label,content,badge?}[]`, `value`, `onChange` | WAI-ARIA tabs with arrow keys, Home/End, roving tabindex and automatic activation. | components.test, e2e |
| `Dialog` | `open`, `onClose`, `title`, `description?`, `footer?`, `initialFocusSelector?` | `role=dialog` with `aria-modal`. Focus moves in and Tab is trapped. Escape closes it. The background `#root` is set `inert` and focus returns to the opener. | components.test, e2e a11y |
| `Tooltip` | `content`, `label`, `children?` | Button trigger. Opens on hover or focus, Escape dismisses it, `role=tooltip`. | Used on asset detail; no dedicated test |
| `StatusBadge` | `status: unknown`, `context?`, `className?` | Uses `parseOutcome`. Unrecognised values render *Unknown (unrecognised value)*. Exposes `data-status`. | components.test, app.test, e2e |
| `RiskBadge` | `risk: unknown` | Separate operational-risk axis. Unknown risk renders *Not assessed*. | components.test |
| `LifecycleBadge` | `status: unknown` | Entity lifecycle state, which is not a verification outcome. Unknown values render *Unknown status*. | components.test |
| `SyntheticBadge` | `className?` | Marks synthetic records. | app.test |
| `Alert` | `tone?: info\|warning\|error\|success`, `title`, `children?`, `actions?`, `live?: 'alert'\|'status'\|'off'` | The live-region role is opt-in. | app.test |
| `Skeleton` | `lines?`, `label?` | `role=status` with `aria-busy`. Bars are decorative. Respects reduced motion. | components.test, e2e |
| `EmptyState` | `title?`, `children?`, `actions?` | The query succeeded within the visible scope and returned nothing. | components.test |
| `ErrorState` | `title?`, `message`, `correlationId?`, `onRetry?` | `role=alert`. Shows a copyable correlation ID and a *Retry safe read* action. | components.test |
| `UnavailableState` | `dependency`, `lastObserved?`, `onRetry?` | Names the dependency and states that nothing is inferred. Dashed border. | components.test, app.test |
| `DeniedState` | `title?`, `children?` | Sanitized. Shows no hidden identifiers or counts. | app.test |
| `PartialNotice` | `missingParts: string[]` | Lists the parts that did not load. Missing parts are never shown as zero. | app.test |
| `ViewStates<T>` | `result: LoadState<T>`, `reload`, `children(data)`, `emptyTitle?`, `emptyBody?`, `deniedCapabilities?` | One renderer for loading, ready, partial, empty, unavailable, error and denied. The denied state lists the canonical roles that could receive the projection, from public matrix data only. | app.test |
| `EvidenceRef` | `ev: EvidenceRefVM`, `synthetic?` | ID, version, kind, shortened digest with a copy button, and integrity badge. A missing digest is stated explicitly. | components.test |
| `VerificationResult` | `checks: CheckVM[]`, `title?`, `modelConfidence?: unknown`, `modelLabel?` | Per-check list plus the `summarizeChecks` summary. Model confidence is labelled *informational only* and never changes the summary. Malformed confidence is ignored. | components.test, app.test |
| `UncertaintyIndicator` | `value: {level: LOW\|MODERATE\|HIGH\|null, basis}` | Three-bar glyph, text label and basis. `null` renders *Uncertainty not assessed*, never low. | components.test |
| `TrendChart` | `title`, `data: SeriesPoint[]`, `series: {key,label,slot:1\|2\|3}[]`, `kind?: line\|area`, `height?`, `unit?` | Recharts. Uses a palette validated for colour-vision deficiency in both themes. Shows a legend when there are two or more series, plus a hover tooltip. A *Show table* toggle gives an accessible data table. Null points are gaps, never zero. Animation is off under reduced motion. | e2e perf, app.test (axe) |
| `OutcomeBar` | `counts: Record<string, number>`, `label` | Decorative proportional bar plus a labelled list. Unrecognised keys count as Unknown. Negative or non-finite counts are dropped. | components.test |

## Shell components

`AppShell` (skip link, persistent sidebar at 1024 px and wider, drawer below that, focus moved to the page `h1` on navigation, section error boundary), `Sidebar` (16 canonical sections, *Planned* labels and out-of-scope lock markers), `Header` (breadcrumbs, search, notifications, theme, simulated tenant and role), `SearchPalette` (Ctrl/⌘+K, listbox, scope-aware entity search through the adapter), `MockBanner`, `Toasts` (`aria-live=polite`) and `ErrorBoundary`.

## Tokens

The tokens are CSS custom properties in `src/styles.css`, exposed to Tailwind 4 through `@theme inline`. They cover dark and light themes with `surface-0..3`, `line`, `ink-1..3`, `accent`, `focus`, the `st-*` status colours, `synthetic` and `series-1..3`. Light-theme status and accent values were darkened after axe found contrast failures in the browser.
