# Changed and added tests

Rule followed: a test was changed only where it asserted the text of an annotation that this task removes. No test
about permissions, tenant isolation, TEST DOUBLE labelling, verification outcomes, error handling or accessibility
was changed, removed or skipped. No test was deleted. The fixture-console tests (standard Playwright, Vitest for
`src/sections`) were not touched.

## Changed assertions (live-lab Playwright suite, `playwright.live.config.ts`)

| # | Test (file › title) | Before | After | Reason | Result after (`live-suite/after`) |
|---|---|---|---|---|---|
| 1 | `e2e/live-console.spec.ts:309` › reports lists packages only and labels missing report types | `expect(main [data-integration=PARTIALLY_INTEGRATED]).toContainText('CAP-23-03')` | `toContainText('Some functions of this section are not available in this version.')`, then click the box's `About this version` button, assert that `about-version [data-section="DASH-11"]` contains `Incident, trust and audit reports are not available.`, and close the dialog (lines 309-312) | `CAP-23-03` was the capability id inside the removed amber box. The new assertion still checks that the partly available section says so, and that the missing report types are listed in About. The test is stricter than before. | passed |
| 2 | `e2e/live-console.spec.ts:321 → 324` › unconnected sections show no data and state the dependency | `getByRole('link', { name: /controlled-fixture reference console/ })` | `getByRole('link', { name: /design preview \(synthetic data\)/ })` | The link text changed. The `href` (`/fixture.html#/<slug>`) and `target="_blank"` assertions are unchanged. | **Not reached.** This test already fails before the change, on its first slug (`incident-management`), because that section is connected at 5ec45a2 and has no `unconnected-section`. Same failure before and after. The new link text is shown in the after screenshots (`screenshots/after/*/12-artificial-intelligence.*`, `17-assets.*`, `18-organizations.*`). |
| 3 | `e2e/mec05-console.spec.ts:49` › forensic examination lifecycle (…) | `placement-note` contains `'AD-F03-01'` | `placement-note` contains `'Examinations are separate from incident cases.'` | `AD-F03-01` is an architecture-decision id. The new assertion checks the user-facing meaning of the same decision. | passed |
| 4 | `e2e/mec05-console.spec.ts:198` › projection with PARTIAL truncation reasons, conflicted edge and table alternative | `projection-list-unavailable` contains `'Unavailable — no list route'` | contains `'Unavailable — there is no overall list'` | Wording without the MEC05/BR-F0301-02 references. The "Unavailable" state is still asserted. | passed |
| 5 | `e2e/mec05-console.spec.ts:351` › UNSIGNED and PD-02 labels; custody check never verified | `custody-assurance-fixed` contains `'Records UNSIGNED (PD-04)'` | contains `'Records UNSIGNED'` | `(PD-04)` was a decision id. `UNSIGNED` is still asserted. | passed |
| 6 | `e2e/mec05-console.spec.ts:352` (same test) | contains `'Receipt attestation BLOCKED (PD-02) — receipt UNKNOWN'` | contains `'Receipt attestation BLOCKED — receipt UNKNOWN'` | `(PD-02)` was a decision id. `BLOCKED` and `UNKNOWN` are still asserted. | passed |

Not changed: `e2e/mec05-console.spec.ts:232` still asserts the server's custody assurance statement
`UNSIGNED (PD-04)`. That text is server data and is still rendered verbatim (see `INVENTORY.md`, "Kept on purpose").

## Added tests (Vitest, `src/live/ui/presentation.test.tsx`, 5 tests)

| # | Test | What fails it |
|---|---|---|
| 1 | console main views carry no development annotations (…) › sidebar, header, footer, section headers, availability notes, coming-soon and not-authorized views | Renders the live shell (signed in, custodian + forensic roles), the header of every section, the not-authorized view of every section and the "coming soon" page of every unconnected section. It fails if any of `PARTIAL`, `DASH-`, `CAP-`, `MEC0`, `PD-0`, `P33`, `F03.01`, `Master Architecture` (`DEVELOPMENT_MARKERS`), or an `ACT-` role code, or `Live product API` appears. It also fails if `Coming soon` is missing. Then it opens About and fails unless every section is listed, the plain list has no marker, and "Technical details" is a closed `<details>` that contains the identifiers (`DASH-02`, `Master Architecture V3.0`). |
| 2 | (same group) › role codes are shown as readable names; an unknown code is shown as it is | Fails if a `ROLE_LABEL` value is empty or still looks like an `ACT-` code. |
| 3 | a TEST DOUBLE result is never rendered without its TEST DOUBLE / SIMULATED label › every simulated vocabulary value renders a label that says so | For every vocabulary entry whose basis is `SIMULATED` or whose code contains `SIMULATED` or `TEST_DOUBLE` (at least 8), the rendered `HeadlinePill` must match `/TEST DOUBLE\|test double\|simulated/i`. |
| 4 | (same group) › a verified intent against the TEST DOUBLE and the evidence-level simulated status carry the label | `intentHeadline` for a TEST_DOUBLE intent with outcome VERIFIED, and `registryStatusHeadline('SIMULATED_COMMITMENT_TEST_DOUBLE')`, must render `Simulated commitment (TEST DOUBLE)` with `data-assurance-class="SIMULATED_VERIFIED"`. |
| 5 | (same group) › a page with TEST DOUBLE results shows the TEST DOUBLE notice | `UpstreamNotice` for a TEST_DOUBLE upstream must show `TEST DOUBLE results present` and `not genuine Compellio or blockchain evidence`. |

### Mutation checks: the new tests fail when they should

Each check was a temporary local edit. The files were restored afterwards, and their SHA-256 was checked against the
committed version.

| Mutation | Expected | Observed |
|---|---|---|
| Put the `PARTIAL` sidebar badge back in `LiveShell.tsx` | test 1 fails | test 1 failed (1 failed, 4 passed) |
| Change the `SIMULATED_COMMITMENT_TEST_DOUBLE` label in `src/live/domain/vocabulary.ts` to `Commitment` | the TEST DOUBLE tests fail | tests 3 and 4 failed (2 failed, 3 passed) |
