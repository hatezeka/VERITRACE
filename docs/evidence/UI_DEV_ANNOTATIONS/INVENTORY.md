# Inventory of development annotations in the live console

Before: `5ec45a22cca42e032983697bb015ce8dca19d3c2` (origin/integration/veritrace-total-remediation).
After: branch `ui/remove-dev-annotations`, commit `64387dc`.
All paths are relative to `product/frontend/`. Line numbers are "before → after".

How the inventory was found: screenshots and visible text (`innerText`) of every live-console section for the four
lab roles (forensic, custodian, orgadmin, auditor) on a fresh disposable lab (`screenshots/before/`). Each marker line
in the visible text was traced to its source with a full-text search of `src/live` (`marker-scan-before.txt` lists
171 distinct marker lines on 77 pages). The fixture console (`fixture.html`, `src/sections`) is a separate, synthetic
design harness. It was not changed; see the README.

## Removed or reworded in the rendered console

| # | File:line (before → after) | Before (rendered text) | After |
|---|---|---|---|
| 1 | `src/live/ui/LiveShell.tsx:56-59 → removed` | Sidebar badge `LIVE` or `PARTIAL` on every section, plus screen-reader text `DASH-xx, integration <label>` | Removed. The `data-section` and `data-integration` attributes on the link stay (they are not rendered). |
| 2 | `src/live/ui/LiveShell.tsx:85 → 85` | Sidebar group heading `NOT CONNECTED` (`Not connected`, styled upper-case) | `COMING SOON` (`Coming soon`). Same Unplug icon, same muted styling. Items are still not counted as live and open the "nothing is shown" page. |
| 3 | `src/live/ui/LiveShell.tsx:98 → 98` | Screen-reader text `DASH-xx, backend unavailable` | `, coming soon, not available in this version` |
| 4 | `src/live/ui/LiveShell.tsx:106 → 106-109` | Sidebar footer `Master Architecture V3.0 · P33 live console (F03.01) · MEC04.02 + MEC05 (mec05.v1) API` | Button `About this version` (Info icon). The footer text is kept, word for word, as the first line of About → Technical details. |
| 5 | `src/live/ui/LiveShell.tsx:173 → removed` | Header chip with role codes, e.g. `ACT-CUSTODIAN · ACT-FORENSIC` (`data-testid="roles"`) | Removed. The signed-in name, tenant label and Sign out are unchanged. |
| 6 | `src/live/ui/LiveShell.tsx:172 → 177` | Tooltip on the signed-in name: `ACT-CUSTODIAN, ACT-FORENSIC` | `Evidence custodian, Forensic examiner` (readable role names, `src/live/ui/presentation.ts` `ROLE_LABEL`) |
| 7 | `src/live/ui/core.tsx:174 → removed` | Section header chip `DASH-xx` | Removed |
| 8 | `src/live/ui/core.tsx:175 → removed` | Section header chip `Live product API` (database icon) | Removed |
| 9 | `src/live/ui/core.tsx:131-146 → 137-147` | Box under every section header (blue or amber): title `Integration: <Live — laboratory / Partially integrated / Backend unavailable> · DASH-xx`, the engineering limitation text (with `CAP-`, `PD-`, `BR-F03`, `MEC0x`, `Engine G/I`, `SOC-CTI`, "known limitation"), and a list of `CAP-xx-xx partial/not available: <note>` | Fully available section: nothing. Partly available: one muted line `Some functions of this section are not available in this version.` Coming soon: `Coming soon: this section is not available in this version.` Both have an `About this version` button. The limitation, capabilities and dependencies are in About → Technical details. |
| 10 | `src/live/sections/UnconnectedSection.tsx:15 → 16` | Card subtitle `No live data exists for this section in the qualified product.` | `This section is not available in this version.` |
| 11 | `src/live/sections/UnconnectedSection.tsx:17 → 18` | `No published backend operation implements this section yet. This console never substitutes fixture or example data for live data.` | `This section has no data source yet, so nothing is shown. This console never substitutes example data for real data.` |
| 12 | `src/live/sections/UnconnectedSection.tsx:18-23 → removed` | `REQUIRED BACKEND` list (`<owner>: <requirement>`, with SOC-CTI/CAP identifiers) | Removed. The same dependencies are listed in About → Technical details. |
| 13 | `src/live/sections/UnconnectedSection.tsx:26 → 21` | `A reference design for this section (A0x, synthetic data only) is available in the separate` | `A design preview of this section, with synthetic data only, is available as a separate` |
| 14 | `src/live/sections/UnconnectedSection.tsx:28 → 23` | Link `controlled-fixture reference console` | Link `design preview (synthetic data)`. Same `href` (`/fixture.html#/<slug>`), `target="_blank"` and screen-reader "(opens in a new tab, synthetic data)". |
| 15 | `src/live/sections/CommandLive.tsx:25 → 25` | `Multidimensional trust outcomes (Engine I, CAP-21-01): no API. No aggregate or per-dimension trust value is shown.` | `Trust outcomes: not available in this version. No aggregate or per-dimension trust value is shown.` |
| 16 | `src/live/sections/CommandLive.tsx:26 → 26` | `Operational risk (CAP-21-02): no API. Risk is not inferred from verification results.` | `Operational risk: not available in this version. Risk is not inferred from verification results.` |
| 17 | `src/live/sections/CommandLive.tsx:27 → 27` | `Incident, alert and threat summaries (SOC-CTI.01): no API.` | `Incident, alert and threat summaries: not available on this page in this version.` |
| 18 | `src/live/sections/EvidenceLive.tsx:274 → 274` | Field label `Signing key (laboratory policy, PD-04 unresolved)` | `Signing key` (the key id value is unchanged) |
| 19 | `src/live/sections/EvidenceLive.tsx:346 → 346` | Link `Chain of custody (unsigned records, PD-04)` | `Chain of custody (unsigned records)` |
| 20 | `src/live/sections/EvidenceLive.tsx:347 → 347` | Link `Engine G provenance graph` | `Provenance graph` |
| 21 | `src/live/sections/ForensicsLive.tsx:75 → 75` | Placement note `AD-F03-01: Digital Forensics is a nested Evidence Vault section; the sixteen canonical dashboard sections are unchanged and examinations are never incident cases (DASH-05). Supporting capabilities: CAP-… (partial), …` | `Digital Forensics is part of the Evidence Vault. Examinations are separate from incident cases.` |
| 22 | `src/live/sections/ForensicsLive.tsx:562 → 562` | Card subtitle `Digital Forensics (nested Evidence Vault view, AD-F03-01).` | `Digital Forensics examinations that include this evidence item.` |
| 23 | `src/live/sections/ProvenanceGraphLive.tsx:40 → 40` | `Unavailable — no list route. MEC05 exposes projections per start node only (BR-F0301-02). Choose an evidence item to compute its projection.` | `Unavailable — there is no overall list. A projection is computed for one evidence item at a time: choose an evidence item to compute its projection.` |
| 24 | `src/live/sections/ProvenanceGraphLive.tsx:102 → 102` | Card title `Engine G projection` | `Provenance projection` |
| 25 | `src/live/sections/ProvenanceGraphLive.tsx:129 → 129` | Graph accessible label `Engine G provenance projection: N nodes, …` | `Provenance projection: N nodes, …` |
| 26 | `src/live/sections/ProvenanceGraphLive.tsx:235 → 235` | Subtitle `Engine G validates the endpoints and the DAG rules; …` | `The server validates the endpoints and the DAG rules; …` (rest unchanged) |
| 27 | `src/live/sections/ProvenanceGraphLive.tsx:297 → 297` | Card `Engine G snapshot consistency` / `Server-side check of the tenant provenance graph against the Engine G invariants.` | `Snapshot consistency` / `Server-side check of the tenant provenance graph against the provenance invariants.` |
| 28 | `src/live/sections/ProvenanceLive.tsx:24 → 24` | Tab `Engine G provenance graph (MEC05)` | `Provenance graph` |
| 29 | `src/live/sections/ProvenanceLive.tsx:25 → 25` | Tab `Integrity lineage (MEC04.02)` | `Integrity lineage` |
| 30 | `src/live/domain/mec05.ts:136 → 136` | Consistency outcome label `No invariant violation found (Engine G snapshot)` | `No invariant violation found (snapshot)`. Code `VALID`, tone and explanation unchanged. |
| 31 | `src/live/sections/CustodyLive.tsx:48 → 48` | Pill `Records UNSIGNED (PD-04)` | `Records UNSIGNED` (test value `UNSIGNED` unchanged) |
| 32 | `src/live/sections/CustodyLive.tsx:49 → 49` | Pill `Receipt attestation BLOCKED (PD-02) — receipt UNKNOWN` | `Receipt attestation BLOCKED — receipt UNKNOWN` (test value `RECEIPT_UNKNOWN` unchanged) |
| 33 | `src/live/sections/CustodyLive.tsx:67 → 67` | Table cell `UNSIGNED (PD-04)` | `UNSIGNED` |
| 34 | `src/live/sections/CustodyLive.tsx:68 → 68` | Table cell `UNKNOWN (PD-02)` | `UNKNOWN` |
| 35 | `src/live/sections/CustodyLive.tsx:78 → 78` | Subtitle `… This is not a per-evidence custody summary: coverage is partial until a summary route exists (BR-F0301-04).` | `… This is not a per-evidence custody summary.` |
| 36 | `src/live/sections/AuditLive.tsx:74 → 74` | `Custody holders come only from the custody timeline (DASH-04). Purpose and policy version are not part of the audit entry contract (BR-F0301-05).` | `Custody holders come only from the custody timeline (Chain of Custody). Purpose and policy version are not recorded in audit entries.` |
| 37 | `src/live/sections/UsersLive.tsx:19 → 20` | Own roles `ACT-ORG-ADMIN` (monospace codes) | `Organization administrator` (readable names) |
| 38 | `src/live/sections/UsersLive.tsx:34 → 35` | Users table "Roles" column with `ACT-*` codes | Readable role names. An unknown code is shown as it is. |

## Added

| File | Purpose |
|---|---|
| `src/live/ui/AboutVersion.tsx` | The single "About this version" dialog: every section with its availability (Available / Partly available / Coming soon) and a plain summary. A collapsed "Technical details" (`<details>`, closed by default) holds the build note (old footer), and for each section its id, integration label, limitation, capabilities, supporting capabilities and dependencies, taken unchanged from `src/live/domain/inventory.ts`. |
| `src/live/ui/aboutContext.ts` | React context so a section's availability line can open the dialog. |
| `src/live/ui/presentation.ts` | Availability mapping, plain section summaries, readable role names, the build note, and the list of development markers used by the test. |
| `src/live/ui/presentation.test.tsx` | The new tests (see `CHANGED_TESTS.md`). |

## Kept on purpose (visible after the change)

| Where | Text | Why it was not changed |
|---|---|---|
| Chain of Custody → custody detail (forensic, custodian, auditor) | `Record signature: UNSIGNED (PD-04): custody records carry no per-record signature; …` and `Receipt attestation: BLOCKED (PD-02): external disclosure receipt is not attested` | Server data: the assurance statements returned by `GET /custody/...` (`product/src/veritrace/custody.py:474-475`), rendered verbatim. Changing them requires a backend change, which is outside this task (`product/src` must stay unchanged). |
| System Health (auditor) | `backend: veritrace_math._jcs_serializer/1 (MEC03 substitute for rfc8785==0.1.4)` | Server data from `/health/ready`, rendered verbatim. Same reason. |
| System Health / profile | `version 0.4.0.dev0+mec04` | Server-reported version string. Same reason. |
| Error views (Provenance) | `Engine G reason: …`, `Rejected by the provenance rules (Engine G)` | Error messages must stay exactly as they are (task section 3). They appear only when the server rejects a request, so no screenshot shows them. |
| Provenance edge status tooltip (`src/live/domain/mec05.ts:96`) | `Engine G reports an independent verification …` (hover text of the `Independently verified (laboratory)` status) | Explanation of a verification outcome. It appears only as a tooltip, and only when an edge has that status, which no lab view showed. Left as it is so that no verification-outcome vocabulary changes in this task. |
| About → collapsed list, Artificial Intelligence | `Not connected to the console in this version.` | A plain-language sentence written for the About list. It is not an internal identifier and appears only inside About. |
| Code only (not rendered) | `inventoryFor('DASH-xx')`, `data-section="DASH-xx"`, `data-integration=…` attributes | Internal lookups and test hooks, not visible text. Tests rely on these attributes. |
