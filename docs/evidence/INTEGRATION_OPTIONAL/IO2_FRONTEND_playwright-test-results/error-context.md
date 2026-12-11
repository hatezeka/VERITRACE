# Instructions

- Following Playwright test failed.
- Explain why, be concise, respect Playwright best practices.
- Provide a snippet of code with the fix, if possible.

# Test info

- Name: a02-responsive.spec.ts >> A02 no page-level horizontal overflow: #/chain-of-custody/EV-SYN-000901?v=1
- Location: e2e\a02-responsive.spec.ts:14:3

# Error details

```
Error: expect(received).toEqual(expected) // deep equality

- Expected  - 1
+ Received  + 3

- Array []
+ Array [
+   "Failed to load resource: net::ERR_NO_BUFFER_SPACE",
+ ]
```

# Page snapshot

```yaml
- generic [ref=e3]:
  - link "Skip to main content" [ref=e4] [cursor=pointer]:
    - /url: "#main"
  - region "Prototype data mode" [ref=e5]:
    - paragraph [ref=e6]: MOCK MODE — synthetic data only .
    - paragraph [ref=e9]: Not connected to any backend or integration.
    - generic [ref=e10]:
      - text: Fixture scenario
      - combobox "Fixture scenario" [ref=e11]:
        - option "Nominal fixtures" [selected]
        - option "Empty results"
        - option "Partial results"
        - option "Dependency unavailable"
        - option "Query error"
        - option "Slow loading (2.5 s)"
  - generic [ref=e13]:
    - banner [ref=e14]:
      - generic [ref=e15]:
        - button "Open navigation" [ref=e16]
        - navigation "Breadcrumb" [ref=e18]:
          - list [ref=e19]:
            - listitem [ref=e20]:
              - link "VERITRACE" [ref=e21] [cursor=pointer]:
                - /url: "#/command"
            - listitem [ref=e22]:
              - link "Chain of Custody" [ref=e25] [cursor=pointer]:
                - /url: "#/chain-of-custody"
            - listitem [ref=e26]:
              - generic [ref=e29]: EV-SYN-000901
        - button "Search" [ref=e30]
        - button "Notifications, 3 synthetic" [ref=e36]:
          - generic [aria-hidden] [ref=e40]: "3"
        - button "Switch to light theme" [ref=e41]
      - group "Simulated session context" [ref=e48]:
        - generic [ref=e49]:
          - generic [ref=e54]: Tenant
          - combobox "Simulated tenant context" [ref=e55] [cursor=pointer]:
            - option "Synthetic Org Alpha" [selected]
            - option "Synthetic Org Bravo"
            - option "Synthetic Org Charlie"
        - generic [ref=e56]:
          - generic [ref=e61]: Simulated role
          - combobox "Simulated actor profile" [ref=e62] [cursor=pointer]:
            - option "SOC manager"
            - option "Organization administrator"
            - option "Platform administrator"
            - option "Security analyst"
            - option "Incident investigator"
            - option "Digital forensic investigator"
            - option "Threat intelligence analyst"
            - option "Evidence custodian" [selected]
            - option "Security auditor"
            - option "Independent external verifier"
            - option "Read-only authorized stakeholder"
        - generic [ref=e63]: Principal PRN-SYN-CUSTODIAN-1
        - generic [ref=e64]: Fixture clock 2026-12-06T09:00:00Z
        - link "View permission matrix" [ref=e65] [cursor=pointer]:
          - /url: "#/users-and-roles?tab=matrix"
    - main [ref=e66]:
      - generic [ref=e67]:
        - generic [ref=e68]:
          - generic [ref=e69]:
            - heading "Chain of Custody" [level=1] [ref=e70]
            - generic [ref=e71]: DASH-04 · M11
            - generic [ref=e72]: Synthetic
          - paragraph [ref=e75]: Show custody history, authority and transfer receipts for exact version.
        - generic [ref=e76]:
          - link "Back to custody timelines (filters preserved)" [ref=e77] [cursor=pointer]:
            - /url: "#/chain-of-custody"
          - generic [ref=e81]:
            - region [ref=e82]:
              - generic [ref=e83]:
                - generic [ref=e84]:
                  - heading [level=2] [ref=e85]:
                    - generic [ref=e86]:
                      - text: Email capture with untrusted markup in subject (synthetic)
                      - generic [ref=e89]: Synthetic
                  - paragraph [ref=e92]: EV-SYN-000901 · version 1 · 3 recorded custody action(s)
                - button "Request custody action" [ref=e94]
              - generic [ref=e97]:
                - generic [ref=e98]:
                  - generic [ref=e99]:
                    - generic [ref=e103]: "Continuity:"
                    - generic [ref=e104]: Disputed
                  - generic [ref=e105]: A dispute or parallel claim exists. Both claims are preserved.
                - generic [ref=e106]:
                  - generic [ref=e107]:
                    - term [ref=e108]: Linked to recorded predecessor
                    - definition [ref=e109]: "0"
                  - generic [ref=e110]:
                    - term [ref=e111]: First recorded action
                    - definition [ref=e112]: "1"
                  - generic [ref=e113]:
                    - term [ref=e114]: Predecessor missing from timeline
                    - definition [ref=e115]: "0"
                  - generic [ref=e116]:
                    - term [ref=e117]: Parallel claim on the same predecessor
                    - definition [ref=e118]: "2"
                  - generic [ref=e119]:
                    - term [ref=e120]: Recorded before its predecessor
                    - definition [ref=e121]: "0"
                  - generic [ref=e122]:
                    - term [ref=e123]: Predecessor is for a different evidence version
                    - definition [ref=e124]: "0"
                - paragraph [ref=e125]:
                  - text: "Signature outcomes other than valid:"
                  - strong [ref=e126]: "0"
                  - text: . Recorded continuity is not independent verification of custody; signatures shown are fixture-declared.
                - link "Evidence record" [ref=e128] [cursor=pointer]:
                  - /url: "#/evidence-vault/EV-SYN-000901?v=1"
            - generic [ref=e134]:
              - region [ref=e135]:
                - generic [ref=e136]:
                  - heading "Timeline (chronological)" [level=2] [ref=e138]
                  - generic [ref=e140]:
                    - checkbox "Only actions needing attention" [ref=e141]
                    - text: Only actions needing attention
                - list "Custody actions" [ref=e143]:
                  - listitem [ref=e144]:
                    - 'button "acquired Custody state: Recorded CUS-SYN-0901-1-01 2026-12-05T01:00:00Z Continuity: First recorded action Signature: Signature: Valid (declared scope) Basis: Fixture-declared by PRN-SYN-FORENSIC-1 (Digital forensic investigator)" [ref=e146]':
                      - generic [ref=e147]:
                        - generic [ref=e148]: acquired
                        - generic "Appended against the checked predecessor with audit." [ref=e149]:
                          - generic [ref=e150]:
                            - generic [ref=e153]: "Custody state:"
                            - generic [ref=e154]: Recorded
                        - generic [ref=e155]: CUS-SYN-0901-1-01
                        - generic [ref=e156]: 2026-12-05T01:00:00Z
                      - generic [ref=e157]:
                        - generic [ref=e158]:
                          - generic [ref=e161]: "Continuity:"
                          - generic [ref=e162]: First recorded action
                        - generic [ref=e163]: "Signature:"
                        - generic "Ran and matched under the named scope and trusted inputs. Valid only for the declared scope." [ref=e164]:
                          - generic [ref=e165]:
                            - generic [ref=e169]: "Signature:"
                            - generic [ref=e170]: Valid (declared scope)
                        - generic "Synthetic fixture value. No computation was performed; this is not a verification result." [ref=e171]:
                          - generic [ref=e172]: "Basis:"
                          - text: Fixture-declared
                        - generic [ref=e173]: by PRN-SYN-FORENSIC-1 (Digital forensic investigator)
                  - listitem [ref=e174]:
                    - 'button "transfer release Custody state: Recorded CUS-SYN-0901-1-02 2026-12-05T05:00:00Z Continuity: Parallel claim on the same predecessor Signature: Signature: Valid (declared scope) Basis: Fixture-declared by PRN-SYN-CUSTODIAN-1 (Evidence custodian)" [ref=e176]':
                      - generic [ref=e177]:
                        - generic [ref=e178]: transfer release
                        - generic "Appended against the checked predecessor with audit." [ref=e179]:
                          - generic [ref=e180]:
                            - generic [ref=e183]: "Custody state:"
                            - generic [ref=e184]: Recorded
                        - generic [ref=e185]: CUS-SYN-0901-1-02
                        - generic [ref=e186]: 2026-12-05T05:00:00Z
                      - generic [ref=e187]:
                        - generic [ref=e188]:
                          - generic [ref=e192]: "Continuity:"
                          - generic [ref=e193]: Parallel claim on the same predecessor
                        - generic [ref=e194]: "Signature:"
                        - generic "Ran and matched under the named scope and trusted inputs. Valid only for the declared scope." [ref=e195]:
                          - generic [ref=e196]:
                            - generic [ref=e200]: "Signature:"
                            - generic [ref=e201]: Valid (declared scope)
                        - generic "Synthetic fixture value. No computation was performed; this is not a verification result." [ref=e202]:
                          - generic [ref=e203]: "Basis:"
                          - text: Fixture-declared
                        - generic [ref=e204]: by PRN-SYN-CUSTODIAN-1 (Evidence custodian)
                  - listitem [ref=e205]:
                    - 'button "transfer release Custody state: Disputed CUS-SYN-0901-1-03 2026-12-05T05:30:00Z Continuity: Parallel claim on the same predecessor Signature: Signature: Valid (declared scope) Basis: Fixture-declared by PRN-SYN-FORENSIC-1 (Digital forensic investigator) Receipt not observed — not inferred from release" [ref=e207]':
                      - generic [ref=e208]:
                        - generic [ref=e209]: transfer release
                        - generic "An immutable challenge or competing fact is recorded; earlier receipt preserved." [ref=e210]:
                          - generic [ref=e211]:
                            - generic [ref=e215]: "Custody state:"
                            - generic [ref=e216]: Disputed
                        - generic [ref=e217]: CUS-SYN-0901-1-03
                        - generic [ref=e218]: 2026-12-05T05:30:00Z
                      - generic [ref=e219]:
                        - generic [ref=e220]:
                          - generic [ref=e224]: "Continuity:"
                          - generic [ref=e225]: Parallel claim on the same predecessor
                        - generic [ref=e226]: "Signature:"
                        - generic "Ran and matched under the named scope and trusted inputs. Valid only for the declared scope." [ref=e227]:
                          - generic [ref=e228]:
                            - generic [ref=e232]: "Signature:"
                            - generic [ref=e233]: Valid (declared scope)
                        - generic "Synthetic fixture value. No computation was performed; this is not a verification result." [ref=e234]:
                          - generic [ref=e235]: "Basis:"
                          - text: Fixture-declared
                        - generic [ref=e236]: by PRN-SYN-FORENSIC-1 (Digital forensic investigator)
                      - generic [ref=e237]: Receipt not observed — not inferred from release
              - region [ref=e238]:
                - heading "Selected action" [level=2] [ref=e241]
                - paragraph [ref=e243]: Select an action in the timeline to inspect it.
    - contentinfo [ref=e244]: VERITRACE A01–A04 frontend prototype · 16 canonical sections (16 prototyped, 0 planned) · synthetic data · not a production system
  - region "Notifications feed"
```

# Test source

```ts
  1  | import { expect, test } from '@playwright/test';
  2  | import { open } from './helpers';
  3  | 
  4  | const PAGES: [string, string][] = [
  5  |   ['#/evidence-vault', 'ACT-FORENSIC'],
  6  |   ['#/evidence-vault/EV-SYN-000310?v=2', 'ACT-FORENSIC'],
  7  |   ['#/evidence-provenance?projection=incident:INC-SYN-0007&node=EV-SYN-000420@1', 'ACT-FORENSIC'],
  8  |   ['#/chain-of-custody/EV-SYN-000901?v=1', 'ACT-CUSTODIAN'],
  9  |   ['#/incident-management', 'ACT-SOC-MANAGER'],
  10 |   ['#/incident-management/INC-SYN-0007', 'ACT-SOC-MANAGER'],
  11 | ];
  12 | 
  13 | for (const [hash, actor] of PAGES) {
  14 |   test(`A02 no page-level horizontal overflow: ${hash}`, async ({ page }) => {
  15 |     const errors = await open(page, hash, actor);
  16 |     if (hash.includes('projection=')) await expect(page.locator('[data-graph-status="ready"]')).toBeVisible({ timeout: 15_000 });
  17 |     const { scroll, client } = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, client: document.documentElement.clientWidth }));
  18 |     expect(scroll).toBeLessThanOrEqual(client + 1);
  19 |     await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
> 20 |     expect(errors).toEqual([]);
     |                    ^ Error: expect(received).toEqual(expected) // deep equality
  21 |   });
  22 | }
  23 | 
  24 | test('A02 graph canvas keeps a usable size and the table alternative is reachable at every viewport', async ({ page }) => {
  25 |   await open(page, '#/evidence-provenance?projection=case:multiple-paths', 'ACT-FORENSIC');
  26 |   await expect(page.locator('[data-graph-status="ready"]')).toBeVisible({ timeout: 15_000 });
  27 |   const box = (await page.getByTestId('graph-canvas').boundingBox())!;
  28 |   expect(box.width).toBeGreaterThanOrEqual(page.viewportSize()!.width < 500 ? 260 : 400);
  29 |   expect(box.height).toBeGreaterThanOrEqual(300);
  30 |   await page.getByRole('tab', { name: 'Accessible table' }).click();
  31 |   await expect(page.getByTestId('graph-table-view')).toBeVisible();
  32 | });
  33 | 
  34 | test('A02 reflow at 320 CSS px (WCAG 1.4.10): vault detail and incident detail', async ({ page }) => {
  35 |   await page.setViewportSize({ width: 320, height: 640 });
  36 |   for (const [hash, actor] of [['#/evidence-vault/EV-SYN-000310?v=3', 'ACT-FORENSIC'], ['#/incident-management/INC-SYN-0007', 'ACT-SOC-MANAGER']] as const) {
  37 |     await open(page, hash, actor);
  38 |     const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  39 |     expect(overflow).toBeLessThanOrEqual(1);
  40 |   }
  41 | });
  42 | 
```