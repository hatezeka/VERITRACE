import { expect, test, type Page } from '@playwright/test';
import { open } from './helpers';

// A02 functional checks (desktop). Synthetic fixtures only; the graph probe is read-only and opt-in.
const enableProbe = (page: Page) => page.addInitScript(() => localStorage.setItem('vt.e2eProbe', '1'));
async function graphReady(page: Page) {
  await expect(page.locator('[data-graph-status="ready"]')).toBeVisible({ timeout: 15_000 });
  if (await page.evaluate(() => localStorage.getItem('vt.e2eProbe') === '1')) await page.waitForFunction(() => !!window.__vtGraphProbe);
}
/**
 * Pointer click at a rendered graph coordinate. Geometry is re-read immediately before each attempt
 * (after fonts settle) so a late layout shift above the canvas cannot misdirect the click; the
 * assertion that the click selected the intended element is made by the caller.
 */
async function clickGraphPoint(page: Page, point: () => Promise<{ x: number; y: number }>) {
  await page.evaluate(() => document.fonts.ready.then(() => undefined));
  const canvas = page.getByTestId('graph-canvas');
  await canvas.evaluate((e) => e.scrollIntoView({ block: 'center' }));
  await expect(async () => {
    const box = (await canvas.boundingBox())!;
    const p = await point();
    await page.mouse.click(box.x + p.x, box.y + p.y);
    await expect(page.locator('[data-testid="node-detail"], [data-testid="edge-detail"]').first()).toBeVisible({ timeout: 1_000 });
  }).toPass({ timeout: 10_000 });
}
/** A fresh page per case: same-document hash changes would neither reload nor re-apply the simulated actor. */
async function fresh(page: Page, hash: string, actor: string, probe = false) {
  const p = await page.context().newPage();
  if (probe) await enableProbe(p);
  await open(p, hash, actor);
  return p;
}

test('A02 sections are developed, reachable from navigation and free of console errors', async ({ page }) => {
  const errors = await open(page, '#/command', 'ACT-FORENSIC');
  const nav = page.getByRole('navigation', { name: 'Dashboard sections' });
  for (const [id, name] of [['DASH-02', 'Evidence Vault'], ['DASH-03', 'Evidence Provenance'], ['DASH-04', 'Chain of Custody'], ['DASH-05', 'Incident Management']]) {
    await nav.locator(`[data-section="${id}"]`).click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(name!);
    await expect(page.locator('[data-section-status="PLANNED"]')).toHaveCount(0);
    await expect(nav.locator(`[data-section="${id}"]`).getByText('Planned')).toHaveCount(0);
  }
  // A03 (CLAUDE.A03): DASH-06..09 became developed, so 16 − 12 developed = 4 planned (A02 value: 8).
  // A04 (CLAUDE.A04): DASH-10/11/12/16 became developed, so 16 − 16 developed = 0 planned (A03 value: 4).
  await expect(nav.getByText('Planned', { exact: true })).toHaveCount(0);
  expect(errors).toEqual([]);
});

test('cross-section deep links: incident → evidence → custody → provenance, with back/forward', async ({ page }) => {
  const errors = await open(page, '#/incident-management/INC-SYN-0007', 'ACT-FORENSIC');
  // The forensic investigator is assigned to INC-SYN-0007.
  await page.getByRole('link', { name: 'EV-SYN-000310@2' }).click();
  await expect(page.locator('[data-evidence="EV-SYN-000310@2"]')).toBeVisible();
  await page.getByRole('link', { name: 'Custody timeline' }).click();
  await expect(page.locator('[data-custody="EV-SYN-000310@2"]')).toBeVisible();
  await page.getByRole('link', { name: 'Evidence record' }).click();
  await expect(page.locator('[data-evidence="EV-SYN-000310@2"]')).toBeVisible();
  await page.getByRole('link', { name: 'Provenance graph' }).click();
  await expect(page.locator('[data-projection="incident:INC-SYN-0007"]')).toBeVisible();
  await graphReady(page);
  await expect(page.getByTestId('node-detail')).toHaveAttribute('data-node', 'EV-SYN-000310@2');
  await page.goBack();
  await expect(page.locator('[data-evidence="EV-SYN-000310@2"]')).toBeVisible();
  await page.goBack();
  await expect(page.locator('[data-custody="EV-SYN-000310@2"]')).toBeVisible();
  await page.goForward();
  await expect(page.locator('[data-evidence="EV-SYN-000310@2"]')).toBeVisible();
  expect(errors).toEqual([]);
});

test('return to a filtered vault view after opening a record', async ({ page }) => {
  await open(page, '#/evidence-vault', 'ACT-FORENSIC');
  await page.getByLabel('Evidence type').selectOption('EMAIL');
  await page.getByLabel('Versions').selectOption('all');
  await expect(page).toHaveURL(/type=EMAIL/);
  await page.locator('[data-evidence-link="EV-SYN-000901@1"]').click();
  await expect(page.locator('[data-evidence="EV-SYN-000901@1"]')).toBeVisible();
  await page.getByRole('link', { name: /Back to vault/ }).click();
  await expect(page.getByLabel('Evidence type')).toHaveValue('EMAIL');
  await expect(page.getByLabel('Versions')).toHaveValue('all');
  await expect(page.locator('[data-evidence-link="EV-SYN-000901@1"]')).toBeVisible();
});

test('invalid, missing, foreign and unauthorized IDs show one indistinguishable denied state', async ({ page }) => {
  const texts: string[] = [];
  for (const [id, actor] of [['EV-SYN-B00001', 'ACT-FORENSIC'], ['EV-SYN-000000', 'ACT-FORENSIC'], ['not-an-id', 'ACT-FORENSIC'], ['EV-SYN-000310', 'ACT-FORENSIC']] as const) {
    const p = await fresh(page, `#/evidence-vault/${id}`, actor);
    await expect(p.locator('main [data-state="denied"], main [data-evidence]').first()).toBeVisible();
    texts.push((await p.locator('main').innerText()).replace(id, '<ID>'));
    await p.close();
  }
  // The last case is a real, visible record: it must differ (sanity check that the comparison is meaningful).
  expect(new Set(texts.slice(0, 3)).size).toBe(1);
  expect(texts[0]).toContain('Not available in your current scope');
  expect(texts[0]).not.toMatch(/EV-SYN-\d|B00001|Bravo/);
  expect(texts[3]).not.toBe(texts[0]);
  const mgr = await fresh(page, '#/evidence-vault/EV-SYN-000310', 'ACT-SOC-MANAGER');
  await expect(mgr.locator('main [data-state="denied"]')).toBeVisible();
  expect((await mgr.locator('main').innerText()).replace('EV-SYN-000310', '<ID>')).toBe(texts[0]);
});

test('graph: rendered nodes, click selection, search-to-centre, zoom/fit, filters and reset', async ({ page }) => {
  await enableProbe(page);
  const errors = await open(page, '#/evidence-provenance?projection=incident:INC-SYN-0007', 'ACT-FORENSIC');
  await graphReady(page);
  const pos = await page.evaluate(() => window.__vtGraphProbe!.positions());
  expect(Object.keys(pos)).toHaveLength(19);
  // Click on the node's rendered position selects it (pointer interaction with the canvas).
  const canvas = page.getByTestId('graph-canvas');
  await clickGraphPoint(page, () => page.evaluate(() => window.__vtGraphProbe!.positions()['EV-SYN-000310@3']!));
  await expect(page.getByTestId('node-detail')).toHaveAttribute('data-node', 'EV-SYN-000310@3');
  await expect(page).toHaveURL(/node=EV-SYN-000310%403|node=EV-SYN-000310@3/);
  // Zoom buttons change the zoom level; fit restores a bounded view.
  const z0 = await page.evaluate(() => window.__vtGraphProbe!.zoom());
  await page.getByRole('button', { name: 'Zoom in' }).click();
  await expect.poll(() => page.evaluate(() => window.__vtGraphProbe!.zoom())).toBeGreaterThan(z0);
  await page.getByRole('button', { name: 'Fit' }).click();
  // Keyboard pan/zoom on the focused canvas.
  await canvas.focus();
  const before = await page.evaluate(() => window.__vtGraphProbe!.positions()['INC-SYN-0007']!.x);
  await page.keyboard.press('ArrowRight');
  await expect.poll(() => page.evaluate(() => window.__vtGraphProbe!.positions()['INC-SYN-0007']!.x)).toBeLessThan(before);
  // Search selects and centres.
  await page.getByLabel('Find node by ID or label').fill('VR-SYN');
  await page.getByTestId('search-hits').getByRole('button').first().click();
  await expect(page.getByTestId('node-detail')).toHaveAttribute('data-node', 'VR-SYN-0310-2-02');
  // Highlight mode + display filter.
  await page.getByLabel('Highlight').selectOption('descendants');
  await expect(page.getByTestId('analysis-summary')).toBeVisible();
  await page.getByText('Display filters').click();
  await page.getByRole('checkbox', { name: 'Custody action' }).uncheck();
  await expect.poll(() => page.evaluate(() => window.__vtGraphProbe!.metrics()!.lastFilterMs)).not.toBeNull();
  await page.getByRole('button', { name: 'Reset view and filters' }).click();
  await expect(page).toHaveURL(/projection=incident%3AINC-SYN-0007$|projection=incident:INC-SYN-0007$/);
  await expect(page.getByRole('checkbox', { name: 'Custody action' })).toBeChecked();
  expect(errors).toEqual([]);
});

test('graph: relationship selection by canvas click, deep link and table inspect; a conflicted edge is never shown as verified', async ({ page }) => {
  await enableProbe(page);
  const errors = await open(page, '#/evidence-provenance?projection=incident:INC-SYN-0007', 'ACT-FORENSIC');
  await graphReady(page);
  // An uncontested edge (performed_by) is clicked at its rendered midpoint.
  await clickGraphPoint(page, () => page.evaluate(() => window.__vtGraphProbe!.edgeMidpoints()['EDG-SYN-00004']!));
  await expect(page.getByTestId('edge-detail')).toHaveAttribute('data-edge', 'EDG-SYN-00004');
  await expect(page.getByTestId('edge-detail')).toContainText('performed by');
  await expect(page).toHaveURL(/edge=EDG-SYN-00004/);
  await expect(page).not.toHaveURL(/node=/);
  // Selecting an endpoint from the edge panel switches to node selection.
  await page.getByTestId('edge-detail').getByRole('button', { name: 'SVC-SYN-COLLECTOR-01' }).click();
  await expect(page.getByTestId('node-detail')).toHaveAttribute('data-node', 'SVC-SYN-COLLECTOR-01');
  await expect(page).not.toHaveURL(/edge=/);
  // Table alternative: inspect the disputed relationship.
  await page.getByRole('tab', { name: 'Accessible table' }).click();
  await page.getByRole('button', { name: 'Inspect relationship EDG-SYN-00002' }).click();
  const d = page.getByTestId('edge-detail');
  await expect(d).toHaveAttribute('data-edge', 'EDG-SYN-00002');
  await expect(d.locator('[data-token]').first()).toHaveAttribute('data-token', 'CONFLICTED');
  await expect(d).toContainText('CNF-SYN-0420');
  await expect(d).toContainText('does not make a relationship verified');
  expect(errors).toEqual([]);
});

test('graph: an edge deep link opens the relationship; an unknown edge is reported neutrally', async ({ page }) => {
  const p = await fresh(page, '#/evidence-provenance?projection=incident:INC-SYN-0007&edge=EDG-SYN-00002', 'ACT-FORENSIC');
  await expect(p.getByTestId('edge-detail')).toHaveAttribute('data-edge', 'EDG-SYN-00002');
  await p.close();
  const q = await fresh(page, '#/evidence-provenance?projection=incident:INC-SYN-0007&edge=EDG-NOPE', 'ACT-FORENSIC');
  await expect(q.getByText('Requested relationship not visible')).toBeVisible();
  await expect(q.getByTestId('edge-detail')).toHaveCount(0);
  await q.close();
});

test('graph: missing endpoint is drawn as an explicit placeholder and listed in the table', async ({ page }) => {
  await enableProbe(page);
  await open(page, '#/evidence-provenance?projection=case:missing-parent', 'ACT-FORENSIC');
  await graphReady(page);
  const ids = Object.keys(await page.evaluate(() => window.__vtGraphProbe!.positions()));
  expect(ids.some((id) => id.includes('missing:EV-SYN-000899@1'))).toBe(true);
  await page.getByRole('tab', { name: 'Accessible table' }).click();
  await expect(page.getByTestId('graph-table-view').getByText('EV-SYN-000899@1 (missing)')).toBeVisible();
});

test('graph renders all scale projections; 1,600 is bounded at 1,200 and labelled partial', async ({ page }) => {
  for (const n of [25, 100, 500, 1000, 1600]) {
    const p = await fresh(page, `#/evidence-provenance?projection=scale:${n}`, 'ACT-FORENSIC', true);
    await graphReady(p);
    expect(Object.keys(await p.evaluate(() => window.__vtGraphProbe!.positions()))).toHaveLength(Math.min(n, 1200));
    await expect(p.getByTestId('projection-status')).toHaveAttribute('data-completeness', n > 1200 ? 'PARTIAL' : 'COMPLETE');
    await p.close();
  }
});

test('verifier sees only the disclosed slice of evidence and provenance', async ({ page }) => {
  const v = await fresh(page, '#/evidence-vault', 'ACT-VERIFIER');
  await expect(v.locator('[data-evidence-link]')).toHaveCount(1);
  await expect(v.locator('[data-evidence-link="EV-SYN-000310@3"]')).toBeVisible();
  const g = await fresh(page, '#/evidence-provenance?projection=incident:INC-SYN-0007', 'ACT-VERIFIER');
  await expect(g.getByTestId('projection-status')).toHaveAttribute('data-completeness', 'PARTIAL');
  await expect(g.getByTestId('projection-status')).toContainText('Disclosed graph slice');
});

test('untrusted text never executes (evidence preview, incident title, custody reason)', async ({ page }) => {
  for (const [hash, actor] of [['#/evidence-vault/EV-SYN-000901?v=1&tab=preview', 'ACT-FORENSIC'], ['#/incident-management/INC-SYN-0012', 'ACT-SOC-MANAGER'], ['#/incident-management', 'ACT-SOC-MANAGER'], ['#/chain-of-custody/EV-SYN-000901?v=1', 'ACT-CUSTODIAN']] as const) {
    const p = await fresh(page, hash, actor);
    await expect(p.locator('main [data-state="ready"]').first()).toBeVisible();
    expect(await p.evaluate(() => (window as unknown as { __xss?: number }).__xss)).toBeUndefined();
    expect(await p.locator('main img').count()).toBe(0);
    await p.close();
  }
});

test('browser SHA-256 recomputation is shown separately and reports the deliberate v2 mismatch', async ({ page }) => {
  await open(page, '#/evidence-vault/EV-SYN-000310?v=2', 'ACT-FORENSIC');
  const box = page.getByTestId('browser-recompute');
  await box.getByRole('button').click();
  await expect(box).toHaveAttribute('data-recompute', 'MISMATCH');
  await expect(box).toContainText('does not match the recorded digest');
  const v3 = await fresh(page, '#/evidence-vault/EV-SYN-000310?v=3', 'ACT-FORENSIC');
  await v3.getByTestId('browser-recompute').getByRole('button').click();
  await expect(v3.getByTestId('browser-recompute')).toHaveAttribute('data-recompute', 'MATCH');
  // The fixture outcome badge is unchanged by the recomputation (separate claim).
  await expect(v3.locator('[data-check="raw-hash"] [data-token="VALID"]')).toBeVisible();
});

test('custody: keyboard-only selection of a timeline action and simulated request dialog', async ({ page }) => {
  await open(page, '#/chain-of-custody/EV-SYN-000906?v=1', 'ACT-INCIDENT');
  const ev = page.locator('[data-event="CUS-SYN-0906-1-03"] button');
  await ev.focus();
  await page.keyboard.press('Enter');
  await expect(page.getByTestId('custody-event-detail')).toContainText('Proposed transfer');
  await page.getByRole('button', { name: 'Request custody action' }).focus();
  await page.keyboard.press('Enter');
  await expect(page.getByRole('dialog')).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(page.getByRole('dialog')).toBeHidden();
});

test('incident filters: state and evidence filters persist in the URL and through reload', async ({ page }) => {
  await open(page, '#/incident-management', 'ACT-SOC-MANAGER');
  await page.getByLabel('State (SM-09)').selectOption('REVIEW');
  await expect(page.locator('[data-incident-link]')).toHaveCount(2);
  await page.reload();
  await expect(page.getByLabel('State (SM-09)')).toHaveValue('REVIEW');
  await expect(page.locator('[data-incident-link]')).toHaveCount(2);
  await page.getByLabel('Evidence', { exact: true }).selectOption('GAPS');
  await expect(page.locator('[data-state="no-match"]')).toBeVisible();
});
