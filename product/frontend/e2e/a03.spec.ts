import { expect, test } from '@playwright/test';
import { open } from './helpers';

// A03 functional checks (desktop). Synthetic fixtures only: no backend, Registry, BCBCTI, chain or model is contacted.

test('A03 sections are developed, reachable from navigation and free of console errors', async ({ page }) => {
  const errors = await open(page, '#/command', 'ACT-ANALYST');
  const nav = page.getByRole('navigation', { name: 'Dashboard sections' });
  for (const [id, name] of [['DASH-06', 'SOC'], ['DASH-07', 'Threat Intelligence'], ['DASH-08', 'Artificial Intelligence'], ['DASH-09', 'Registry']]) {
    await nav.locator(`[data-section="${id}"]`).click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(name!);
    await expect(page.locator('[data-section-status="PLANNED"]')).toHaveCount(0);
  }
  // A04 (CLAUDE.A04): DASH-10/11/12/16 became developed, so no section remains planned (A03 value: 4).
  await expect(nav.getByText('Planned', { exact: true })).toHaveCount(0);
  expect(errors).toEqual([]);
});

test('no request leaves the preview origin while browsing every A03 section', async ({ page }) => {
  const foreign: string[] = [];
  page.on('request', (r) => { if (!r.url().startsWith('http://127.0.0.1:4173/') && !r.url().startsWith('data:')) foreign.push(r.url()); });
  for (const [hash, actor] of [
    ['#/soc/ALR-SYN-7002', 'ACT-ANALYST'], ['#/threat-intelligence/CTI-SYN-0104', 'ACT-CTI'], ['#/threat-intelligence?view=sharing', 'ACT-CTI'],
    ['#/artificial-intelligence/JOB-SYN-NLP-0001', 'ACT-CTI'], ['#/artificial-intelligence/JOB-SYN-LLM-0003', 'ACT-INCIDENT'],
    ['#/registry/BAT-SYN-0001?view=batches', 'ACT-CUSTODIAN'], ['#/registry/REG-SYN-0004', 'ACT-CUSTODIAN'],
  ] as const) {
    const p = await page.context().newPage();
    p.on('request', (r) => { if (!r.url().startsWith('http://127.0.0.1:4173/') && !r.url().startsWith('data:')) foreign.push(r.url()); });
    await open(p, hash, actor);
    await p.close();
  }
  expect(foreign).toEqual([]);
});

test('cross-section navigation: alert → CTI version → NLP job → back/forward, filters preserved', async ({ page }) => {
  const errors = await open(page, '#/soc?status=TRIAGED', 'ACT-ANALYST');
  await page.locator('[data-alert-link="ALR-SYN-7002"]').click();
  await expect(page).toHaveURL(/#\/soc\/ALR-SYN-7002/);
  await page.getByRole('link', { name: 'CTI-SYN-0101@2' }).click();
  await expect(page.locator('[data-cti="CTI-SYN-0101@2"]')).toBeVisible();
  await page.getByRole('link', { name: /JOB-SYN-NLP-0001/ }).click();
  await expect(page.locator('[data-job="JOB-SYN-NLP-0001"]')).toBeVisible();
  await page.goBack();
  await expect(page.locator('[data-cti="CTI-SYN-0101@2"]')).toBeVisible();
  await page.goBack();
  await expect(page).toHaveURL(/#\/soc\/ALR-SYN-7002/);
  await page.getByRole('link', { name: /Back to SOC/ }).click();
  await expect(page).toHaveURL(/status=TRIAGED/);
  // The back link is a new history entry, so browser Back returns to the alert.
  await page.goBack();
  await expect(page).toHaveURL(/#\/soc\/ALR-SYN-7002/);
  await page.goForward();
  await expect(page).toHaveURL(/status=TRIAGED/);
  expect(errors).toEqual([]);
});

test('cross-section navigation: Registry commitment → exact evidence version', async ({ page }) => {
  await open(page, '#/registry/REG-SYN-0002', 'ACT-CUSTODIAN');
  await page.getByRole('link', { name: 'EV-SYN-000420@1' }).click();
  await expect(page).toHaveURL(/#\/evidence-vault\/EV-SYN-000420\?v=1/);
  await expect(page.locator('[data-state="loading"]')).toHaveCount(0);
});

test('a link to a record outside scope is denied without revealing whether it exists', async ({ page }) => {
  await open(page, '#/soc/ALR-SYN-B001', 'ACT-ANALYST');
  const a = await page.locator('main').innerText();
  const p2 = await page.context().newPage();
  await open(p2, '#/soc/ALR-SYN-0000', 'ACT-ANALYST');
  const b = await p2.locator('main').innerText();
  expect(a.replace('ALR-SYN-B001', '<id>')).toBe(b.replace('ALR-SYN-0000', '<id>'));
});

test('SOC: an SM-08 transition request is simulated and the alert state is unchanged after reload', async ({ page }) => {
  await open(page, '#/soc/ALR-SYN-7002', 'ACT-ANALYST');
  const row = page.locator('[data-transition="TRIAGED->ESCALATED"]');
  await row.getByRole('button', { name: 'Request transition' }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel(/Purpose/).fill('Escalate for case review');
  await dialog.getByRole('button', { name: 'Record simulated request' }).click();
  await expect(page.getByText(/Simulated request SIM-REQ-\d{4} recorded/)).toBeVisible();
  await page.reload();
  await expect(page.locator('[data-state="loading"]')).toHaveCount(0);
  await expect(page.locator('[data-transition="TRIAGED->ESCALATED"]')).toBeVisible();
});

test('CTI: indicators are inert text (no anchors, no navigation on click)', async ({ page }) => {
  await open(page, '#/threat-intelligence/CTI-SYN-0104', 'ACT-CTI');
  const ind = page.locator('[data-inert-indicator]').first();
  await expect(ind.locator('a')).toHaveCount(0);
  const url = page.url();
  await ind.locator('[data-display]').click();
  expect(page.url()).toBe(url);
  await expect(ind.locator('[data-display]')).toHaveAttribute('data-display', 'defanged');
});

test('AI: ML, NLP and LLM/RAG are independently navigable views', async ({ page }) => {
  await open(page, '#/artificial-intelligence', 'ACT-ANALYST');
  for (const v of ['ml', 'nlp', 'llm'] as const) {
    await page.locator(`[data-testid="view-nav"] a[data-view="${v}"]`).click();
    await expect(page).toHaveURL(new RegExp(`view=${v}`));
    await expect(page.locator(`[data-testid="view-nav"] a[data-view="${v}"]`)).toHaveAttribute('aria-current', 'page');
  }
});

test('NLP: selecting a span shows its offsets; markup inside the document never executes', async ({ page }) => {
  await open(page, '#/artificial-intelligence/JOB-SYN-NLP-0001', 'ACT-CTI');
  await page.locator('[data-testid="span-text"] [data-span] button, [data-testid="span-text"] button').first().click();
  await expect(page.getByTestId('span-detail')).toBeVisible();
  expect(await page.evaluate(() => (window as unknown as { __xss?: number }).__xss)).toBeUndefined();
});

test('Registry: Merkle root recomputed with WebCrypto in a real browser; tamper canary mismatches', async ({ page }) => {
  await open(page, '#/registry/BAT-SYN-0001?view=batches', 'ACT-CUSTODIAN');
  await expect(page.getByTestId('merkle-recompute')).toHaveAttribute('data-recompute', 'MATCH');
  await expect(page.getByTestId('inclusion-proof')).toHaveAttribute('data-valid', 'true');
  const p2 = await page.context().newPage();
  await open(p2, '#/registry/BAT-SYN-0003?view=batches', 'ACT-CUSTODIAN');
  await expect(p2.getByTestId('merkle-recompute')).toHaveAttribute('data-recompute', 'MISMATCH');
});

test('fault scenarios render explicit states for every A03 section', async ({ page }) => {
  for (const [scenario, sel] of [['error', '[data-state="error"]'], ['unavailable', '[data-state="unavailable"]'], ['empty', '[data-state="empty"]']] as const) {
    for (const [hash, actor] of [['#/soc', 'ACT-ANALYST'], ['#/threat-intelligence', 'ACT-CTI'], ['#/artificial-intelligence?view=ml', 'ACT-ANALYST'], ['#/registry', 'ACT-CUSTODIAN']] as const) {
      const p = await page.context().newPage();
      await open(p, hash, actor, { 'vt.scenario': scenario });
      await expect(p.locator(sel).first()).toBeVisible();
      await p.close();
    }
  }
});
