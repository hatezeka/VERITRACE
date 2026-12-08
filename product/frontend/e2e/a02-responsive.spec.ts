import { expect, test } from '@playwright/test';
import { open } from './helpers';

const PAGES: [string, string][] = [
  ['#/evidence-vault', 'ACT-FORENSIC'],
  ['#/evidence-vault/EV-SYN-000310?v=2', 'ACT-FORENSIC'],
  ['#/evidence-provenance?projection=incident:INC-SYN-0007&node=EV-SYN-000420@1', 'ACT-FORENSIC'],
  ['#/chain-of-custody/EV-SYN-000901?v=1', 'ACT-CUSTODIAN'],
  ['#/incident-management', 'ACT-SOC-MANAGER'],
  ['#/incident-management/INC-SYN-0007', 'ACT-SOC-MANAGER'],
];

for (const [hash, actor] of PAGES) {
  test(`A02 no page-level horizontal overflow: ${hash}`, async ({ page }) => {
    const errors = await open(page, hash, actor);
    if (hash.includes('projection=')) await expect(page.locator('[data-graph-status="ready"]')).toBeVisible({ timeout: 15_000 });
    const { scroll, client } = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, client: document.documentElement.clientWidth }));
    expect(scroll).toBeLessThanOrEqual(client + 1);
    await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
    expect(errors).toEqual([]);
  });
}

test('A02 graph canvas keeps a usable size and the table alternative is reachable at every viewport', async ({ page }) => {
  await open(page, '#/evidence-provenance?projection=case:multiple-paths', 'ACT-FORENSIC');
  await expect(page.locator('[data-graph-status="ready"]')).toBeVisible({ timeout: 15_000 });
  const box = (await page.getByTestId('graph-canvas').boundingBox())!;
  expect(box.width).toBeGreaterThanOrEqual(page.viewportSize()!.width < 500 ? 260 : 400);
  expect(box.height).toBeGreaterThanOrEqual(300);
  await page.getByRole('tab', { name: 'Accessible table' }).click();
  await expect(page.getByTestId('graph-table-view')).toBeVisible();
});

test('A02 reflow at 320 CSS px (WCAG 1.4.10): vault detail and incident detail', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 640 });
  for (const [hash, actor] of [['#/evidence-vault/EV-SYN-000310?v=3', 'ACT-FORENSIC'], ['#/incident-management/INC-SYN-0007', 'ACT-SOC-MANAGER']] as const) {
    await open(page, hash, actor);
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow).toBeLessThanOrEqual(1);
  }
});
