import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';
import { open } from './helpers';

// A02 axe checks (WCAG 2.2 AA tag set, same as A01), dark and light themes, all viewports.
const PAGES: [string, string][] = [
  ['#/evidence-vault', 'ACT-FORENSIC'],
  ['#/evidence-vault/EV-SYN-000310?v=2', 'ACT-FORENSIC'],
  ['#/evidence-provenance', 'ACT-FORENSIC'],
  ['#/evidence-provenance?projection=incident:INC-SYN-0007&node=EV-SYN-000420@1&mode=ancestors', 'ACT-FORENSIC'],
  ['#/evidence-provenance?projection=case:forbidden-cycle&view=table', 'ACT-FORENSIC'],
  ['#/evidence-provenance?projection=incident:INC-SYN-0007&edge=EDG-SYN-00002', 'ACT-FORENSIC'],
  ['#/chain-of-custody', 'ACT-CUSTODIAN'],
  ['#/chain-of-custody/EV-SYN-000901?v=1', 'ACT-CUSTODIAN'],
  ['#/incident-management', 'ACT-SOC-MANAGER'],
  ['#/incident-management/INC-SYN-0007', 'ACT-SOC-MANAGER'],
  ['#/evidence-vault', 'ACT-SOC-MANAGER'],
];

for (const theme of ['dark', 'light'] as const) {
  for (const [hash, actor] of PAGES) {
    test(`A02 axe WCAG 2.2 AA: ${hash} as ${actor} (${theme})`, async ({ page }) => {
      await open(page, hash, actor, { 'vt.theme': theme });
      if (hash.includes('projection=')) await expect(page.locator('[data-graph-status="ready"], [data-testid="graph-table-view"]').first()).toBeVisible({ timeout: 15_000 });
      const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
      expect(results.violations.map((v) => `${v.id} (${v.impact}): ${v.nodes.slice(0, 4).map((n) => n.target.join(' ')).join(' | ')}`)).toEqual([]);
    });
  }
}

test('A02 simulated-action dialog keeps focus, is axe-clean and returns focus', async ({ page }) => {
  await open(page, '#/incident-management/INC-SYN-0008', 'ACT-SOC-MANAGER');
  await page.getByRole('tab', { name: 'Review & transitions' }).click();
  const trigger = page.locator('[data-transition="REVIEW->CLOSED"]').getByRole('button', { name: 'Request transition' });
  await trigger.click();
  await expect(page.getByRole('dialog')).toBeVisible();
  for (let i = 0; i < 8; i++) await page.keyboard.press('Tab');
  expect(await page.evaluate(() => !!document.activeElement?.closest('[role="dialog"]'))).toBe(true);
  const results = await new AxeBuilder({ page }).include('[role="dialog"]').withTags(['wcag2a', 'wcag2aa', 'wcag22aa']).analyze();
  expect(results.violations.map((v) => v.id)).toEqual([]);
  await page.keyboard.press('Escape');
  await expect(trigger).toBeFocused();
});

test('graph viewport changes are instant under prefers-reduced-motion and animated otherwise', async ({ page, browser }) => {
  const fitAnimated = async (pg: typeof page) => {
    await pg.addInitScript(() => localStorage.setItem('vt.e2eProbe', '1'));
    await open(pg, '#/evidence-provenance?projection=incident:INC-SYN-0007', 'ACT-FORENSIC');
    await expect(pg.locator('[data-graph-status="ready"]')).toBeVisible({ timeout: 15_000 });
    await pg.waitForFunction(() => !!window.__vtGraphProbe);
    await pg.getByRole('button', { name: 'Zoom in' }).click();
    await pg.getByRole('button', { name: 'Zoom in' }).click();
    return pg.evaluate(() => {
      (Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.trim() === 'Fit') as HTMLButtonElement).click();
      return window.__vtGraphProbe!.animated();
    });
  };
  // Control: without the preference the fit is animated, so the check below is sensitive.
  expect(await fitAnimated(page)).toBe(true);
  const ctx = await browser.newContext({ reducedMotion: 'reduce', viewport: { width: 1440, height: 900 } });
  const rp = await ctx.newPage();
  expect(await fitAnimated(rp)).toBe(false);
  await ctx.close();
});
