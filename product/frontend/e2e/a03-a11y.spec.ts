import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';
import { open } from './helpers';

// A03 axe checks (WCAG 2.2 AA tag set, same as A01/A02), dark and light themes, all viewports.
// Automated checks only: they do not establish WCAG conformance.
const PAGES: [string, string][] = [
  ['#/soc', 'ACT-ANALYST'],
  ['#/soc?view=events', 'ACT-ANALYST'],
  ['#/soc?view=sources', 'ACT-ANALYST'],
  ['#/soc/ALR-SYN-7001', 'ACT-ANALYST'],
  ['#/soc/EVT-SYN-0022', 'ACT-ANALYST'],
  ['#/threat-intelligence', 'ACT-CTI'],
  ['#/threat-intelligence/CTI-SYN-0101?v=2', 'ACT-CTI'],
  ['#/threat-intelligence?view=sharing', 'ACT-CTI'],
  ['#/artificial-intelligence', 'ACT-ANALYST'],
  ['#/artificial-intelligence/JOB-SYN-ML-0001', 'ACT-ANALYST'],
  ['#/artificial-intelligence/JOB-SYN-NLP-0001', 'ACT-CTI'],
  ['#/artificial-intelligence/JOB-SYN-LLM-0003', 'ACT-INCIDENT'],
  ['#/registry', 'ACT-CUSTODIAN'],
  ['#/registry/REG-SYN-0004', 'ACT-CUSTODIAN'],
  ['#/registry/BAT-SYN-0003?view=batches', 'ACT-CUSTODIAN'],
  ['#/registry?view=representations', 'ACT-AUDITOR'],
];

for (const theme of ['dark', 'light'] as const) {
  for (const [hash, actor] of PAGES) {
    test(`A03 axe WCAG 2.2 AA: ${hash} as ${actor} (${theme})`, async ({ page }) => {
      await open(page, hash, actor, { 'vt.theme': theme });
      if (hash.includes('BAT-SYN')) await expect(page.getByTestId('merkle-recompute')).toHaveAttribute('data-recompute', /^(MATCH|MISMATCH|NO_DECLARED_ROOT)$/);
      const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
      expect(results.violations.map((v) => `${v.id} (${v.impact}): ${v.nodes.slice(0, 4).map((n) => n.target.join(' ')).join(' | ')}`)).toEqual([]);
    });
  }
}

test('A03 keyboard: view navigation and NLP spans are operable without a pointer', async ({ page }, info) => {
  test.skip(info.project.name !== 'desktop', 'keyboard path checked once');
  await open(page, '#/artificial-intelligence', 'ACT-ANALYST');
  const ml = page.locator('[data-testid="view-nav"] a[data-view="ml"]');
  await ml.focus();
  await page.keyboard.press('Enter');
  await expect(page).toHaveURL(/view=ml/);
  await open(page, '#/artificial-intelligence/JOB-SYN-NLP-0001', 'ACT-CTI');
  const btn = page.locator('[data-testid="span-text"] button').first();
  await btn.focus();
  await page.keyboard.press('Enter');
  await expect(page.getByTestId('span-detail')).toBeVisible();
});

test('A03 simulated SOC transition dialog keeps focus, is axe-clean and returns focus', async ({ page }, info) => {
  test.skip(info.project.name !== 'desktop', 'dialog checked once');
  await open(page, '#/soc/ALR-SYN-7002', 'ACT-ANALYST');
  const trigger = page.locator('[data-transition="TRIAGED->ESCALATED"]').getByRole('button', { name: 'Request transition' });
  await trigger.click();
  await expect(page.getByRole('dialog')).toBeVisible();
  for (let i = 0; i < 8; i++) await page.keyboard.press('Tab');
  expect(await page.evaluate(() => !!document.activeElement?.closest('[role="dialog"]'))).toBe(true);
  const results = await new AxeBuilder({ page }).include('[role="dialog"]').withTags(['wcag2a', 'wcag2aa', 'wcag22aa']).analyze();
  expect(results.violations.map((v) => v.id)).toEqual([]);
  await page.keyboard.press('Escape');
  await expect(trigger).toBeFocused();
});
