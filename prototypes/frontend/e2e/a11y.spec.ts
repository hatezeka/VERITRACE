import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';
import { open } from './helpers';

const PAGES: [string, string][] = [
  ['#/command', 'ACT-SOC-MANAGER'],
  ['#/assets', 'ACT-ORG-ADMIN'],
  ['#/assets/AST-SYN-0003', 'ACT-ORG-ADMIN'],
  ['#/organizations/TEN-SYN-ALPHA', 'ACT-ORG-ADMIN'],
  ['#/users-and-roles', 'ACT-ORG-ADMIN'],
  ['#/users-and-roles?tab=matrix', 'ACT-ORG-ADMIN'],
  ['#/system-health', 'ACT-ORG-ADMIN'],
];

for (const theme of ['dark', 'light'] as const) {
  for (const [hash, actor] of PAGES) {
    test(`axe WCAG 2.2 AA: ${hash} (${theme})`, async ({ page }) => {
      await open(page, hash, actor, { 'vt.theme': theme });
      const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
      expect(results.violations.map((v) => `${v.id} (${v.impact}): ${v.nodes.slice(0, 4).map((n) => n.target.join(' ')).join(' | ')}`)).toEqual([]);
    });
  }
}

test('dialog keeps focus and is axe-clean', async ({ page }) => {
  await open(page, '#/users-and-roles', 'ACT-ORG-ADMIN');
  await page.getByRole('button', { name: 'Request role grant' }).click();
  await expect(page.getByRole('dialog')).toBeVisible();
  for (let i = 0; i < 8; i++) await page.keyboard.press('Tab');
  expect(await page.evaluate(() => !!document.activeElement?.closest('[role="dialog"]'))).toBe(true);
  const results = await new AxeBuilder({ page }).include('[role="dialog"]').withTags(['wcag2a', 'wcag2aa', 'wcag22aa']).analyze();
  expect(results.violations.map((v) => v.id)).toEqual([]);
  await page.keyboard.press('Escape');
  await expect(page.getByRole('button', { name: 'Request role grant' })).toBeFocused();
});

test('reduced motion disables skeleton animation', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await open(page, '#/command');
  await page.getByTestId('mock-banner').getByRole('combobox').selectOption('slow');
  const dur = await page.locator('.skeleton').first().evaluate((e) => getComputedStyle(e).animationDuration);
  expect(parseFloat(dur)).toBeLessThan(0.01);
});
