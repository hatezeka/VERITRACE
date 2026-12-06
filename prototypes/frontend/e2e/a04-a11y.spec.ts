import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';
import { open } from './helpers';

// A04 axe checks (WCAG 2.2 AA tag set, same as A01–A03), dark and light themes, all viewports.
// Automated checks only: they do not establish WCAG conformance.
const PAGES: [string, string][] = [
  ['#/independent-verification', 'ACT-VERIFIER'],
  ['#/independent-verification/PKG-SYN-0001', 'ACT-VERIFIER'],
  ['#/independent-verification/PKG-SYN-0002', 'ACT-VERIFIER'],
  ['#/independent-verification?view=import', 'ACT-VERIFIER'],
  ['#/independent-verification?view=tamper', 'ACT-VERIFIER'],
  ['#/independent-verification?view=trust', 'ACT-AUDITOR'],
  ['#/reports', 'ACT-SOC-MANAGER'],
  ['#/reports/RPT-SYN-0001?v=2', 'ACT-SOC-MANAGER'],
  ['#/reports/RPT-SYN-0005', 'ACT-ORG-ADMIN'],
  ['#/audit', 'ACT-AUDITOR'],
  ['#/audit/AUD-SYN-ALPHA01-001', 'ACT-AUDITOR'],
  ['#/audit?view=segments', 'ACT-AUDITOR'],
  ['#/audit/AUD-SEG-ALPHA-02', 'ACT-AUDITOR'],
  ['#/system-health', 'ACT-PLATFORM'],
  ['#/system-health/SVC-SYN-COLLECTOR-01', 'ACT-PLATFORM'],
];
const settle = async (page: import('@playwright/test').Page, hash: string) => {
  if (/PKG-SYN/.test(hash)) await expect(page.getByTestId('verification-result')).toBeVisible({ timeout: 10_000 });
  if (/AUD-SEG/.test(hash)) await expect(page.getByTestId('segment-integrity')).not.toHaveAttribute('data-integrity', 'PENDING');
  if (/AUD-SYN/.test(hash)) await expect(page.getByTestId('entry-integrity')).toHaveAttribute('data-digest-match', /MATCH|MISMATCH|NOT_RECOMPUTED/);
};

for (const theme of ['dark', 'light'] as const) {
  for (const [hash, actor] of PAGES) {
    test(`A04 axe WCAG 2.2 AA: ${hash} as ${actor} (${theme})`, async ({ page }) => {
      await open(page, hash, actor, { 'vt.theme': theme });
      await settle(page, hash);
      const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
      expect(results.violations.map((v) => `${v.id} (${v.impact}): ${v.nodes.slice(0, 4).map((n) => n.target.join(' ')).join(' | ')}`)).toEqual([]);
    });
  }
}

test('A04 keyboard: the tamper demonstration runs to completion without a pointer', async ({ page }, info) => {
  test.skip(info.project.name !== 'desktop', 'keyboard path checked once');
  await open(page, '#/independent-verification?view=tamper', 'ACT-VERIFIER');
  for (let i = 0; i < 10; i++) {
    await page.getByTestId('demo-next').focus();
    await page.keyboard.press('Enter');
    await expect(page.getByTestId('tamper-demo')).toHaveAttribute('data-step', String(i + 1));
  }
  await expect(page.getByTestId('original-rehash')).toHaveAttribute('data-unchanged', 'true');
});

test('A04 print view and simulated report action dialogs keep focus, are axe-clean and return focus', async ({ page }, info) => {
  test.skip(info.project.name !== 'desktop', 'dialog checked once');
  await open(page, '#/reports/RPT-SYN-0005', 'ACT-ORG-ADMIN');
  for (const trigger of [page.getByRole('button', { name: 'Print view' }), page.locator('[data-report-action="approve"]')]) {
    await trigger.click();
    await expect(page.getByRole('dialog')).toBeVisible();
    for (let i = 0; i < 8; i++) await page.keyboard.press('Tab');
    expect(await page.evaluate(() => !!document.activeElement?.closest('[role="dialog"]'))).toBe(true);
    const results = await new AxeBuilder({ page }).include('[role="dialog"]').withTags(['wcag2a', 'wcag2aa', 'wcag22aa']).analyze();
    expect(results.violations.map((v) => v.id)).toEqual([]);
    await page.keyboard.press('Escape');
    await expect(trigger).toBeFocused();
  }
});
