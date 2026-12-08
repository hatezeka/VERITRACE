import { expect, test } from '@playwright/test';
import { open } from './helpers';

const PAGES: [string, string][] = [
  ['#/independent-verification', 'ACT-VERIFIER'],
  ['#/independent-verification/PKG-SYN-0002', 'ACT-VERIFIER'],
  ['#/independent-verification?view=tamper', 'ACT-VERIFIER'],
  ['#/reports', 'ACT-SOC-MANAGER'],
  ['#/reports/RPT-SYN-0001?v=2', 'ACT-SOC-MANAGER'],
  ['#/audit', 'ACT-AUDITOR'],
  ['#/audit/AUD-SEG-ALPHA-04', 'ACT-AUDITOR'],
  ['#/system-health', 'ACT-PLATFORM'],
  ['#/system-health/SVC-SYN-OUTBOX', 'ACT-PLATFORM'],
];

for (const [hash, actor] of PAGES) {
  test(`A04 no page-level horizontal overflow: ${hash}`, async ({ page }) => {
    const errors = await open(page, hash, actor);
    const { scroll, client } = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, client: document.documentElement.clientWidth }));
    expect(scroll).toBeLessThanOrEqual(client + 1);
    await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
    expect(errors).toEqual([]);
  });
}

test('A04 reflow at 320 CSS px (WCAG 1.4.10): one detail per section', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 640 });
  for (const [hash, actor] of [
    ['#/independent-verification/PKG-SYN-0001', 'ACT-VERIFIER'], ['#/reports/RPT-SYN-0004', 'ACT-AUDITOR'],
    ['#/audit/AUD-SEG-ALPHA-05', 'ACT-AUDITOR'], ['#/system-health/SVC-SYN-ML', 'ACT-PLATFORM'],
  ] as const) {
    await open(page, hash, actor);
    if (hash.includes('PKG-SYN')) await expect(page.getByTestId('verification-result')).toBeVisible({ timeout: 10_000 });
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow, hash).toBeLessThanOrEqual(1);
  }
});
