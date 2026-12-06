import { expect, test } from '@playwright/test';
import { open } from './helpers';

const PAGES: [string, string][] = [
  ['#/soc', 'ACT-ANALYST'],
  ['#/soc/ALR-SYN-7001', 'ACT-ANALYST'],
  ['#/soc/EVT-SYN-0022', 'ACT-ANALYST'],
  ['#/threat-intelligence', 'ACT-CTI'],
  ['#/threat-intelligence/CTI-SYN-0101?v=2', 'ACT-CTI'],
  ['#/artificial-intelligence', 'ACT-ANALYST'],
  ['#/artificial-intelligence/JOB-SYN-NLP-0001', 'ACT-CTI'],
  ['#/artificial-intelligence/JOB-SYN-LLM-0003', 'ACT-INCIDENT'],
  ['#/registry/REG-SYN-0004', 'ACT-CUSTODIAN'],
  ['#/registry/BAT-SYN-0001?view=batches', 'ACT-CUSTODIAN'],
];

for (const [hash, actor] of PAGES) {
  test(`A03 no page-level horizontal overflow: ${hash}`, async ({ page }) => {
    const errors = await open(page, hash, actor);
    const { scroll, client } = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, client: document.documentElement.clientWidth }));
    expect(scroll).toBeLessThanOrEqual(client + 1);
    await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
    expect(errors).toEqual([]);
  });
}

test('A03 reflow at 320 CSS px (WCAG 1.4.10): one detail per section', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 640 });
  for (const [hash, actor] of [
    ['#/soc/ALR-SYN-7001', 'ACT-ANALYST'], ['#/threat-intelligence/CTI-SYN-0104', 'ACT-CTI'],
    ['#/artificial-intelligence/JOB-SYN-LLM-0003', 'ACT-INCIDENT'], ['#/registry/BAT-SYN-0001?view=batches', 'ACT-CUSTODIAN'],
  ] as const) {
    await open(page, hash, actor);
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow, hash).toBeLessThanOrEqual(1);
  }
});
