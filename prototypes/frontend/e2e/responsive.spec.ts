import { expect, test } from '@playwright/test';
import { open } from './helpers';

const PAGES: [string, string][] = [
  ['#/command', 'ACT-SOC-MANAGER'],
  ['#/assets', 'ACT-ORG-ADMIN'],
  ['#/organizations', 'ACT-ORG-ADMIN'],
  ['#/users-and-roles', 'ACT-ORG-ADMIN'],
];

for (const [hash, actor] of PAGES) {
  test(`no page-level horizontal overflow: ${hash}`, async ({ page }) => {
    const errors = await open(page, hash, actor);
    const { scroll, client } = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, client: document.documentElement.clientWidth }));
    expect(scroll).toBeLessThanOrEqual(client + 1);
    await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
    expect(errors).toEqual([]);
  });
}

test('navigation adapts to viewport (persistent sidebar on desktop, drawer below 1024px)', async ({ page }) => {
  await open(page, '#/command');
  const width = page.viewportSize()!.width;
  const menu = page.getByRole('button', { name: 'Open navigation' });
  if (width >= 1024) {
    await expect(menu).toBeHidden();
    await expect(page.getByRole('navigation', { name: 'Dashboard sections' })).toBeVisible();
  } else {
    await expect(menu).toBeVisible();
    await menu.click();
    const drawer = page.getByRole('dialog', { name: 'Navigation' });
    await expect(drawer).toBeVisible();
    await drawer.locator('[data-section="DASH-13"]').click();
    await expect(drawer).toBeHidden();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText('Assets');
  }
});

test('reflow at 320 CSS px (WCAG 1.4.10)', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 640 });
  await open(page, '#/users-and-roles', 'ACT-ORG-ADMIN');
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(1);
});
