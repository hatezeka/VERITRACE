import { expect, test } from '@playwright/test';
import { open } from './helpers';

const SECTIONS = [
  ['DASH-01', 'Command'], ['DASH-02', 'Evidence Vault'], ['DASH-03', 'Evidence Provenance'], ['DASH-04', 'Chain of Custody'],
  ['DASH-05', 'Incident Management'], ['DASH-06', 'SOC'], ['DASH-07', 'Threat Intelligence'], ['DASH-08', 'Artificial Intelligence'],
  ['DASH-09', 'Registry'], ['DASH-10', 'Independent Verification'], ['DASH-11', 'Reports'], ['DASH-12', 'Audit'],
  ['DASH-13', 'Assets'], ['DASH-14', 'Organizations'], ['DASH-15', 'Users and Roles'], ['DASH-16', 'System Health'],
];
// Developed (non-planned) sections. A01: DASH-01/13/14/15; A02 (CLAUDE.A02) added DASH-02..05;
// A03 (CLAUDE.A03) added DASH-06..09. A04 (CLAUDE.A04) added DASH-10/11/12/16, so no planned section remains
// (A03 value: planned DASH-10/11/12/16).
const A01 = new Set(['DASH-01', 'DASH-02', 'DASH-03', 'DASH-04', 'DASH-05', 'DASH-06', 'DASH-07', 'DASH-08', 'DASH-09', 'DASH-10', 'DASH-11', 'DASH-12', 'DASH-13', 'DASH-14', 'DASH-15', 'DASH-16']);

test('every canonical section is reachable from navigation without console errors', async ({ page }) => {
  const errors = await open(page, '#/command');
  const nav = page.getByRole('navigation', { name: 'Dashboard sections' });
  for (const [id, name] of SECTIONS) {
    await nav.locator(`[data-section="${id}"]`).click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(name!);
    await expect(page.locator('[data-state="loading"]')).toHaveCount(0);
    if (A01.has(id!)) await expect(page.locator('[data-section-status="PLANNED"]')).toHaveCount(0);
    else await expect(page.locator('[data-section-status="PLANNED"]')).toBeVisible();
    await expect(page.getByTestId('mock-banner')).toBeVisible();
  }
  expect(errors).toEqual([]);
});

test('keyboard: skip link, sidebar traversal and visible focus', async ({ page }) => {
  await open(page, '#/command');
  await page.keyboard.press('Tab');
  const skip = page.getByRole('link', { name: 'Skip to main content' });
  await expect(skip).toBeFocused();
  await expect(skip).toBeVisible();
  await page.keyboard.press('Enter');
  await expect(page.locator('#main')).toBeFocused();
  // Focus indicator: outline is rendered on a keyboard-focused control.
  await page.getByRole('link', { name: /^Assets/ }).first().focus();
  await page.keyboard.press('Tab');
  const outline = await page.evaluate(() => getComputedStyle(document.activeElement!).outlineStyle);
  expect(outline).toBe('solid');
});

test('keyboard-only flow: search, open asset, inspect tabs, return with filters', async ({ page }) => {
  await open(page, '#/assets?evidence=MISSING', 'ACT-ORG-ADMIN');
  await page.keyboard.press('Control+k');
  await page.keyboard.type('AST-SYN-0012');
  await expect(page.getByRole('option', { name: /AST-SYN-0012/ })).toBeVisible();
  await page.keyboard.press('ArrowDown');
  await page.keyboard.press('Enter');
  await expect(page).toHaveURL(/#\/assets\/AST-SYN-0012/);
  await expect(page.getByRole('heading', { level: 1 })).toBeFocused();
  const tab = page.getByRole('tab', { name: /Aliases/ });
  await tab.focus();
  await page.keyboard.press('ArrowRight');
  await expect(page.getByRole('tab', { name: /Sources & collectors/ })).toHaveAttribute('aria-selected', 'true');
});

test('untrusted strings never execute and invalid statuses never render as verified', async ({ page }) => {
  const errors = await open(page, '#/assets/AST-SYN-0005', 'ACT-ORG-ADMIN');
  await page.getByRole('tab', { name: /Evidence references/ }).click();
  await expect(page.locator('[data-evidence-id="EV-SYN-CANARY1"] [data-status]')).toHaveAttribute('data-status', 'INDETERMINATE');
  await page.goto('/#/assets/AST-SYN-0010');
  await expect(page.locator('[data-state="loading"]')).toHaveCount(0);
  await page.getByRole('tab', { name: /Evidence references/ }).click();
  await expect(page.locator('[data-evidence-id="EV-SYN-CANARY2"] [data-status]')).toHaveAttribute('data-status', 'INDETERMINATE');
  await page.goto('/#/users-and-roles');
  await expect(page.locator('[data-state="loading"]')).toHaveCount(0);
  expect(await page.evaluate(() => (window as unknown as { __xss?: number }).__xss)).toBeUndefined();
  expect(await page.locator('main img, main script, main svg[onload]').count()).toBe(0);
  expect(errors).toEqual([]);
});

test('fixture scenario switch drives loading, empty, error, unavailable and partial states', async ({ page }) => {
  await open(page, '#/command');
  const select = page.getByTestId('mock-banner').getByRole('combobox');
  for (const [scenario, sel] of [['empty', '[data-state="empty"]'], ['error', '[data-state="error"]'], ['unavailable', '[data-state="unavailable"]'], ['partial', '[data-state="partial"]']] as const) {
    await select.selectOption(scenario);
    await expect(page.locator(sel)).toBeVisible();
    await expect(page.locator('[data-assessment][data-summary="VERIFIED"]')).toHaveCount(scenario === 'partial' ? 1 : 0);
  }
  await select.selectOption('slow');
  await expect(page.locator('[data-state="loading"]')).toBeVisible();
  await expect(page.locator('[data-state="loading"]')).toHaveCount(0, { timeout: 8000 });
});

test('unauthorized mock actions cannot change state', async ({ page }) => {
  await open(page, '#/assets', 'ACT-ANALYST');
  const btn = page.getByRole('button', { name: 'Register asset' });
  await expect(btn).toHaveAttribute('aria-disabled', 'true');
  await btn.click({ force: true });
  await expect(page.getByRole('dialog')).toHaveCount(0);
});
