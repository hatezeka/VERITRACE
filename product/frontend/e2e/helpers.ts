import { expect, type Page } from '@playwright/test';

export async function open(page: Page, hash: string, actor = 'ACT-SOC-MANAGER', extra: Record<string, string> = {}) {
  const errors: string[] = [];
  page.on('console', (m) => m.type() === 'error' && errors.push(m.text()));
  page.on('pageerror', (e) => errors.push(String(e)));
  await page.addInitScript(
    ([a, x]) => {
      sessionStorage.setItem('vt.actor', a as string);
      for (const [k, v] of Object.entries(x as Record<string, string>)) sessionStorage.setItem(k, v);
    },
    [actor, extra] as const,
  );
  await page.goto(`/${hash}`);
  await expect(page.locator('[data-state="loading"]')).toHaveCount(0, { timeout: 10_000 });
  return errors;
}
