/**
 * F03 live-console browser test helpers. These tests run against the ISOLATED LABORATORY product API with the
 * labelled TEST DOUBLE upstream. `assertTestDoubleBoundary` refuses to run when the backend declares a genuine
 * upstream, so no state-changing browser test can reach the genuine Registry or Anvil (F03 §29).
 */
import fs from 'node:fs';
import crypto from 'node:crypto';
import { expect, test as base, type APIRequestContext, type Page } from '@playwright/test';

export const CREDENTIALS = process.env.VERITRACE_LAB_CREDENTIALS ?? '/var/tmp/veritrace-lab/credentials.json';
type Creds = { tenants: Record<string, { principals: Record<string, { password: string }> }> };
let cached: Creds | null = null;
export function password(tenant: string, user: string): string {
  cached ??= JSON.parse(fs.readFileSync(CREDENTIALS, 'utf8')) as Creds;
  const p = cached.tenants[tenant]?.principals[user]?.password;
  if (!p) throw new Error(`no lab credential for ${tenant}/${user}`);
  return p;
}

export async function assertTestDoubleBoundary(request: APIRequestContext): Promise<void> {
  const r = await request.get('/health/ready');
  const body = await r.json() as { dependencies: Record<string, { status?: string; declared_upstream_kind?: string }> };
  const reg = body.dependencies.registry ?? {};
  if (reg.declared_upstream_kind === 'GENUINE_LAB' || (reg.status && !['UP_TEST_DOUBLE', 'NOT_CONFIGURED', 'DOWN'].includes(reg.status))) {
    throw new Error(`Refusing to run: backend declares a non-test-double upstream (${JSON.stringify(reg)}). F03 authorizes no genuine external writes.`);
  }
}

export async function apiToken(request: APIRequestContext, tenant: string, user: string): Promise<string> {
  const r = await request.post('/api/v1/auth/login', { data: { tenant, username: user, password: password(tenant, user) } });
  expect(r.status()).toBe(200);
  return (await r.json() as { token: string }).token;
}

export async function apiGet<T>(request: APIRequestContext, token: string, path: string): Promise<T> {
  const r = await request.get(`/api/v1${path}`, { headers: { Authorization: `Bearer ${token}` } });
  expect(r.status(), path).toBe(200);
  return await r.json() as T;
}

export async function login(page: Page, user: string, tenant = 'lab-alpha'): Promise<void> {
  await page.goto('/');
  await page.getByLabel('Tenant').fill(tenant);
  await page.getByLabel('Username').fill(user);
  await page.getByLabel('Password').fill(password(tenant, user));
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByTestId('session-context')).toBeVisible();
}

/** Navigates within the SPA without reloading (a reload would discard the in-memory session by design). */
export async function go(page: Page, hash: string): Promise<void> {
  await page.evaluate((h) => { window.location.hash = h; }, hash.replace(/^#/, ''));
  await expect(page.locator('h1').first()).toBeVisible();
}

export const sha256 = (b: Buffer) => crypto.createHash('sha256').update(b).digest('hex');

/** Console problems that indicate defects: CSP violations, JS errors, React warnings. Expected HTTP 4xx
 * "Failed to load resource" lines from deliberate negative tests are collected separately. */
export const test = base.extend<{ problems: string[] }>({
  problems: async ({ page }, provide) => {
    const problems: string[] = [];
    page.on('console', (m) => {
      const t = m.text();
      if (m.type() !== 'error' && m.type() !== 'warning') return;
      if (/^Failed to load resource: the server responded with a status of (4\d\d|50[234])/.test(t)) return;
      // F0301-FIND-01: Cytoscape 3.x prints this advisory (a console *warning*, not an error or CSP violation) because
      // the reused A02 GraphCanvas sets wheelSensitivity 0.25 by design. It is the only warning text exempted.
      if (m.type() === 'warning' && t.startsWith('You have set a custom wheel sensitivity.')) return;
      problems.push(`${m.type()}: ${t.slice(0, 300)}`);
    });
    page.on('pageerror', (e) => problems.push(`pageerror: ${e.message.slice(0, 300)}`));
    await provide(problems);
    expect(problems, 'console errors, CSP violations or page errors').toEqual([]);
  },
});
export { expect };
