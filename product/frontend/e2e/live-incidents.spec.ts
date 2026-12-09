import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';
import samples from '../src/live/api/__contract__/mec0402-samples.json' with { type: 'json' };

const id = '159b7013-41dd-4f99-b241-020e73493c0f';
const owner = 'ca7098c3-bd99-466f-9317-5a691c621d36';
const title = 'Synthetic incident case';
const reply = (data: unknown) => ({ contract: 'veritrace.soc-cti.view/v1', status: 'ok', data });

test('list and advance an incident with accessible controls and exact revision', async ({ page }) => {
  let revision = 7;
  let state = 'TRIAGE';
  const submitted: unknown[] = [];
  await page.route('**/api/v1/**', async (route) => {
    const path = new URL(route.request().url()).pathname;
    const principal = { ...samples.samples.login.principal, operations: ['incident.read', 'incident.manage'] };
    if (path === '/api/v1/auth/login') {
      await route.fulfill({ json: { token: 'browser-fixture-token', token_type: 'Bearer',
        expires_at: new Date(Date.now() + 3600000).toISOString(), principal } });
    } else if (path === '/api/v1/auth/me') {
      await route.fulfill({ json: principal });
    } else if (path === '/api/v1/incidents') {
      await route.fulfill({ json: reply({ entity: 'INCIDENT_LIST', items: [
        { incident_id: id, owner, assignees: [owner], title, case_revision: 1, revision, state },
      ] }) });
    } else if (path === `/api/v1/incidents/${id}` || path === `/api/v1/incidents/${id}/actions/investigate`) {
      if (route.request().method() === 'POST') {
        submitted.push(route.request().postDataJSON());
        revision += 1;
        state = 'INVESTIGATING';
      }
      await route.fulfill({ json: reply({ entity: 'INCIDENT', incident_id: id, owner, assignees: [owner],
        title, case_revision: 1, revision, state, hold: null, evidence: [], findings: [], handoffs: [] }) });
    } else {
      await route.fulfill({ status: 404, json: { error: { code: 'NOT_VISIBLE', message: 'Unavailable in this fixture' } } });
    }
  });
  await page.goto('/#/incident-management');
  await page.getByLabel('Tenant').fill('fixture');
  await page.getByLabel('Username').fill('incident-manager');
  await page.getByLabel('Password').fill('synthetic-password');
  await page.getByRole('button', { name: 'Sign in' }).click();
  await page.getByRole('link', { name: title }).click();
  await page.getByLabel('Incident action').selectOption('investigate');
  await page.getByLabel('Reason').fill('Synthetic authorized case update');
  const issues = await new AxeBuilder({ page }).include('main')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze();
  expect(issues.violations).toEqual([]);
  await page.getByRole('button', { name: 'Apply action' }).click();
  await expect(page.getByText('Record revision 8')).toBeVisible();
  expect(submitted).toEqual([{ reason: 'Synthetic authorized case update', expected_revision: 7 }]);
});
