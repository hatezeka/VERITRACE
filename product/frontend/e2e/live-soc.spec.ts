import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';
import samples from '../src/live/api/__contract__/mec0402-samples.json' with { type: 'json' };

const alertId = 'a05d8123-678b-4199-ad7e-4a4e2dc49347';
const eventId = '2ca9bb85-e23a-4f42-9722-0009155cae36';
const digest = `sha256:${'a'.repeat(64)}`;
const time = '2026-12-09T12:00:00Z';
const reply = (data: unknown, next_cursor?: string) => ({ contract: 'veritrace.soc-cti.view/v1', status: 'ok', data, next_cursor });

test('the SOC console filters events, binds exact revisions and submits an authorized alert action', async ({ page }) => {
  const calls: unknown[] = [];
  const queries: string[] = [];
  const principal = { ...samples.samples.login.principal, operations: ['soc.event.read', 'soc.alert.read', 'soc.alert.triage'] };
  const uncertainty = { level: 'LOW', reasons: [] };
  const evidence = { kind: 'EVENT', ref_id: eventId, version: '2', digest };
  let revision = 1;
  await page.route('**/api/v1/**', async (route) => {
    const request = route.request();
    const { pathname, search } = new URL(request.url());
    if (pathname === '/api/v1/auth/login') {
      await route.fulfill({ json: { token: 'browser-fixture-token', token_type: 'Bearer',
        expires_at: new Date(Date.now() + 3600000).toISOString(), principal } });
      return;
    }
    if (pathname === '/api/v1/auth/me') {
      await route.fulfill({ json: principal });
      return;
    }
    const row = { alert_id: alertId, rule_id: 'rule-one', rule_version: 1, family: 'EVENT', revision,
      state: revision === 1 ? 'OPEN' : 'TRIAGED', severity: 'MEDIUM', occurrences: 1, last_seen: time, incident_id: null };
    if (pathname === '/api/v1/soc/alerts') {
      await route.fulfill({ json: reply({ entity: 'ALERT_LIST', items: [row] }) });
    } else if (pathname === `/api/v1/soc/alerts/${alertId}` || pathname === `/api/v1/soc/alerts/${alertId}/actions/triage`) {
      if (request.method() === 'POST') {
        calls.push(request.postDataJSON());
        revision += 1;
      }
      await route.fulfill({ json: reply({ ...row, revision, entity: 'ALERT', state: revision === 1 ? 'OPEN' : 'TRIAGED',
        rule: { rule_id: 'rule-one', rule_version: 1 }, uncertainty, events: [evidence], detections: [],
        allowed_transitions: revision === 1 ? ['TRIAGED'] : ['ESCALATED', 'CLOSED'] }) });
    } else if (pathname === '/api/v1/soc/events' || pathname === `/api/v1/soc/events/${eventId}`) {
      queries.push(search);
      const event = { entity: 'EVENT', event_id: eventId, revision: 2, parse_state: 'PARSED', digest,
        times: { receipt_time: time }, uncertainty };
      await route.fulfill({ json: pathname.endsWith('/events') ? reply({ entity: 'EVENT_LIST', items: [event] }) : reply(event) });
    } else {
      await route.fulfill({ status: 404, json: { error: { code: 'NOT_VISIBLE', message: 'Unavailable in this fixture' } } });
    }
  });
  await page.goto('/#/soc');
  await page.getByLabel('Tenant').fill('fixture');
  await page.getByLabel('Username').fill('soc-manager');
  await page.getByLabel('Password').fill('synthetic-password');
  await page.getByRole('button', { name: 'Sign in' }).click();
  await page.getByRole('link', { name: new RegExp(alertId) }).click();
  await page.getByLabel('Alert action').selectOption('triage');
  await page.getByLabel('Exact references').selectOption('0');
  await page.getByLabel('Reason').fill('Review exact event');
  const issues = await new AxeBuilder({ page }).include('main')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze();
  expect(issues.violations).toEqual([]);
  await page.getByRole('button', { name: 'Apply alert action' }).click();
  await expect(page.getByText('TRIAGED · Revision 2')).toBeVisible();
  expect(calls).toEqual([{ reason: 'Review exact event', priority: 'P1', category: 'AUTHENTICATION',
    scope_evidence: [evidence], expected_revision: 1 }]);
  await page.getByRole('link', { name: 'Events', exact: true }).click();
  await page.getByLabel('Source ID').fill('sensor-1');
  await page.getByRole('button', { name: 'List events' }).click();
  await page.getByRole('link', { name: new RegExp(eventId) }).click();
  await expect(page.getByText(`Digest ${digest}`)).toBeVisible();
  expect(queries).toEqual(['?source_id=sensor-1', '?revision=2']);
});
