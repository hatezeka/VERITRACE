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

test('handoff review distinguishes the recipient and custody proposals preserve the exact retry intent', async ({ page }) => {
  const requester = 'ef7b69c4-a74a-4649-9176-d7ef60f08670';
  const requested = 'a3075204-4516-467d-8922-c4fbba080291';
  const approved = '67bc4356-9dc5-42ec-a898-c619017f0456';
  const evidence = 'c4a533ea-7bf1-484f-b35b-f9700b852bb6';
  const predecessor = '84d58cc9-322e-4d43-8f14-c006e090c41b';
  const action = '3e25eaaf-6720-4480-9ba5-7be5f7645426';
  const sha256 = 'a'.repeat(64);
  const evidenceRef = { kind: 'EVIDENCE', ref_id: evidence, version: '2', digest: `sha256:${sha256}` };
  const principal = { ...samples.samples.login.principal, principal_id: owner,
    operations: ['incident.read', 'incident.finding.prepare', 'incident.handoff.review', 'custody.read', 'custody.request'] };
  let isLinked = false;
  let summaryReads = 0;
  const attempts: { key: string | undefined; body: unknown }[] = [];
  await page.route('**/api/v1/**', async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (path === '/api/v1/auth/login') {
      await route.fulfill({ json: { token: 'browser-fixture-token', token_type: 'Bearer',
        expires_at: new Date(Date.now() + 3600000).toISOString(), principal } });
    } else if (path === '/api/v1/auth/me') {
      await route.fulfill({ json: principal });
    } else if (path === `/api/v1/incidents/${id}`) {
      await route.fulfill({ json: reply({ entity: 'INCIDENT', incident_id: id, owner, assignees: [owner], title,
        case_revision: 1, revision: 7, state: 'INVESTIGATING', hold: null, evidence: [evidenceRef], findings: [], handoffs: [
          { handoff_id: requested, state: 'PENDING_CUSTODIAL_APPROVAL', requested_by: requester, recipient: owner,
            purpose: 'Review requested for this recipient', evidence: [evidenceRef], custody: [], release_performed: false },
          { handoff_id: approved, state: 'APPROVED_PENDING_CUSTODY_TRANSFER', requested_by: owner, recipient: requester,
            purpose: 'Approved handoff evidence', evidence: [evidenceRef], release_performed: false,
            custody: isLinked ? [{ evidence_id: evidence, action_id: action, state: 'PROPOSED' }] : [] },
        ] }) });
    } else if (path === `/api/v1/evidence/${evidence}/custody/summary`) {
      summaryReads += 1;
      await route.fulfill({ json: { api_version: 'mec05.v1', evidence_id: evidence, chain_state: 'OPEN',
        head_action_id: predecessor, head_revision: 1, action_counts: { RECORDED: 1 } } });
    } else if (path === `/api/v1/incidents/${id}/handoffs/${approved}/custody-proposals`) {
      attempts.push({ key: request.headers()['idempotency-key'], body: request.postDataJSON() });
      if (attempts.length === 1) {
        await route.fulfill({ status: 503, json: { error: { code: 'UNAVAILABLE', message: 'Synthetic interruption' } } });
        return;
      }
      isLinked = true;
      await route.fulfill({ status: 201, json: reply({ action_id: action, evidence_id: evidence, evidence_version: 2,
        evidence_sha256: sha256, kind: 'EXAMINATION_HANDOVER', state: 'PROPOSED', predecessor_id: predecessor,
        requested_by: { principal_id: owner, username: 'custody-holder' }, reason: 'Synthetic custody proposal',
        request_sha256: sha256, proposed_at: '2026-12-09T12:00:00Z', approval: null }) });
    } else {
      await route.fulfill({ status: 404, json: { error: { code: 'NOT_VISIBLE', message: 'Unavailable in this fixture' } } });
    }
  });
  await page.goto(`/#/incident-management/${id}`);
  await page.getByLabel('Tenant').fill('fixture');
  await page.getByLabel('Username').fill('custody-holder');
  await page.getByLabel('Password').fill('synthetic-password');
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByText(/Review requested for this recipient/)).toBeVisible();
  const incidentAction = page.getByLabel('Incident action');
  await expect(incidentAction.getByRole('option', { name: 'Review custody handoff' })).toHaveCount(0);
  await incidentAction.selectOption('handoff');
  await expect(page.getByLabel(/Recipient principal UUID/)).toBeVisible();
  await page.getByText('Propose custody handover', { exact: true }).click();
  await page.getByLabel('Evidence in this handoff').selectOption(evidence);
  await page.getByLabel('Custody proposal reason').fill('Synthetic custody proposal');
  const issues = await new AxeBuilder({ page }).include('main')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze();
  expect(issues.violations).toEqual([]);
  const submit = page.getByRole('button', { name: 'Submit custody proposal' });
  await submit.click();
  await expect(page.getByText('Custody proposal refused')).toBeVisible();
  await submit.click();
  await expect(page.getByText(new RegExp(`${action}.*PROPOSED`))).toBeVisible();
  await expect(page.getByText(/Approved handoff evidence.*APPROVED_PENDING_CUSTODY_TRANSFER/)).toBeVisible();
  expect(summaryReads).toBe(1);
  expect(attempts).toEqual([{ key: expect.any(String), body: {
    evidence_id: evidence, expected_predecessor_id: predecessor, reason: 'Synthetic custody proposal',
  } }, attempts[0]]);
});
