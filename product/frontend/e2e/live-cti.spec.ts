import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';
import samples from '../src/live/api/__contract__/mec0402-samples.json' with { type: 'json' };

const matchId = '49ca231e-d3be-4426-acfe-e617501d249f';
const grantId = 'f07af1f1-e80a-4621-919f-c6881afcda82';
const requester = 'eb5beece-a526-41e2-8133-fbe8cd010414';
const audience = '0c56d145-fbb9-4192-a1d5-a55f74829ad5';
const tracking = '1149a853-6214-4d72-be99-a1c656e18e95';
const indicator = 'indicator--abb7c434-0768-48d7-8063-a842458df8d8';
const version = '2026-12-09T12:00:00Z';
const key = `internal|${indicator}|${version}`;
const textValue = 'https://fixture.invalid/indicator';
const wrap = (data: unknown, status = 'ok', missing_parts?: string[]) => ({ contract: 'veritrace.soc-cti.view/v1', status, data, missing_parts });

test('CTI audience revocation, RED blocking and distinct BCBCTI assurance render from authorized projections', async ({ page }) => {
  const principal = { ...samples.samples.login.principal, operations: ['cti.match.read', 'cti.read', 'cti.activate',
    'bcbcti.audience.read', 'bcbcti.audience.approve', 'bcbcti.read', 'bcbcti.status.execute'] };
  let revoked = false;
  const decisions: unknown[] = [];
  const readbacks: unknown[] = [];
  const matches = { entity: 'INTELLIGENCE_MATCH', match_id: matchId, classification: 'TLP:AMBER+STRICT', source_id: 'fixture',
    event_time: version, observable: { type: 'url', value: { value: textValue, render: 'TEXT_ONLY' } },
    uncertainty: { level: 'MODERATE', reasons: ['CTI_SOURCE_CLAIM'] }, not_proof_of_compromise: true, explanation: 'Fixture match' };
  await page.route('**/api/v1/**', async (route) => {
    const request = route.request();
    const path = decodeURIComponent(new URL(request.url()).pathname);
    if (path === '/api/v1/auth/login') {
      await route.fulfill({ json: { token: 'browser-fixture-token', token_type: 'Bearer',
        expires_at: new Date(Date.now() + 3600000).toISOString(), principal } });
    } else if (path === '/api/v1/auth/me') {
      await route.fulfill({ json: principal });
    } else if (path === '/api/v1/cti/matches') {
      await route.fulfill({ json: wrap({ entity: 'INTELLIGENCE_MATCH_LIST', items: revoked ? [] : [matches] }) });
    } else if (path === '/api/v1/cti/collections/internal/audience-grants' || path === `/api/v1/cti/audience-grants/${grantId}/actions/revoke`) {
      if (request.method() === 'POST') {
        decisions.push(request.postDataJSON());
        revoked = true;
      }
      const grant = { entity: 'CTI_AUDIENCE_GRANT', grant_id: grantId, collection_id: 'internal', audience_id: audience,
        requested_by: requester, decided_by: principal.principal_id, revision: revoked ? 3 : 2, state: revoked ? 'REVOKED' : 'ACTIVE' };
      await route.fulfill({ json: wrap(request.method() === 'POST' ? grant : { entity: 'CTI_AUDIENCE_GRANT_LIST', items: [grant] }) });
    } else if (path === `/api/v1/cti/objects/${key}`) {
      await route.fulfill({ json: wrap({ entity: 'CTI_OBJECT', key, collection_id: 'internal', stix_id: indicator,
        version, digest: `sha256:${'a'.repeat(64)}`, state: 'ACCEPTED', revision: 1, history: [],
        activation: { outcome: 'BLOCKED', reason: 'TLP_RED_NO_INDEPENDENTLY_AUTHORIZED_REVIEWER' } }) });
    } else if (path === `/api/v1/cti/objects/${key}/bcbcti-reconciliation`) {
      readbacks.push(request.postDataJSON());
      await route.fulfill({ json: wrap({ entity: 'BCBCTI_RECONCILIATION', key, upstream_kind: 'TEST_DOUBLE', manifest_completeness: 'COMPLETE',
        binding: { binding: 'INDETERMINATE', reason: 'OBSERVED_PENDING_M12_REGISTRY_AND_CHAIN_VERIFICATION' },
        artifact: { result: 'VALID', reason: 'ARTIFACT_MATCH' } }) });
    } else if (path === '/api/v1/bcbcti/status-tracking') {
      await route.fulfill({ json: wrap({ entity: 'BCBCTI_STATUS_OBSERVATION', tracking_id: tracking, upstream_kind: 'TEST_DOUBLE', polls: 1,
        resend_performed: false, final: { aggregate: 'UNAVAILABLE', reason: 'HTTP_404', terminal: true } }) });
    } else if (path === `/api/v1/bcbcti/status-tracking/${tracking}`) {
      await route.fulfill({ json: wrap({ entity: 'BCBCTI_STATUS_TRACKING', tracking_id: tracking,
        observations: [{ seq: 1, aggregate: 'UNAVAILABLE', upstream_kind: 'TEST_DOUBLE', http_status: 404, observed_at: version }] },
      'partial', ['FULL_UPSTREAM_TRACKING_CONTEXT_UNAVAILABLE']) });
    } else {
      await route.fulfill({ status: 404, json: { error: { code: 'NOT_VISIBLE', message: 'Unavailable in this fixture' } } });
    }
  });

  await page.goto('/#/threat-intelligence');
  await page.getByLabel('Tenant').fill('fixture');
  await page.getByLabel('Username').fill('cti-reviewer');
  await page.getByLabel('Password').fill('synthetic-password');
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByText(textValue, { exact: false })).toBeVisible();
  await expect(page.getByRole('link', { name: textValue })).toHaveCount(0);
  await page.getByRole('link', { name: 'Internal audience' }).click();
  await page.getByLabel('Collection ID').fill('internal');
  await page.getByRole('button', { name: 'Look up' }).click();
  await page.getByRole('button', { name: 'Revoke', exact: true }).click();
  await expect(page.getByText(/REVOKED.*Revision 3/)).toBeVisible();
  expect(decisions).toEqual([{ expected_revision: 2 }]);
  await page.getByRole('link', { name: 'Matches', exact: true }).click();
  await expect(page.getByText(textValue, { exact: false })).toHaveCount(0);
  await page.getByRole('link', { name: 'STIX versions' }).click();
  await page.getByLabel('Exact collection, STIX ID and version key').fill(key);
  await page.getByRole('button', { name: 'Look up' }).click();
  await expect(page.getByText(/Activation blocked/)).toBeVisible();
  await expect(page.getByRole('button', { name: 'Activate version' })).toHaveCount(0);
  await page.getByLabel('Upstream collection ID').fill('published-collection');
  await page.getByRole('button', { name: 'Observe manifest and artifact' }).click();
  await expect(page.getByText(/Exact version association INDETERMINATE/)).toBeVisible();
  await expect(page.getByText(/Artifact checksum VALID/)).toBeVisible();
  expect(readbacks).toEqual([{ upstream_collection: 'published-collection' }]);
  const issues = await new AxeBuilder({ page }).include('main')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze();
  expect(issues.violations).toEqual([]);
  await page.getByRole('link', { name: 'BCBCTI observations' }).click();
  await page.getByLabel('Upstream status ID').fill('fixture-status');
  await page.getByRole('button', { name: 'Observe read-only status' }).click();
  await expect(page.getByText(/TEST_DOUBLE.*UNAVAILABLE.*HTTP 404/)).toBeVisible();
});
