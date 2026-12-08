import { expect, test } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { open } from './helpers';

// A04 functional checks (desktop). Synthetic fixtures only. Every verification outcome below is an actual
// computation in the browser over the generated package bytes; expected values come from the
// independently generated fixtures (scripts/a04/generate_fixtures.py), not from the UI under test.
const FIX = JSON.parse(readFileSync(new URL('../src/data/adapters/synthetic/a04/verificationFixtures.json', import.meta.url), 'utf8')) as {
  packages: { id: string; fileSha256: string; scenario: string }[];
  expected: { manifestDigest: string };
};

test('A04 sections are developed, reachable from navigation, and no section is planned', async ({ page }) => {
  const errors = await open(page, '#/command', 'ACT-AUDITOR');
  const nav = page.getByRole('navigation', { name: 'Dashboard sections' });
  for (const [id, name] of [['DASH-10', 'Independent Verification'], ['DASH-11', 'Reports'], ['DASH-12', 'Audit'], ['DASH-16', 'System Health']]) {
    await nav.locator(`[data-section="${id}"]`).click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(name!);
    await expect(page.locator('[data-section-status="PLANNED"]')).toHaveCount(0);
    await expect(page.getByTestId('mock-banner')).toBeVisible();
  }
  await expect(nav.getByText('Planned', { exact: true })).toHaveCount(0);
  await expect(page.locator('footer')).toContainText('16 prototyped, 0 planned');
  expect(errors).toEqual([]);
});

test('valid package verifies in declared scope; digests match the independent fixture values', async ({ page }) => {
  const errors = await open(page, '#/independent-verification/PKG-SYN-0001', 'ACT-VERIFIER');
  await expect(page.getByTestId('verification-result')).toBeVisible({ timeout: 10_000 });
  await expect(page.getByTestId('disposition')).toHaveAttribute('data-disposition', 'VERIFIED_IN_DECLARED_SCOPE');
  await expect(page.getByTestId('file-sha256')).toHaveText(FIX.packages[0]!.fileSha256);
  await expect(page.getByTestId('computed-hm')).toContainText(FIX.expected.manifestDigest);
  await expect(page.getByTestId('production-trust')).toContainText(/not configured/i);
  expect(errors).toEqual([]);
});

// Expected dispositions come from the Package C reference run under each package's default policy and trust
// configuration (src/test/a04/packageCReference.json). PKG-SYN-0016 is the documented browser deviation
// (OD-A04-03: proof bound checked first → INDETERMINATE/BOUND_EXCEEDED → UNRESOLVED). PKG-SYN-0013 under
// TC-SYN-CONFLICT is the documented OD-A04-04 deviation: disagreeing external references are INDETERMINATE /
// CONFLICTING_EVIDENCE in the browser (Package C evaluates only the first, giving UNTRUSTED), so UNRESOLVED.
const REF = JSON.parse(readFileSync(new URL('../src/test/a04/packageCReference.json', import.meta.url), 'utf8')) as { runs: { packageId: string; policy: string; trustConfig: string; disposition: string }[] };
const DEFAULTS = JSON.parse(readFileSync(new URL('../src/data/adapters/synthetic/a04/verificationFixtures.json', import.meta.url), 'utf8')) as { packages: { id: string; defaultPolicy: string; defaultTrustConfig: string }[] };

test('all sixteen fixtures fail closed with the reference disposition (browser computation)', async ({ page }) => {
  await open(page, '#/independent-verification', 'ACT-VERIFIER');
  for (const p of DEFAULTS.packages) {
    const ref = REF.runs.find((r) => r.packageId === p.id && r.policy === p.defaultPolicy && r.trustConfig === p.defaultTrustConfig)!;
    const expected = p.id === 'PKG-SYN-0016' || p.id === 'PKG-SYN-0013' ? 'UNRESOLVED' : ref.disposition;
    await page.goto(`/#/independent-verification/${p.id}`);
    await expect(page.locator(`[data-testid="disposition"][data-disposition="${expected}"]`)).toBeVisible({ timeout: 10_000 });
    await expect(page.getByTestId('verification-result')).toBeVisible();
  }
});

test('ten-step tamper demonstration: mismatch detected, original never changes, restore re-verifies', async ({ page }) => {
  const errors = await open(page, '#/independent-verification?view=tamper', 'ACT-VERIFIER');
  const next = page.getByTestId('demo-next');
  for (let i = 0; i < 10; i++) {
    await next.click();
    await expect(page.getByTestId('tamper-demo')).toHaveAttribute('data-step', String(i + 1));
    if (i >= 1) await expect(page.getByTestId('original-rehash')).toHaveAttribute('data-unchanged', 'true');
    if (i === 4) await expect(page.getByTestId('working-sha')).toHaveAttribute('data-matches', 'MISMATCH');
    if (i === 6) {
      await expect(page.getByTestId('mismatch')).toHaveAttribute('role', 'alert');
      await expect(page.locator('[data-dimension="content"]')).toHaveAttribute('data-affected', 'true');
    }
  }
  await expect(page.getByTestId('working-sha')).toHaveAttribute('data-matches', 'MATCH');
  await expect(page.getByTestId('disposition')).toHaveCount(3);
  await expect(page.getByTestId('disposition').nth(2)).toHaveAttribute('data-disposition', 'VERIFIED_IN_DECLARED_SCOPE');
  await expect(page.getByTestId('export-controls')).toBeVisible();
  expect(errors).toEqual([]);
});

test('import refuses an oversized file before reading and verifies a supplied package', async ({ page }) => {
  await open(page, '#/independent-verification?view=import', 'ACT-VERIFIER');
  await page.getByTestId('import-file').setInputFiles({ name: 'big.json', mimeType: 'application/json', buffer: Buffer.alloc(2 * 1024 * 1024 + 1, 0x20) });
  await expect(page.getByTestId('import-refused')).toBeVisible();
  await page.getByTestId('import-file').setInputFiles({ name: 'not-json.json', mimeType: 'application/json', buffer: Buffer.from('{"format":') });
  await expect(page.getByTestId('disposition')).toHaveAttribute('data-disposition', 'FAILED_INPUT', { timeout: 10_000 });
});

test('verification is not offered to a role without a verification grant (uniform denial)', async ({ page }) => {
  await open(page, '#/independent-verification/PKG-SYN-0001', 'ACT-ANALYST');
  await expect(page.locator('[data-state="denied"]')).toBeVisible();
  page = await page.context().newPage();
  await open(page, '#/independent-verification/PKG-SYN-9999', 'ACT-VERIFIER');
  await expect(page.locator('[data-state="denied"]')).toBeVisible();
});

test('reports: search, filter, pagination, detail, versions, claims cross-link', async ({ page }) => {
  const errors = await open(page, '#/reports', 'ACT-SOC-MANAGER');
  await expect(page.locator('[data-report-link]').first()).toBeVisible();
  await page.getByRole('navigation', { name: 'Report pages' }).getByRole('button', { name: 'Next page' }).click();
  await expect(page).toHaveURL(/page=2/);
  await page.getByTestId('report-state').selectOption('WITHDRAWN');
  await expect(page.locator('[data-report-link]')).toHaveCount(1);
  await page.locator('[data-report-link="RPT-SYN-0008"]').click();
  await expect(page.locator('[data-report-state="WITHDRAWN"]')).toBeVisible();
  await page.getByRole('link', { name: /Back to Reports/ }).click();
  await expect(page.getByTestId('report-state')).toHaveValue('WITHDRAWN');
  await page.goto('/#/reports/RPT-SYN-0001?v=1');
  await expect(page.locator('[data-report-state="SUPERSEDED"]')).toBeVisible();
  await page.locator('[data-version-link="2"]').click();
  await expect(page.locator('[data-report-version="2"]')).toBeVisible();
  await page.locator('[data-claim-link="independent-verification/PKG-SYN-0001"]').click();
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Independent Verification');
  expect(errors).toEqual([]);
});

test('reports: drafts are private to participants and denial is uniform', async ({ page }) => {
  await open(page, '#/reports/RPT-SYN-0003', 'ACT-AUDITOR');
  await expect(page.locator('[data-state="denied"]')).toBeVisible();
  await page.goto('/#/reports/RPT-SYN-0999');
  await expect(page.locator('[data-state="denied"]')).toBeVisible();
  page = await page.context().newPage();
  await open(page, '#/reports/RPT-SYN-0003', 'ACT-INCIDENT');
  await expect(page.locator('[data-report-state="DRAFT"]')).toBeVisible();
});

test('reports: JSON and CSV export locally; workflow actions are simulated only', async ({ page }) => {
  await open(page, '#/reports/RPT-SYN-0005', 'ACT-ORG-ADMIN');
  const [json] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download JSON' }).click()]);
  const body = JSON.parse(readFileSync((await json.path())!, 'utf8')) as { content: { disclaimer?: string }; contentSha256: string };
  expect(body.contentSha256).toMatch(/^[0-9a-f]{64}$/);
  const [csv] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download CSV' }).click()]);
  const text = readFileSync((await csv.path())!, 'utf8');
  expect(text).toContain('Not signed');
  await page.locator('[data-report-action="approve"]').click();
  await page.getByLabel(/Purpose/).fill('Approve reviewed synthetic summary');
  await page.getByRole('button', { name: /Submit|Record/ }).click();
  await expect(page.getByText(/Simulated request SIM-REQ-\d{4} recorded/)).toBeVisible();
  await expect(page.locator('[data-report-state="REVIEWED"]')).toBeVisible();
});

test('audit: entries filter, detail digest recomputation, read-only, segment integrity classes', async ({ page }) => {
  const errors = await open(page, '#/audit', 'ACT-AUDITOR');
  await expect(page.getByTestId('audit-projection')).toHaveAttribute('data-projection', 'FULL');
  await page.getByTestId('audit-outcome').selectOption('DENIED');
  await expect(page.locator('[data-audit-link]').first()).toBeVisible();
  await page.goto('/#/audit/AUD-SYN-ALPHA01-001');
  await expect(page.getByTestId('entry-integrity')).toHaveAttribute('data-digest-match', 'MATCH');
  await expect(page.getByRole('button', { name: /edit|delete/i })).toHaveCount(0);
  for (const [seg, cls] of [
    ['AUD-SEG-ALPHA-01', 'CONTINUOUS_AGAINST_CHECKPOINT'], ['AUD-SEG-ALPHA-02', 'GAP'], ['AUD-SEG-ALPHA-03', 'DUPLICATE'], ['AUD-SEG-ALPHA-04', 'CONFLICT'],
    ['AUD-SEG-ALPHA-05', 'INVALID_CHAIN'], ['AUD-SEG-ALPHA-06', 'UNAVAILABLE'], ['AUD-SEG-ALPHA-07', 'PARTIAL_PROJECTION'],
  ] as const) {
    await page.goto(`/#/audit/${seg}`);
    await expect(page.getByTestId('segment-integrity')).toHaveAttribute('data-integrity', cls);
  }
  expect(errors).toEqual([]);
});

test('audit: metadata-only and custody-only projections, tenant isolation', async ({ page }) => {
  await open(page, '#/audit', 'ACT-PLATFORM');
  await expect(page.getByTestId('audit-projection')).toHaveAttribute('data-projection', 'METADATA_ONLY');
  page = await page.context().newPage();
  // CAP-11-01 without CAP-23-01 (verifier) gives the custody-only projection; the custodian holds CAP-23-01 read.
  await open(page, '#/audit?view=segments', 'ACT-VERIFIER');
  await expect(page.getByTestId('segments-not-in-projection')).toBeVisible();
  page = await page.context().newPage();
  await open(page, '#/audit/AUD-SEG-BRAVO-01', 'ACT-AUDITOR');
  await expect(page.locator('[data-state="denied"]')).toBeVisible();
});

test('system health: missing or stale telemetry is never healthy; actions simulated only', async ({ page }) => {
  const errors = await open(page, '#/system-health', 'ACT-PLATFORM');
  const state = (id: string) => page.locator(`[data-service-link="${id}"]`).locator('xpath=ancestor::tr').locator('[data-service-state]');
  await expect(state('SVC-SYN-DB')).toHaveAttribute('data-service-state', 'OK');
  await expect(state('SVC-SYN-COLLECTOR-01')).toHaveAttribute('data-service-state', 'STALE');
  await expect(state('SVC-SYN-ML')).toHaveAttribute('data-service-state', 'NO_TELEMETRY');
  await expect(state('SVC-SYN-REGISTRY')).toHaveAttribute('data-service-state', 'NOT_CONFIGURED');
  await expect(state('SVC-SYN-TELEMETRY')).toHaveAttribute('data-service-state', 'UNKNOWN');
  await page.locator('[data-service-link="SVC-SYN-ML"]').click();
  await expect(page.getByText('Not shown as healthy')).toBeVisible();
  await expect(page.getByRole('button', { name: /restart/i })).toHaveCount(0);
  expect(errors).toEqual([]);
  page = await page.context().newPage();
  await open(page, '#/system-health/SVC-SYN-DB', 'ACT-CUSTODIAN');
  await expect(page.locator('[data-state="denied"]')).toBeVisible();
});

test('no request leaves the preview origin while browsing every A04 view', async ({ page }) => {
  const foreign: string[] = [];
  for (const [hash, actor] of [
    ['#/independent-verification/PKG-SYN-0013?policy=POL-SYN-ANCHORED&trust=TC-SYN-CONFLICT', 'ACT-VERIFIER'], ['#/independent-verification?view=trust', 'ACT-VERIFIER'],
    ['#/reports/RPT-SYN-0004', 'ACT-AUDITOR'], ['#/audit/AUD-SEG-ALPHA-05', 'ACT-AUDITOR'], ['#/system-health/SVC-SYN-CHAIN', 'ACT-PLATFORM'],
  ] as const) {
    const p = await page.context().newPage();
    p.on('request', (r) => { if (!r.url().startsWith('http://127.0.0.1:4173/') && !r.url().startsWith('data:') && !r.url().startsWith('blob:')) foreign.push(r.url()); });
    await open(p, hash, actor);
    await p.close();
  }
  expect(foreign).toEqual([]);
});

test('cross-section navigation: report claim → verification → audit → evidence, back/forward and preserved filters', async ({ page }) => {
  const errors = await open(page, '#/reports?category=CUSTODY', 'ACT-SOC-MANAGER');
  await page.locator('[data-report-link="RPT-SYN-0006"]').click();
  await expect(page.locator('[data-report="RPT-SYN-0006"]')).toBeVisible();
  await page.locator('[data-claim-link="audit/AUD-SYN-ALPHA01-003"]').click();
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Audit');
  await expect(page.locator('[data-audit-entry="AUD-SYN-ALPHA01-003"]')).toBeVisible();
  await page.goBack();
  await expect(page.locator('[data-report="RPT-SYN-0006"]')).toBeVisible();
  await page.goBack();
  await expect(page.getByTestId('report-category')).toHaveValue('CUSTODY');
  await page.goForward();
  await page.goForward();
  await expect(page.locator('[data-audit-entry="AUD-SYN-ALPHA01-003"]')).toBeVisible();
  await page.locator('a[data-target-link]').first().click();
  await expect(page.getByRole('heading', { level: 1 })).not.toHaveText('Audit');
  await expect(page.locator('[data-state="loading"]')).toHaveCount(0);
  await page.goto('/#/system-health/SVC-SYN-REGISTRY');
  await expect(page.locator('[data-state="denied"]')).toBeVisible(); // SOC manager holds no CAP-24 grant
  expect(errors).toEqual([]);
});

test('invalid, missing, foreign and unauthorized identifiers render the same denial in every A04 section', async ({ page }) => {
  for (const [hash, actor] of [
    ['#/independent-verification/PKG-SYN-0099', 'ACT-VERIFIER'], ['#/reports/RPT-SYN-0009', 'ACT-AUDITOR'], ['#/reports/not-a-report', 'ACT-AUDITOR'],
    ['#/audit/AUD-SYN-BRAVO01-001', 'ACT-AUDITOR'], ['#/audit/AUD-SYN-ALPHA99-999', 'ACT-AUDITOR'], ['#/system-health/SVC-SYN-UNKNOWN', 'ACT-PLATFORM'],
  ] as const) {
    const p = await page.context().newPage();
    await open(p, hash, actor);
    const text = await p.locator('main [data-state="denied"]').innerText();
    expect(text, hash).toContain('Not available in your current scope');
    expect(text, hash).not.toMatch(/BRAVO|RPT-SYN-0009|ALPHA99|UNKNOWN|etc/);
    await p.close();
  }
  // An unsafe path segment is rejected by the router (SAFE_SEGMENT) and falls back to the section list, never a detail.
  const p = await page.context().newPage();
  await open(p, '#/independent-verification/..%2F..%2Fetc', 'ACT-VERIFIER');
  await expect(p.locator('[data-package-link]').first()).toBeVisible();
  await expect(p.getByTestId('verification-result')).toHaveCount(0);
});
