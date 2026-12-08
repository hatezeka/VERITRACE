import { expect, test, type Page } from '@playwright/test';
import { mkdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { open } from './helpers';

// Sanitized, synthetic-data-only screenshots for the A04 evidence package (opt-in; writes only to a04).
const OUT = resolve(process.cwd(), '../../docs/cloud/package-a/a04/screenshots');
test.skip(!process.env.CAPTURE_SCREENSHOTS, 'Set CAPTURE_SCREENSHOTS=1 to write evidence screenshots');

const SHOTS: [string, string, string][] = [
  ['verification-packages', '#/independent-verification', 'ACT-VERIFIER'],
  ['verification-valid', '#/independent-verification/PKG-SYN-0001', 'ACT-VERIFIER'],
  ['verification-modified-bytes', '#/independent-verification/PKG-SYN-0002', 'ACT-VERIFIER'],
  ['reports-list', '#/reports', 'ACT-SOC-MANAGER'],
  ['report-detail', '#/reports/RPT-SYN-0001?v=2', 'ACT-SOC-MANAGER'],
  ['audit-entries', '#/audit', 'ACT-AUDITOR'],
  ['audit-segment-gap', '#/audit/AUD-SEG-ALPHA-02', 'ACT-AUDITOR'],
  ['system-health', '#/system-health', 'ACT-PLATFORM'],
  ['system-health-stale', '#/system-health/SVC-SYN-COLLECTOR-01', 'ACT-PLATFORM'],
];
const settle = async (p: Page, hash: string) => {
  if (/PKG-SYN/.test(hash)) await expect(p.getByTestId('verification-result')).toBeVisible({ timeout: 10_000 });
  if (/AUD-SEG/.test(hash)) await expect(p.getByTestId('segment-integrity')).not.toHaveAttribute('data-integrity', 'PENDING');
  await p.waitForTimeout(300);
};
for (const [name, hash, actor] of SHOTS) {
  test(`A04 screenshot ${name}`, async ({ page }, info) => {
    mkdirSync(OUT, { recursive: true });
    await open(page, hash, actor);
    await settle(page, hash);
    await page.screenshot({ path: `${OUT}/${info.project.name}-${name}.png`, fullPage: info.project.name === 'desktop' });
  });
}

const tamperTo = (n: number) => async (p: Page) => {
  for (let i = 0; i < n; i++) {
    await p.getByTestId('demo-next').click();
    await expect(p.getByTestId('tamper-demo')).toHaveAttribute('data-step', String(i + 1));
  }
};
// Additional states, desktop only.
const STATES: [string, string, string, Record<string, string>, (p: Page) => Promise<void>][] = [
  ['verification-untrusted-key', '#/independent-verification/PKG-SYN-0006', 'ACT-VERIFIER', {}, async () => {}],
  ['verification-bound-exceeded', '#/independent-verification/PKG-SYN-0016', 'ACT-VERIFIER', {}, async () => {}],
  ['verification-conflicting-external', '#/independent-verification/PKG-SYN-0013', 'ACT-VERIFIER', {}, async () => {}],
  ['verification-no-trust-config-light', '#/independent-verification/PKG-SYN-0001?trust=TC-NONE', 'ACT-VERIFIER', { 'vt.theme': 'light' }, async () => {}],
  ['verification-trust-configs', '#/independent-verification?view=trust', 'ACT-VERIFIER', {}, async () => {}],
  ['verification-import', '#/independent-verification?view=import', 'ACT-VERIFIER', {}, async () => {}],
  ['tamper-step-7-mismatch', '#/independent-verification?view=tamper', 'ACT-VERIFIER', {}, tamperTo(7)],
  ['tamper-step-10-complete', '#/independent-verification?view=tamper', 'ACT-VERIFIER', {}, tamperTo(10)],
  ['report-withdrawn', '#/reports/RPT-SYN-0008', 'ACT-SOC-MANAGER', {}, async () => {}],
  ['report-reviewed-workflow-light', '#/reports/RPT-SYN-0005', 'ACT-ORG-ADMIN', { 'vt.theme': 'light' }, async () => {}],
  ['report-print-view', '#/reports/RPT-SYN-0004', 'ACT-AUDITOR', {}, async (p) => { await p.getByRole('button', { name: 'Print view' }).click(); await expect(p.getByTestId('print-view')).toBeVisible(); }],
  ['audit-entry', '#/audit/AUD-SYN-ALPHA01-001', 'ACT-AUDITOR', {}, async () => {}],
  ['audit-segment-continuous', '#/audit/AUD-SEG-ALPHA-01', 'ACT-AUDITOR', {}, async () => {}],
  ['audit-segment-conflict', '#/audit/AUD-SEG-ALPHA-04', 'ACT-AUDITOR', {}, async () => {}],
  ['audit-segment-invalid', '#/audit/AUD-SEG-ALPHA-05', 'ACT-AUDITOR', {}, async () => {}],
  ['audit-metadata-only', '#/audit', 'ACT-PLATFORM', {}, async () => {}],
  ['health-no-telemetry', '#/system-health/SVC-SYN-ML', 'ACT-PLATFORM', {}, async () => {}],
  ['health-recovery-only-light', '#/system-health', 'ACT-CUSTODIAN', { 'vt.theme': 'light' }, async () => {}],
  ['verification-denied-uniform', '#/independent-verification/PKG-SYN-0001', 'ACT-ANALYST', {}, async () => {}],
];
for (const [name, hash, actor, extra, act] of STATES) {
  test(`A04 state screenshot ${name}`, async ({ page }, info) => {
    test.skip(info.project.name !== 'desktop', 'states captured at desktop');
    mkdirSync(OUT, { recursive: true });
    await open(page, hash, actor, extra);
    if (!name.includes('denied')) await settle(page, hash);
    await act(page);
    await page.waitForTimeout(200);
    await page.screenshot({ path: `${OUT}/${info.project.name}-${name}.png`, fullPage: true });
  });
}
