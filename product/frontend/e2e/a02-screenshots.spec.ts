import { expect, test } from '@playwright/test';
import { mkdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { open } from './helpers';

// Sanitized, synthetic-data-only screenshots for the A02 evidence package (opt-in; writes only to a02).
const OUT = resolve(process.cwd(), '../../docs/cloud/package-a/a02/screenshots');
test.skip(!process.env.CAPTURE_SCREENSHOTS, 'Set CAPTURE_SCREENSHOTS=1 to write evidence screenshots');

const SHOTS: [string, string, string][] = [
  ['vault', '#/evidence-vault', 'ACT-FORENSIC'],
  ['vault-detail-invalid', '#/evidence-vault/EV-SYN-000310?v=2', 'ACT-FORENSIC'],
  ['provenance-incident', '#/evidence-provenance?projection=incident:INC-SYN-0007&node=EV-SYN-000420@1&mode=ancestors', 'ACT-FORENSIC'],
  ['custody-disputed', '#/chain-of-custody/EV-SYN-000901?v=1', 'ACT-CUSTODIAN'],
  ['incidents', '#/incident-management', 'ACT-SOC-MANAGER'],
  ['incident-detail', '#/incident-management/INC-SYN-0007', 'ACT-SOC-MANAGER'],
];
for (const [name, hash, actor] of SHOTS) {
  test(`A02 screenshot ${name}`, async ({ page }, info) => {
    mkdirSync(OUT, { recursive: true });
    await open(page, hash, actor);
    if (hash.includes('projection=')) await expect(page.locator('[data-graph-status="ready"]')).toBeVisible({ timeout: 15_000 });
    await page.waitForTimeout(400);
    await page.screenshot({ path: `${OUT}/${info.project.name}-${name}.png`, fullPage: info.project.name === 'desktop' });
  });
}

const STATES: [string, string, string, Record<string, string>, (p: import('@playwright/test').Page) => Promise<void>][] = [
  ['vault-checks-light', '#/evidence-vault/EV-SYN-000310?v=3', 'ACT-FORENSIC', { 'vt.theme': 'light' }, async () => {}],
  ['vault-digests', '#/evidence-vault/EV-SYN-000310?v=2', 'ACT-FORENSIC', {}, async (p) => { await p.getByRole('tab', { name: /Digests/ }).click(); }],
  ['provenance-forbidden-cycle-light', '#/evidence-provenance?projection=case:forbidden-cycle&node=C-1', 'ACT-FORENSIC', { 'vt.theme': 'light' }, async () => {}],
  ['provenance-missing-parent', '#/evidence-provenance?projection=case:missing-parent&node=EV-SYN-000903@1&mode=ancestors', 'ACT-FORENSIC', {}, async () => {}],
  ['provenance-scale-1000', '#/evidence-provenance?projection=scale:1000', 'ACT-FORENSIC', {}, async () => {}],
  ['provenance-table', '#/evidence-provenance?projection=incident:INC-SYN-0007&view=table', 'ACT-FORENSIC', {}, async () => {}],
  ['provenance-edge-conflicted', '#/evidence-provenance?projection=incident:INC-SYN-0007&edge=EDG-SYN-00002', 'ACT-FORENSIC', {}, async () => {}],
  ['provenance-verifier-slice', '#/evidence-provenance?projection=incident:INC-SYN-0007', 'ACT-VERIFIER', {}, async () => {}],
  ['custody-broken', '#/chain-of-custody/EV-SYN-000420?v=1', 'ACT-CUSTODIAN', {}, async () => {}],
  ['custody-sod-blocked', '#/chain-of-custody/EV-SYN-000906?v=1', 'ACT-CUSTODIAN', {}, async (p) => { await p.locator('[data-event="CUS-SYN-0906-1-03"] button').click(); }],
  ['incident-gaps', '#/incident-management/INC-SYN-0006', 'ACT-SOC-MANAGER', {}, async (p) => { await p.getByRole('tab', { name: /Missing evidence/ }).click(); }],
  ['incident-review-sod', '#/incident-management/INC-SYN-0009', 'ACT-SOC-MANAGER', {}, async (p) => { await p.getByRole('tab', { name: 'Review & transitions' }).click(); }],
  ['state-denied-vault', '#/evidence-vault', 'ACT-SOC-MANAGER', {}, async () => {}],
  ['state-partial-custody', '#/chain-of-custody/EV-SYN-000310?v=3', 'ACT-CUSTODIAN', { 'vt.scenario': 'partial' }, async () => {}],
  ['state-unavailable-vault', '#/evidence-vault', 'ACT-FORENSIC', { 'vt.scenario': 'unavailable' }, async () => {}],
  ['state-error-incidents', '#/incident-management', 'ACT-SOC-MANAGER', { 'vt.scenario': 'error' }, async () => {}],
  ['state-stale-incident', '#/incident-management/INC-SYN-0011', 'ACT-SOC-MANAGER', {}, async () => {}],
];
for (const [name, hash, actor, extra, act] of STATES) {
  test(`A02 screenshot ${name}`, async ({ page }, info) => {
    test.skip(info.project.name !== 'desktop');
    mkdirSync(OUT, { recursive: true });
    await open(page, hash, actor, extra);
    if (hash.includes('projection=') && !extra['vt.scenario']) await expect(page.locator('[data-graph-status="ready"], [data-testid="graph-table-view"]').first()).toBeVisible({ timeout: 15_000 });
    await act(page);
    await page.waitForTimeout(400);
    await page.screenshot({ path: `${OUT}/${info.project.name}-${name}.png`, fullPage: true });
  });
}
