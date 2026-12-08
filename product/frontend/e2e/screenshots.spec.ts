import { test } from '@playwright/test';
import { mkdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { open } from './helpers';

// Captures sanitized, synthetic-data-only screenshots for the A01 evidence package.
const OUT = resolve(process.cwd(), '../../docs/cloud/package-a/a01/screenshots');
const SHOTS: [string, string, string][] = [
  ['command', '#/command', 'ACT-SOC-MANAGER'],
  ['assets', '#/assets', 'ACT-ORG-ADMIN'],
  ['asset-detail', '#/assets/AST-SYN-0003', 'ACT-ORG-ADMIN'],
  ['organizations', '#/organizations/TEN-SYN-ALPHA', 'ACT-ORG-ADMIN'],
  ['users', '#/users-and-roles', 'ACT-ORG-ADMIN'],
  ['permission-matrix', '#/users-and-roles?tab=matrix', 'ACT-ORG-ADMIN'],
  ['planned-registry', '#/registry', 'ACT-ORG-ADMIN'],
];

test.skip(!process.env.CAPTURE_SCREENSHOTS, 'Set CAPTURE_SCREENSHOTS=1 to write evidence screenshots');

for (const [name, hash, actor] of SHOTS) {
  test(`screenshot ${name}`, async ({ page }, info) => {
    mkdirSync(OUT, { recursive: true });
    await open(page, hash, actor);
    await page.waitForTimeout(600); // chart layout settles
    await page.screenshot({ path: `${OUT}/${info.project.name}-${name}.png`, fullPage: info.project.name !== 'desktop' ? false : name === 'command' });
  });
}

const STATES: [string, string, string, Record<string, string>][] = [
  ['state-unavailable', '#/command', 'ACT-SOC-MANAGER', { 'vt.scenario': 'unavailable' }],
  ['state-partial', '#/command', 'ACT-SOC-MANAGER', { 'vt.scenario': 'partial' }],
  ['state-denied', '#/organizations', 'ACT-ANALYST', {}],
  ['light-command', '#/command', 'ACT-SOC-MANAGER', { 'vt.theme': 'light' }],
];
for (const [name, hash, actor, extra] of STATES) {
  test(`screenshot ${name}`, async ({ page }, info) => {
    test.skip(info.project.name !== 'desktop');
    mkdirSync(OUT, { recursive: true });
    await open(page, hash, actor, extra);
    await page.waitForTimeout(600);
    await page.screenshot({ path: `${OUT}/desktop-${name}.png` });
  });
}
