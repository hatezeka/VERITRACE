import { expect, test, type Page } from '@playwright/test';
import { mkdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { open } from './helpers';

// Sanitized, synthetic-data-only screenshots for the A03 evidence package (opt-in; writes only to a03).
const OUT = resolve(process.cwd(), '../../docs/cloud/package-a/a03/screenshots');
test.skip(!process.env.CAPTURE_SCREENSHOTS, 'Set CAPTURE_SCREENSHOTS=1 to write evidence screenshots');

const SHOTS: [string, string, string][] = [
  ['soc-alerts', '#/soc', 'ACT-ANALYST'],
  ['soc-alert-integrity-failure', '#/soc/ALR-SYN-7001', 'ACT-ANALYST'],
  ['cti-indicators', '#/threat-intelligence', 'ACT-CTI'],
  ['cti-indicator-v2', '#/threat-intelligence/CTI-SYN-0101?v=2', 'ACT-CTI'],
  ['ai-overview', '#/artificial-intelligence', 'ACT-ANALYST'],
  ['ai-nlp-spans', '#/artificial-intelligence/JOB-SYN-NLP-0001', 'ACT-CTI'],
  ['ai-llm-validation-fixture', '#/artificial-intelligence/JOB-SYN-LLM-0003', 'ACT-INCIDENT'],
  ['registry-commitments', '#/registry', 'ACT-CUSTODIAN'],
  ['registry-tar-history', '#/registry/REG-SYN-0004', 'ACT-CUSTODIAN'],
  ['registry-batch-match', '#/registry/BAT-SYN-0001?view=batches', 'ACT-CUSTODIAN'],
];
const settle = async (p: Page, hash: string) => {
  if (hash.includes('BAT-SYN')) await expect(p.getByTestId('merkle-recompute')).toHaveAttribute('data-recompute', /^(MATCH|MISMATCH|NO_DECLARED_ROOT)$/);
  await p.waitForTimeout(300);
};
for (const [name, hash, actor] of SHOTS) {
  test(`A03 screenshot ${name}`, async ({ page }, info) => {
    mkdirSync(OUT, { recursive: true });
    await open(page, hash, actor);
    await settle(page, hash);
    await page.screenshot({ path: `${OUT}/${info.project.name}-${name}.png`, fullPage: info.project.name === 'desktop' });
  });
}

// Additional states, desktop only.
const STATES: [string, string, string, Record<string, string>, (p: Page) => Promise<void>][] = [
  ['soc-events-light', '#/soc?view=events', 'ACT-ANALYST', { 'vt.theme': 'light' }, async () => {}],
  ['soc-source-health', '#/soc?view=sources', 'ACT-ANALYST', {}, async () => {}],
  ['soc-unparsed-event', '#/soc/EVT-SYN-0022', 'ACT-ANALYST', {}, async () => {}],
  ['cti-conflicting-claims', '#/threat-intelligence/CTI-SYN-0105', 'ACT-CTI', {}, async () => {}],
  ['cti-sharing', '#/threat-intelligence?view=sharing', 'ACT-CTI', {}, async () => {}],
  ['ai-ml-v1-near-threshold', '#/artificial-intelligence/JOB-SYN-ML-0001', 'ACT-ANALYST', {}, async () => {}],
  ['ai-ml-integrity-precedence', '#/artificial-intelligence/JOB-SYN-ML-0004', 'ACT-INCIDENT', {}, async () => {}],
  ['ai-nlp-sentence-limitation', '#/artificial-intelligence/JOB-SYN-NLP-0003', 'ACT-CTI', {}, async () => {}],
  ['ai-llm-unavailable', '#/artificial-intelligence/JOB-SYN-LLM-0001', 'ACT-INCIDENT', {}, async () => {}],
  ['ai-llm-extractive-draft-light', '#/artificial-intelligence/JOB-SYN-LLM-0002', 'ACT-INCIDENT', { 'vt.theme': 'light' }, async () => {}],
  ['registry-refused-verified', '#/registry/REG-SYN-0007', 'ACT-CUSTODIAN', {}, async () => {}],
  ['registry-indeterminate', '#/registry/REG-SYN-0003', 'ACT-CUSTODIAN', {}, async () => {}],
  ['registry-batch-tamper-mismatch', '#/registry/BAT-SYN-0003?view=batches', 'ACT-CUSTODIAN', {}, async () => {}],
  ['registry-representations', '#/registry?view=representations', 'ACT-AUDITOR', {}, async () => {}],
  ['registry-platform-redacted', '#/registry/REG-SYN-0002', 'ACT-PLATFORM', {}, async () => {}],
  ['soc-denied-uniform', '#/soc/ALR-SYN-B001', 'ACT-ANALYST', {}, async () => {}],
  ['soc-state-partial', '#/soc', 'ACT-ANALYST', { 'vt.scenario': 'partial' }, async () => {}],
];
for (const [name, hash, actor, extra, act] of STATES) {
  test(`A03 state screenshot ${name}`, async ({ page }, info) => {
    test.skip(info.project.name !== 'desktop', 'states captured at desktop');
    mkdirSync(OUT, { recursive: true });
    await open(page, hash, actor, extra);
    await act(page);
    await settle(page, hash);
    await page.screenshot({ path: `${OUT}/${info.project.name}-${name}.png`, fullPage: true });
  });
}
