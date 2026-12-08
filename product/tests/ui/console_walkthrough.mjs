// Real-browser walkthrough of the laboratory console (Playwright + Chrome), with screenshots.
// usage: node tests/ui/console_walkthrough.mjs CREDENTIALS_JSON OUT_DIR [BASE_URL]
import { createRequire } from 'node:module';
import { readFileSync, mkdirSync, writeFileSync } from 'node:fs';
const require = createRequire(import.meta.url);
const { chromium } = require('/opt/node22/lib/node_modules/playwright');

const [credsPath, out, base = 'http://127.0.0.1:8780'] = process.argv.slice(2);
const creds = JSON.parse(readFileSync(credsPath, 'utf8')).tenants['lab-alpha'].principals;
mkdirSync(out, { recursive: true });
const results = [];
const check = (name, ok, observed) => { results.push({ name, result: ok ? 'PASS' : 'FAIL', observed }); console.log(`[${ok ? 'PASS' : 'FAIL'}] ${name} ${observed ?? ''}`); };

const browser = await chromium.launch({ executablePath: '/usr/bin/google-chrome', args: ['--no-sandbox'] });
const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
const consoleErrors = [];
page.on('console', (m) => { if (m.type() === 'error') consoleErrors.push(m.text()); });
page.on('pageerror', (e) => consoleErrors.push(String(e)));

async function login(user) {
  await page.goto(base + '/');
  await page.fill('#tenant', 'lab-alpha');
  await page.fill('#username', user);
  await page.fill('#password', creds[user].password);
  await page.click('#login');
  await page.waitForSelector('nav');
}
async function logout() { await page.click('text=Sign out'); await page.waitForSelector('#login'); }
async function go(id) { await page.click(`[data-section="${id}"]`); await page.waitForTimeout(400); }

// Sign-in denial is uniform
await page.goto(base + '/');
await page.fill('#username', 'forensic'); await page.fill('#password', 'wrong-password-123'); await page.click('#login');
await page.waitForSelector('.notice.err');
check('wrong password refused', (await page.textContent('.notice.err')).includes('UNAUTHENTICATED'));
consoleErrors.length = 0; // the deliberate 401 above is expected

// 1. forensic workstation submits evidence through the UI
await login('forensic');
check('all 16 canonical sections in navigation', (await page.locator('[data-section]').count()) === 16);
check('test double disclosed in banner', (await page.textContent('#banner')).includes('TEST DOUBLE'));
await page.setInputFiles('#file', { name: 'firewall.log', mimeType: 'text/plain',
  buffer: Buffer.from(`SYNTHETIC ${Date.now()} DROP src=203.0.113.9 dst=10.0.0.5 dpt=22\n`) });
await page.click('#upload');
await page.waitForSelector('.notice.info');
const accepted = await page.textContent('.notice.info');
check('upload accepted with server SHA-256', /SHA-256 [0-9a-f]{64}/.test(accepted), accepted.slice(0, 80));
const evidenceId = accepted.match(/Accepted: ([0-9a-f-]{36})/)[1];
await page.waitForTimeout(1500);
await go('DASH-02');
await page.click(`[data-evidence="${evidenceId}"]`);
await page.waitForSelector('#evidence-detail');
await page.waitForFunction(() => document.querySelector('#evidence-detail')?.textContent.includes('PUBLISHED'));
await page.screenshot({ path: `${out}/01-evidence-vault-forensic.png`, fullPage: true });
check('forensic cannot request commitment (no CAP-12-01 request)', (await page.locator('#register').count()) === 0);
// MEC05: forensic examinations panel (M09) is a live projection with an explicit empty state
check('forensic examinations panel shown (M09)', (await page.textContent('#forensics')).includes('Forensic examinations (M09)'));
await logout();

// 2. custodian registers the commitment via the gateway and prepares a package
await login('custodian');
await go('DASH-02');
await page.click(`[data-evidence="${evidenceId}"]`);
await page.waitForSelector('#register');
await page.click('#register');
for (let i = 0; i < 30; i++) {
  await page.waitForTimeout(1000);
  await go('DASH-02'); await page.click(`[data-evidence="${evidenceId}"]`); await page.waitForSelector('#evidence-detail');
  if ((await page.textContent('#evidence-detail')).includes('SIMULATED_COMMITMENT_TEST_DOUBLE')) break;
}
const detailText = await page.textContent('#evidence-detail');
check('test-double commitment shown as SIMULATED, never CONFIRMED',
  detailText.includes('SIMULATED_COMMITMENT_TEST_DOUBLE') && !detailText.includes('CONFIRMED_COMMITMENT'));
await page.screenshot({ path: `${out}/02-evidence-confirmed-custodian.png`, fullPage: true });
await go('DASH-09');
await page.locator('tr.click').first().click();
await page.waitForSelector('text=Attempts and observations');
await page.screenshot({ path: `${out}/03-registry-gateway.png`, fullPage: true });
check('registry view discloses test double upstream', (await page.textContent('main')).includes('TEST_DOUBLE_NOT_GENUINE'));
// MEC04: eight separately displayed assurance dimensions; nothing green when observed only on the double.
await page.waitForSelector('#assurance');
const dimRows = await page.locator('#assurance tr[data-dimension]').count();
// Local integrity and signature are product-side recomputations and may be VALID; every external dimension
// and the final disposition were observed only on the double and must not be green.
const greenDims = await page.locator('#assurance tr[data-dimension]:not([data-dimension="local_evidence_integrity"]):not([data-dimension="signature_validity"]) .b-ok').count();
check('assurance dimensions shown separately (8)', dimRows === 8, `rows=${dimRows}`);
check('no positive (green) external or final assurance status on TEST DOUBLE evidence', greenDims === 0, `green=${greenDims}`);
const regText = await page.textContent('main');
check('binding shows receipt/event evidence labelled TEST DOUBLE', regText.includes('SUCCESS [TEST DOUBLE]') &&
  regText.includes('MEC04_V1') && regText.includes('CONFIRMED_LAB_POLICY'));
check('network trust pins and laboratory confirmation rule disclosed', regText.includes('LAB_ANVIL_INCLUSION') &&
  regText.includes('not production finality') && regText.includes('MATCHES_PIN'));
check('requalification records and disposition projected (MEC04.02)', regText.includes('Read-only requalification') &&
  regText.includes('original verdict is never rewritten'));
await go('DASH-02'); await page.click(`[data-evidence="${evidenceId}"]`); await page.waitForSelector('#package');
await page.click('#package');
await page.waitForSelector('text=prepared');
await go('DASH-10');
await page.locator('[data-package]').first().click();
await page.waitForSelector('#package-detail');
check('custodian cannot approve own package', (await page.locator('#approve').count()) === 0);
await logout();

// 3. organization administrator approves (separation of duties)
await login('orgadmin');
await go('DASH-10');
await page.locator('[data-package]').first().click();
await page.waitForSelector('#approve');
await page.click('#approve');
await page.waitForFunction(() => document.querySelector('#package-detail')?.textContent.includes('APPROVED'));
check('distinct administrator approved release', true);
await logout();

// 4. custodian runs the separately executable verifier; outcome displayed per check
await login('custodian');
await go('DASH-10');
await page.locator('[data-package]').first().click();
await page.waitForSelector('#verify');
await page.click('#verify');
await page.waitForSelector('#checks', { timeout: 60000 });
const verText = await page.textContent('#package-detail');
check('verifier shows VERIFIED_SIMULATED and no genuine anchoring', verText.includes('VERIFIED_SIMULATED') &&
  verText.includes('exit 4') && verText.includes('genuine anchoring: NO'));
check('producer-hosted run labelled', verText.includes('PRODUCER_HOSTED_DIAGNOSTIC'));
check('simulated anchoring checks never rendered green', (await page.locator('#checks tr:has(td.mono:text-matches("^commitment_|^evidence_anchored")) .b-ok').count()) === 0);
await page.screenshot({ path: `${out}/04-independent-verification.png`, fullPage: true });
// MEC05: DASH-04 is now connected; the unconnected-section check moves to DASH-05 (Incident Management, M15).
await go('DASH-05');
check('unconnected section labelled, no fictional data', (await page.textContent('main')).includes('not connected to a backend'));
await page.screenshot({ path: `${out}/05-unconnected-section.png`, fullPage: true });
// MEC05: chain of custody (SM-07) through the console: propose, independent approval, recording
await go('DASH-04');
await page.click(`[data-custody="${evidenceId}"]`);
await page.waitForSelector('#custody-propose');
await page.click('#custody-propose');
await page.waitForFunction(() => document.querySelector('#custody-detail')?.textContent.includes('PROPOSED'));
await go('DASH-04');
const ownPending = await page.textContent('#custody-pending');
check('custodian is offered no approval of their own custody proposal', ownPending.includes('PROPOSED') && !ownPending.includes('Approve'));
await logout();
await login('custodian-2');
await go('DASH-04');
await page.locator('#custody-pending button:text("Approve")').first().click();
await page.waitForTimeout(600);
await go('DASH-04');
check('a distinct custodian approved the custody action', (await page.textContent('#custody-pending')).includes('AUTHORIZED'));
await logout();
await login('custodian');
await go('DASH-04');
await page.locator('#custody-pending button:text("Record")').first().click();
await page.waitForTimeout(600);
await go('DASH-04');
await page.click(`[data-custody="${evidenceId}"]`);
await page.waitForFunction(() => document.querySelector('#custody-detail')?.textContent.includes('RECORDED'));
const cust = await page.textContent('#custody-detail');
check('custody recorded with holder, approver and recorder shown', cust.includes('custodian-2 (APPROVED)') && cust.includes('CONSISTENT') && cust.includes('UNSIGNED'));
await page.screenshot({ path: `${out}/08-chain-of-custody.png`, fullPage: true });
await go('DASH-03');
await page.click(`[data-graph="${evidenceId}"]`);
await page.waitForSelector('#graph-view');
const gv = await page.textContent('#graph-view');
check('typed provenance projection rendered without fabricated links', gv.includes('COMPLETE') &&
  gv.includes('not evidence that none exist') && (await page.locator('#graph-edges .b-ok').count()) === 0);
await page.screenshot({ path: `${out}/09-typed-provenance.png`, fullPage: true });
await logout();

// 5. auditor: audit chain and system health
await login('auditor');
await go('DASH-12');
await page.waitForSelector('text=Per-tenant hash-chained audit');
check('audit chain VALID', (await page.textContent('main')).includes('VALID'));
await page.screenshot({ path: `${out}/06-audit.png`, fullPage: true });
await go('DASH-16');
await page.waitForSelector('text=Dependencies (live readiness)');
check('health shows UP_TEST_DOUBLE truthfully', (await page.textContent('main')).includes('UP_TEST_DOUBLE'));
await page.screenshot({ path: `${out}/07-system-health.png`, fullPage: true });

check('no browser console errors', consoleErrors.length === 0, JSON.stringify(consoleErrors.slice(0, 3)));
await browser.close();
writeFileSync(`${out}/ui_results.json`, JSON.stringify({ evidenceId, results }, null, 2));
process.exit(results.every((r) => r.result === 'PASS') ? 0 : 1);
