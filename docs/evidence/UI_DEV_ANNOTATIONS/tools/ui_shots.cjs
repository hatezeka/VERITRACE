/*
 * Console screenshots for the clean-up (ui/remove-dev-annotations), against the disposable laboratory.
 *
 *   node ui_shots.cjs <frontend-dir> <dist-dir> <credentials.json> <out-dir> <port>
 *
 * Serves <dist-dir> with the repository's own tools/preview-server.mjs (--root live; /api and /health proxied to
 * 127.0.0.1:8780), signs in through the console form as forensic, custodian, orgadmin and auditor (tenant
 * lab-alpha), and for every section route (all 16 slugs, whether or not the role sees it in the sidebar) plus the
 * first evidence detail, saves a full-page PNG and the page's visible text. Read-only: it only navigates.
 * The credentials file is read, never copied or printed.
 */
const path = require('node:path');
const fs = require('node:fs');
const { spawn } = require('node:child_process');

const [frontend, dist, credsFile, out, port] = process.argv.slice(2);
const { chromium } = require(path.join(frontend, 'node_modules', 'playwright'));
const CHROME = 'C:/Program Files/Google/Chrome/Application/chrome.exe';
const ROLES = ['forensic', 'custodian', 'orgadmin', 'auditor'];
const SLUGS = ['command', 'evidence-vault', 'evidence-provenance', 'chain-of-custody', 'incident-management', 'soc',
  'threat-intelligence', 'artificial-intelligence', 'registry', 'independent-verification', 'reports', 'audit',
  'assets', 'organizations', 'users-and-roles', 'system-health'];
const creds = JSON.parse(fs.readFileSync(credsFile, 'utf8')).tenants['lab-alpha'].principals;
const base = `http://127.0.0.1:${port}`;

async function waitUp(url) {
  for (let i = 0; i < 100; i++) {
    try { const r = await fetch(url); if (r.status < 500) return; } catch { /* not yet */ }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(`preview server not up: ${url}`);
}

async function settle(page) {
  await page.locator('h1').first().waitFor({ state: 'visible', timeout: 15000 }).catch(() => {});
  await page.waitForLoadState('networkidle', { timeout: 10000 }).catch(() => {});
  await page.waitForTimeout(700);
}

(async () => {
  fs.mkdirSync(out, { recursive: true });
  const server = spawn(process.execPath, [path.join(frontend, 'tools', 'preview-server.mjs'), '--port', port, '--root', 'live', '--dist', dist],
    { cwd: frontend, stdio: 'ignore' });
  const index = [];
  try {
    await waitUp(`${base}/`);
    const browser = await chromium.launch({ executablePath: CHROME, headless: true });
    for (const role of ROLES) {
      const dir = path.join(out, role);
      fs.mkdirSync(dir, { recursive: true });
      const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
      const page = await context.newPage();
      const problems = [];
      page.on('pageerror', (e) => problems.push(`pageerror: ${e.message.slice(0, 200)}`));
      await page.goto(`${base}/`);
      await page.getByLabel('Tenant').fill('lab-alpha');
      await page.getByLabel('Username').fill(role);
      await page.getByLabel('Password').fill(creds[role].password);
      await page.getByRole('button', { name: 'Sign in' }).click();
      await page.getByTestId('session-context').waitFor({ state: 'visible', timeout: 20000 });
      const nav = await page.locator('nav[aria-label="Dashboard sections"] a[data-section]').evaluateAll(
        (as) => as.map((a) => a.getAttribute('href')));
      const routes = SLUGS.map((s) => ({ slug: s, hash: `#/${s}` }));
      const evIdx = routes.findIndex((r) => r.slug === 'evidence-vault');
      routes.splice(evIdx + 1, 0, { slug: 'evidence-vault-detail', hash: null },
        { slug: 'evidence-vault-examinations', hash: '#/evidence-vault?view=examinations' });
      const pvIdx = routes.findIndex((r) => r.slug === 'evidence-provenance');
      routes.splice(pvIdx + 1, 0, { slug: 'evidence-provenance-detail', hash: null, detailOf: 'evidence-provenance' });
      const cuIdx = routes.findIndex((r) => r.slug === 'chain-of-custody');
      routes.splice(cuIdx + 1, 0, { slug: 'chain-of-custody-detail', hash: null, detailOf: 'chain-of-custody' });
      let evidenceId = null;
      let n = 0;
      for (const r of routes) {
        n += 1;
        let hash = r.hash;
        if (r.slug === 'evidence-vault-detail') {
          await page.evaluate(() => { window.location.hash = '#/evidence-vault'; });
          await settle(page);
          const link = page.locator('a[href^="#/evidence-vault/"]').first();
          hash = (await link.count()) ? await link.getAttribute('href') : null;
          if (!hash) { index.push({ role, n, slug: r.slug, note: 'no evidence link visible to this role' }); continue; }
          evidenceId = hash.split('/').pop();
        }
        if (r.detailOf) {
          if (!evidenceId) { index.push({ role, n, slug: r.slug, note: 'no evidence id visible to this role' }); continue; }
          hash = `#/${r.detailOf}/${evidenceId}`;
        }
        await page.evaluate((h) => { window.location.hash = h; }, hash);
        await settle(page);
        const name = `${String(n).padStart(2, '0')}-${r.slug}`;
        await page.screenshot({ path: path.join(dir, `${name}.png`), fullPage: true });
        const text = await page.evaluate(() => document.body.innerText);
        fs.writeFileSync(path.join(dir, `${name}.txt`), text.replace(/\r/g, ''), 'utf8');
        const h1 = await page.locator('h1').first().innerText().catch(() => '');
        index.push({ role, n, slug: r.slug, hash: hash.replace(/\/[0-9a-f-]{36}/, '/<evidence-id>'),
          inSidebar: nav.includes(`#/${r.detailOf ?? r.slug.replace(/-(detail|examinations)$/, '')}`), h1 });
      }
      // "About this version" (after the clean-up only): the list, then the expanded Technical details.
      const opener = page.getByTestId('about-version-open').first();
      if (await opener.count()) {
        await opener.click();
        const about = page.getByTestId('about-version');
        await about.waitFor({ state: 'visible', timeout: 10000 });
        n += 1;
        await page.screenshot({ path: path.join(dir, `${String(n).padStart(2, '0')}-about-this-version.png`), fullPage: true });
        fs.writeFileSync(path.join(dir, `${String(n).padStart(2, '0')}-about-this-version.txt`), (await about.innerText()).replace(/\r/g, ''), 'utf8');
        await page.getByTestId('about-technical-details').locator('summary').click();
        await about.locator('[role=dialog], :scope').first().evaluate((el) => { const d = el.closest('[role=dialog]'); if (d) d.scrollTop = 0; });
        n += 1;
        await page.screenshot({ path: path.join(dir, `${String(n).padStart(2, '0')}-about-technical-details.png`), fullPage: true });
        fs.writeFileSync(path.join(dir, `${String(n).padStart(2, '0')}-about-technical-details.txt`), (await about.innerText()).replace(/\r/g, ''), 'utf8');
        index.push({ role, n, slug: 'about-this-version', h1: null });
        await page.keyboard.press('Escape');
      }
      index.push({ role, sidebar: nav, pageErrors: problems });
      await context.close();
    }
    await browser.close();
  } finally {
    server.kill();
    fs.writeFileSync(path.join(out, 'index.json'), JSON.stringify(index, null, 2) + '\n', 'utf8');
  }
  console.log(`shots: ${index.filter((i) => i.slug && !i.note).length} pages, ${ROLES.length} roles -> ${out}`);
})().catch((e) => { console.error(e); process.exit(1); });
