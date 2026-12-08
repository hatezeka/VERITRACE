/**
 * F03 performance measurements of the LIVE console (opt-in: MEASURE_PERF=1). Laboratory measurements on one
 * machine; not production guarantees and not targets. Workloads:
 *   - live:        real responses from the isolated laboratory API (small data set)
 *   - window-max:  CONTROLLED responses that satisfy the exact contract at the server's maximum window
 *                  (100 evidence items, 200 audit entries) to measure bounded rendering at full size.
 */
import fs from 'node:fs';
import os from 'node:os';
import crypto from 'node:crypto';
import { expect, go, login, test } from './live-helpers';

const SAMPLES = Number(process.env.PERF_SAMPLES ?? 7);
const stats = (xs: number[]) => {
  const s = [...xs].sort((a, b) => a - b);
  const q = (p: number) => {
    const value = s[Math.floor(p * (s.length - 1))];
    if (value === undefined) throw new Error('At least one performance sample is required');
    return Number(value.toFixed(1));
  };
  return { n: s.length, min: q(0), median: q(0.5), p90: q(0.9), max: q(1) };
};
const hex = () => crypto.randomBytes(32).toString('hex');
const uuid = () => crypto.randomUUID();
const iso = (i: number) => new Date(Date.UTC(2026, 11, 8, 0, 0, 0) - i * 60_000).toISOString().replace('Z', '+00:00');

test.skip(!process.env.MEASURE_PERF, 'opt-in performance run (MEASURE_PERF=1)');

test('live console performance (laboratory)', async ({ page, browser, problems }) => {
  const out: Record<string, unknown> = {
    measured_at: new Date().toISOString(), browser: `chromium ${browser.version()}`,
    hardware: { cpus: os.cpus().length, cpu_model: os.cpus()[0]?.model, total_mem_gib: +(os.totalmem() / 2 ** 30).toFixed(1), platform: `${os.platform()} ${os.release()}` },
    viewport: '1440x900', samples_per_metric: SAMPLES, note: 'Laboratory measurements on one host; not production guarantees.',
  };

  // Initial load of the sign-in page (cold navigations).
  const loads: number[] = []; const dcl: number[] = []; let transferred = 0;
  for (let i = 0; i < SAMPLES; i++) {
    const ctx = await browser.newContext(); const p = await ctx.newPage();
    await p.goto('/', { waitUntil: 'load' });
    await p.getByLabel('Tenant').waitFor();
    const t = await p.evaluate(() => { const n = performance.getEntriesByType('navigation')[0] as PerformanceNavigationTiming; const r = performance.getEntriesByType('resource') as PerformanceResourceTiming[]; return { load: n.loadEventEnd, dcl: n.domContentLoadedEventEnd, ready: performance.now(), bytes: r.reduce((s, x) => s + x.transferSize, 0) + n.transferSize }; });
    loads.push(t.ready); dcl.push(t.dcl); transferred = t.bytes;
    await ctx.close();
  }
  out.initial_load_ms = { sign_in_interactive: stats(loads), dom_content_loaded: stats(dcl), transferred_bytes_first_view: transferred };

  // Sign-in to first rendered section.
  const signin: number[] = [];
  for (let i = 0; i < Math.min(SAMPLES, 5); i++) {
    await page.goto('/'); await page.reload();
    const t0 = Date.now();
    await login(page, 'auditor');
    await page.getByTestId('evidence-count').waitFor();
    signin.push(Date.now() - t0);
  }
  out.sign_in_to_command_rendered_ms = stats(signin);

  // Route transitions with live data (cache disabled by changing nonce: navigate away and back after TTL? measure first + cached).
  const routes: Record<string, { selector: string }> = {
    'evidence-vault': { selector: 'table caption:text("Evidence items")' }, registry: { selector: 'table caption:text("Registry commitment intents")' },
    'independent-verification': { selector: 'table caption:text("Verification packages")' }, audit: { selector: '[data-testid=audit-chain]' },
    'system-health': { selector: '[data-dependency=registry]' }, 'users-and-roles': { selector: 'table caption:text("Principals")' },
  };
  const transitions: Record<string, unknown> = {};
  for (const [slug, r] of Object.entries(routes)) {
    const xs: number[] = [];
    for (let i = 0; i < SAMPLES; i++) {
      await go(page, '#/command');
      await page.getByTestId('evidence-count').waitFor();
      const t0 = await page.evaluate(() => performance.now());
      await page.evaluate((s) => { window.location.hash = s; }, `/${slug}`);
      await page.locator(r.selector).first().waitFor({ state: 'attached' });
      xs.push((await page.evaluate(() => performance.now())) - t0);
    }
    transitions[slug] = stats(xs);
  }
  out.route_transition_ms_live = transitions;

  // Controlled full-window workloads (contract-valid responses at the server's maximum window size).
  const evidence = { items: Array.from({ length: 100 }, (_, i) => ({ evidence_id: uuid(), source_id: `perf-host-${i % 7}`, media_type: 'application/octet-stream', original_name: null, raw_sha256: hex(), size_bytes: 1000 + i, state: i % 9 === 0 ? 'QUARANTINED' : 'PUBLISHED', received_at: iso(i), sealed_at: iso(i), upstream_kind: 'TEST_DOUBLE', evidence_profile: 'MEC04_V1', intent_id: uuid(), registry_status: ['SIMULATED_COMMITMENT_TEST_DOUBLE', 'FAILED', 'RECONCILIATION_REQUIRED', 'LOCAL_ONLY'][i % 4] })) };
  // F03.01: audit is server-paged (MEC05 IF-30). The controlled response is one 50-entry server page with a cursor.
  const audit = { next_before_seq: 151, items: Array.from({ length: 50 }, (_, i) => ({ seq: 200 - i, occurred_at: iso(i), principal_id: uuid(), action: ['auth.login', 'evidence.submit', 'registry.request', 'package.verify'][i % 4], resource_type: 'evidence', resource_id: uuid(), outcome: i % 11 === 0 ? 'DENIED' : 'SUCCESS', correlation_id: crypto.randomBytes(16).toString('hex'), detail: {}, entry_hash: hex() })), chain: { valid: true, entries: 200, head: hex() } };
  await page.route('**/api/v1/evidence', (r) => r.request().method() === 'GET' ? r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(evidence) }) : r.continue());
  await page.route('**/api/v1/audit**', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(audit) }));
  // New session => new cache epoch, so the full-window responses (not the earlier live ones) are rendered.
  await page.getByRole('button', { name: 'Sign out' }).click();
  await login(page, 'auditor');
  const big: Record<string, unknown> = {};
  for (const [slug, sel, rows] of [['evidence-vault', 'table caption:text("Evidence items")', 100], ['audit', 'table caption:text("Audit entries")', 50]] as const) {
    const render: number[] = []; const filter: number[] = []; const page50: number[] = [];
    for (let i = 0; i < SAMPLES; i++) {
      await go(page, '#/command');
      await page.getByTestId('evidence-count').waitFor();
      const t0 = await page.evaluate(() => performance.now());
      await page.evaluate((s) => { window.location.hash = s; }, `/${slug}`);
      await page.locator(sel).first().waitFor({ state: 'attached' });
      render.push((await page.evaluate(() => performance.now())) - t0);
      if (slug === 'audit') {
        // Server filter round trip (controlled response): apply → request → render.
        const f0 = await page.evaluate(() => performance.now());
        await page.getByLabel('Action prefix').fill(`auth.${i}`);
        await Promise.all([page.waitForRequest((q) => q.url().includes(`action_prefix=auth.${i}`)), page.getByRole('button', { name: 'Apply' }).click()]);
        await page.locator('main table tbody tr').nth(49).waitFor({ state: 'attached' });
        filter.push((await page.evaluate(() => performance.now())) - f0);
      } else {
        const search = page.getByLabel('Search by identifier, source, digest or media type', { exact: true });
        const f0 = await page.evaluate(() => performance.now());
        await search.fill('perf-host-3');
        await page.waitForFunction(() => (document.querySelector('main table tbody')?.children.length ?? 0) < 25);
        filter.push((await page.evaluate(() => performance.now())) - f0);
        await search.fill('');
      }
      if (slug === 'evidence-vault') {
        const p0 = await page.evaluate(() => performance.now());
        await page.getByLabel('Rows per page').selectOption('50');
        await page.waitForFunction(() => (document.querySelector('main table tbody')?.children.length ?? 0) === 50);
        page50.push((await page.evaluate(() => performance.now())) - p0);
      }
    }
    const domRows = await page.locator('main table tbody tr').count();
    big[slug] = { window_rows: rows, rendered_rows_max: domRows, route_render_ms: stats(render), [slug === 'audit' ? 'server_filter_round_trip_ms' : 'text_filter_ms']: stats(filter), ...(page50.length ? { switch_to_50_rows_ms: stats(page50) } : {}) };
  }
  out.full_window_controlled_ms = { note: 'First sample includes the (controlled) fetch; later samples render from the 15 s session cache, i.e. measure rendering of the full window.', ...big };
  out.provenance_graph = 'F03.01: Engine G projection measured separately (mec05-perf.json, MEASURE_PERF in mec05-console.spec.ts).';
  out.custody_timeline = 'F03.01: measured separately (mec05-perf.json).';
  out.security_event_filtering = 'NOT_MEASURED: no SOC/SIEM backend (SOC-CTI.01 unpublished).';

  const cdp = await page.context().newCDPSession(page);
  await cdp.send('Performance.enable');
  await cdp.send('HeapProfiler.collectGarbage');
  const m = await cdp.send('Performance.getMetrics');
  const metric = (n: string) => m.metrics.find((x) => x.name === n)?.value ?? null;
  out.memory_after_tour = { js_heap_used_mib: +(Number(metric('JSHeapUsedSize')) / 2 ** 20).toFixed(2), js_heap_total_mib: +(Number(metric('JSHeapTotalSize')) / 2 ** 20).toFixed(2), dom_nodes: metric('Nodes') };

  fs.mkdirSync('test-results', { recursive: true });
  fs.writeFileSync(process.env.PERF_OUT ?? 'test-results/live-perf.json', JSON.stringify(out, null, 2));
  expect(Object.keys(out).length).toBeGreaterThan(5);
  expect(problems).toEqual([]);
});
