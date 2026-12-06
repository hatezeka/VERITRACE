import { expect, test } from '@playwright/test';
import { writeFileSync, mkdirSync, readdirSync, statSync, readFileSync, existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { open } from './helpers';

// A04 section performance (desktop only, opt-in with MEASURE_PERF=1). Writes only to a04.
// Mock-mode measurements on this host; they are not production predictions.
test.skip(!process.env.MEASURE_PERF, 'Set MEASURE_PERF=1 to run measurements');

const RUNS = 5;
const median = (xs: number[]) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)]!;

test('collect A04 performance measurements', async ({ page, browser }) => {
  test.setTimeout(900_000);
  const out: Record<string, unknown> = {
    conditions: {
      browser: `chromium ${browser.version()}`, viewport: '1440x900', server: 'vite preview (production build, localhost)', runs: RUNS,
      simulatedAdapterLatencyMs: 250, cpuThrottling: 'none', network: 'loopback, no throttling', fixtureSet: 'A04-FIX-v1',
      notes: 'Navigation and detail values include the synthetic adapter latency of 250 ms per projection. Verification values are actual WebCrypto computations in this browser. Mock mode only; not extrapolable to production.',
    },
  };

  // 0. Lazy loading: A04 chunks must not be requested on the initial Command load.
  const q0 = await browser.newPage({ viewport: { width: 1440, height: 900 } });
  const scripts: string[] = [];
  q0.on('request', (r) => { if (r.resourceType() === 'script') scripts.push(new URL(r.url()).pathname.replace(/-[A-Za-z0-9_-]{8}\.js$/, '.js')); });
  await q0.goto('/#/command');
  await q0.locator('[data-assessment]').first().waitFor();
  const a04 = /(IndependentVerification|Reports|Audit|SystemHealth)Section|syntheticA04|\/A04\.js|\/a04\.js/;
  out.lazyLoading = { initialScripts: scripts, a04ChunksOnInitialLoad: scripts.filter((s) => a04.test(s)) };
  await q0.close();

  // 1. Sidebar navigation (cold includes the lazy chunk; warm revisits).
  const navLat: Record<string, { cold: number[]; warm: number[] }> = {};
  for (const [slug, actor] of [['independent-verification', 'ACT-VERIFIER'], ['reports', 'ACT-SOC-MANAGER'], ['audit', 'ACT-AUDITOR'], ['system-health', 'ACT-PLATFORM']] as const) {
    navLat[slug] = { cold: [], warm: [] };
    for (let i = 0; i < RUNS; i++) {
      const p = await page.context().newPage();
      await open(p, '#/command', actor);
      for (const kind of ['cold', 'warm'] as const) {
        if (kind === 'warm') { await p.goto('/#/command'); await expect(p.locator('[data-state="loading"]')).toHaveCount(0); }
        const ms = await p.evaluate(async (s) => {
          const t = performance.now();
          (document.querySelector(`nav a[href="#/${s}"]`) as HTMLAnchorElement).click();
          await new Promise<void>((res) => {
            const check = () => {
              const h1 = document.querySelector('h1')?.textContent ?? '';
              if (!document.querySelector('[data-state="loading"]') && h1 && h1 !== 'Command' && !document.body.textContent!.includes('Loading section')) res();
              else requestAnimationFrame(check);
            };
            requestAnimationFrame(check);
          });
          return performance.now() - t;
        }, slug);
        navLat[slug]![kind].push(Math.round(ms));
      }
      await p.close();
    }
  }
  out.sectionNavigationMs = Object.fromEntries(Object.entries(navLat).map(([k, v]) => [k, { coldMedianMs: median(v.cold), warmMedianMs: median(v.warm), cold: v.cold, warm: v.warm }]));

  // 2. Detail render, including browser verification and audit segment recomputation.
  const cases: [string, string, string, (p: import('@playwright/test').Page) => Promise<unknown>][] = [
    ['Package detail → full verification result (PKG-SYN-0001)', '#/independent-verification/PKG-SYN-0001', 'ACT-VERIFIER', (p) => expect(p.getByTestId('disposition')).toHaveAttribute('data-disposition', 'VERIFIED_IN_DECLARED_SCOPE', { timeout: 15_000 })],
    ['Package detail → bound-exceeded result (PKG-SYN-0016)', '#/independent-verification/PKG-SYN-0016', 'ACT-VERIFIER', (p) => expect(p.getByTestId('verification-result')).toBeVisible({ timeout: 15_000 })],
    ['Report detail (RPT-SYN-0001 v2)', '#/reports/RPT-SYN-0001?v=2', 'ACT-SOC-MANAGER', (p) => p.getByTestId('report-claims').waitFor()],
    ['Audit segment → recomputation done (ALPHA-01, 10 entries)', '#/audit/AUD-SEG-ALPHA-01', 'ACT-AUDITOR', (p) => expect(p.getByTestId('segment-integrity')).toHaveAttribute('data-integrity', 'CONTINUOUS_AGAINST_CHECKPOINT')],
    ['System health detail (SVC-SYN-OUTBOX)', '#/system-health/SVC-SYN-OUTBOX', 'ACT-PLATFORM', (p) => p.locator('[data-service="SVC-SYN-OUTBOX"]').waitFor()],
  ];
  const detail: Record<string, number[]> = {};
  for (const [label, hash, actor, done] of cases) {
    detail[label] = [];
    for (let i = 0; i < RUNS; i++) {
      const p = await page.context().newPage();
      await open(p, '#/command', actor);
      const t = Date.now();
      await p.goto(`/${hash}`);
      await done(p);
      detail[label]!.push(Date.now() - t);
      await p.close();
    }
  }
  out.detailRenderMs = Object.fromEntries(Object.entries(detail).map(([k, v]) => [k, { medianMs: median(v), samples: v }]));

  // 3. Ten-step tamper demonstration, end to end (each step includes WebCrypto work, no adapter latency after step 1).
  const tamper: number[] = [];
  for (let i = 0; i < RUNS; i++) {
    const p = await page.context().newPage();
    await open(p, '#/independent-verification?view=tamper', 'ACT-VERIFIER');
    const t = Date.now();
    for (let s = 0; s < 10; s++) {
      await p.getByTestId('demo-next').click();
      await expect(p.getByTestId('tamper-demo')).toHaveAttribute('data-step', String(s + 1));
    }
    tamper.push(Date.now() - t);
    await p.close();
  }
  out.tamperDemonstrationMs = { medianMs: median(tamper), samples: tamper };

  // 3a. In-browser verification execution time per fixture (verifier-reported performance.now() span; excludes adapter latency).
  const verifyMs: Record<string, number[]> = {};
  {
    const p = await page.context().newPage();
    await open(p, '#/independent-verification', 'ACT-VERIFIER');
    for (let r = 0; r < RUNS; r++) {
      for (let n = 1; n <= 16; n++) {
        const id = `PKG-SYN-${String(n).padStart(4, '0')}`;
        await p.goto(`/#/independent-verification/${id}`);
        const el = p.locator(`[data-testid="verification-result"]`).getByTestId('verifier-time');
        await expect(p.getByTestId('verification-result')).toBeVisible({ timeout: 15_000 });
        await expect(p.locator('[data-testid="disposition"]')).toHaveCount(1);
        (verifyMs[id] ??= []).push(Number(await el.first().getAttribute('data-ms')));
        await p.goto('/#/independent-verification');
        await expect(p.locator('[data-package-link]').first()).toBeVisible();
      }
    }
    await p.close();
  }
  out.verificationExecutionMs = Object.fromEntries(Object.entries(verifyMs).map(([k, v]) => [k, { medianMs: median(v), samples: v }]));

  // 3b. Local report generation: click → download event (JCS canonicalization + SHA-256 + Blob), per export kind.
  const gen: Record<string, number[]> = { 'Report JSON (RPT-SYN-0001 v2)': [], 'Report CSV (RPT-SYN-0001 v2)': [], 'Verification JSON (PKG-SYN-0001)': [] };
  for (let i = 0; i < RUNS; i++) {
    const p = await page.context().newPage();
    await open(p, '#/reports/RPT-SYN-0001?v=2', 'ACT-SOC-MANAGER');
    for (const [label, name] of [['Report JSON (RPT-SYN-0001 v2)', 'Download JSON'], ['Report CSV (RPT-SYN-0001 v2)', 'Download CSV']] as const) {
      const t = Date.now();
      await Promise.all([p.waitForEvent('download'), p.getByRole('button', { name }).click()]);
      gen[label]!.push(Date.now() - t);
    }
    await p.close();
    const v = await page.context().newPage();
    await open(v, '#/independent-verification/PKG-SYN-0001', 'ACT-VERIFIER');
    await expect(v.getByTestId('verification-result')).toBeVisible({ timeout: 15_000 });
    const t = Date.now();
    await Promise.all([v.waitForEvent('download'), v.getByRole('button', { name: 'Download JSON' }).first().click()]);
    gen['Verification JSON (PKG-SYN-0001)']!.push(Date.now() - t);
    await v.close();
  }
  out.reportGenerationMs = Object.fromEntries(Object.entries(gen).map(([k, v]) => [k, { medianMs: median(v), samples: v }]));

  // 3c. Audit table rendering: goto → first page of 15 rows rendered (FULL projection, 32 entries in scope).
  const auditTable: number[] = [];
  for (let i = 0; i < RUNS; i++) {
    const p = await page.context().newPage();
    await open(p, '#/command', 'ACT-AUDITOR');
    const t = Date.now();
    await p.goto('/#/audit');
    await expect(p.locator('[data-audit-link]')).toHaveCount(15);
    auditTable.push(Date.now() - t);
    await p.close();
  }
  out.auditTableRenderMs = { medianMs: median(auditTable), samples: auditTable, workload: 'first page, 15 rows, FULL projection (includes 250 ms adapter latency)' };

  // 3d. Browser memory (Chromium CDP Performance.getMetrics JSHeapUsedSize) after visiting all four A04 sections.
  {
    const p = await page.context().newPage();
    const cdp = await page.context().newCDPSession(p);
    await cdp.send('Performance.enable');
    const heap = async () => {
      await cdp.send('HeapProfiler.collectGarbage');
      const m = (await cdp.send('Performance.getMetrics')).metrics;
      return Math.round((m.find((x) => x.name === 'JSHeapUsedSize')?.value ?? -1) / 1024);
    };
    await open(p, '#/command', 'ACT-AUDITOR');
    const atCommand = await heap();
    for (const h of ['#/independent-verification?view=trust', '#/reports', '#/audit', '#/audit/AUD-SEG-ALPHA-01', '#/system-health']) {
      await p.goto(`/${h}`);
      await expect(p.locator('[data-state="loading"]')).toHaveCount(0);
    }
    const afterA04 = await heap();
    out.browserMemoryKiB = { jsHeapUsedAtCommandKiB: atCommand, jsHeapUsedAfterA04SectionsKiB: afterA04, method: 'CDP Performance.getMetrics JSHeapUsedSize after HeapProfiler.collectGarbage; single run, auditor role' };
    await p.close();
  }

  // 4. Initial load (A03 comparison).
  const initial: { fcp: number; ready: number }[] = [];
  for (let i = 0; i < RUNS; i++) {
    const q = await browser.newPage({ viewport: { width: 1440, height: 900 } });
    const t0 = Date.now();
    await q.goto('/#/command');
    await q.locator('[data-assessment]').first().waitFor();
    const ready = Date.now() - t0;
    const fcp = await q.evaluate(() => performance.getEntriesByName('first-contentful-paint')[0]?.startTime ?? -1);
    initial.push({ fcp, ready });
    await q.close();
  }
  const a03Path = resolve(process.cwd(), '../../docs/cloud/package-a/a03/A03_PERFORMANCE_RAW.json');
  const a03 = existsSync(a03Path) ? (JSON.parse(readFileSync(a03Path, 'utf8')) as { a02Comparison?: { a03Measured?: unknown } }) : null;
  out.a03Comparison = {
    a03Recorded: a03?.a02Comparison?.a03Measured ?? 'A03_PERFORMANCE_RAW.json not found',
    a04Measured: { medianFirstContentfulPaintMs: Math.round(median(initial.map((x) => x.fcp))), medianGotoToCommandReadyMs: median(initial.map((x) => x.ready)), samples: initial },
    note: 'A03 values were recorded in the A03 run on the same host class; same-host reproduction only.',
  };

  const dist = resolve(process.cwd(), 'dist/assets');
  out.bundle = Object.fromEntries(readdirSync(dist).filter((f) => f.endsWith('.js') || f.endsWith('.css')).map((f) => [f.replace(/-[A-Za-z0-9_-]{8}\./, '.'), statSync(resolve(dist, f)).size]));

  const dir = resolve(process.cwd(), '../../docs/cloud/package-a/a04');
  mkdirSync(dir, { recursive: true });
  writeFileSync(resolve(dir, 'A04_PERFORMANCE_RAW.json'), JSON.stringify(out, null, 2) + '\n');
});
