import { expect, test } from '@playwright/test';
import { writeFileSync, mkdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { open } from './helpers';

// Bounded synthetic workload measurements (desktop project only, opt-in with MEASURE_PERF=1).
// All "time to ready" values include the synthetic adapter's fixed 250 ms simulated latency.
test.skip(!process.env.MEASURE_PERF, 'Set MEASURE_PERF=1 to run measurements');

const RUNS = 5;
const median = (xs: number[]) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)]!;

test('collect performance measurements', async ({ page, browser }) => {
  test.setTimeout(180_000);
  const out: Record<string, unknown> = { conditions: { browser: `chromium ${browser.version()}`, viewport: '1440x900', server: 'vite preview (production build, localhost)', runs: RUNS, simulatedAdapterLatencyMs: 250, cpuThrottling: 'none', network: 'loopback, no throttling' } };

  // 1. Initial load → Command ready (cold page per run).
  const initial: { fcp: number; dcl: number; ready: number }[] = [];
  for (let i = 0; i < RUNS; i++) {
    const p = await browser.newPage({ viewport: { width: 1440, height: 900 } });
    const t0 = Date.now();
    await p.goto('/#/command');
    await p.locator('[data-assessment]').first().waitFor();
    const ready = Date.now() - t0;
    const nav = await p.evaluate(() => {
      const n = performance.getEntriesByType('navigation')[0] as PerformanceNavigationTiming;
      const fcp = performance.getEntriesByName('first-contentful-paint')[0];
      return { dcl: n.domContentLoadedEventEnd, fcp: fcp ? fcp.startTime : -1 };
    });
    initial.push({ ...nav, ready });
    await p.close();
  }
  out.initialRender = {
    medianFirstContentfulPaintMs: Math.round(median(initial.map((r) => r.fcp))),
    medianDomContentLoadedMs: Math.round(median(initial.map((r) => r.dcl))),
    medianGotoToCommandReadyMs: median(initial.map((r) => r.ready)),
    samples: initial,
  };

  // 2. Navigation latency: sidebar click → heading + data rendered.
  await open(page, '#/command', 'ACT-ORG-ADMIN');
  const navLat: Record<string, number[]> = { assets: [], organizations: [], 'users-and-roles': [], registry: [] };
  for (let i = 0; i < RUNS; i++) {
    for (const slug of Object.keys(navLat)) {
      await page.goto('/#/command');
      await expect(page.locator('[data-state="loading"]')).toHaveCount(0);
      const ms = await page.evaluate(async (s) => {
        const t = performance.now();
        (document.querySelector(`nav a[href="#/${s}"]`) as HTMLAnchorElement).click();
        await new Promise<void>((res) => {
          const check = () => {
            const h1 = document.querySelector('h1')?.textContent ?? '';
            const loading = document.querySelector('[data-state="loading"]');
            if (!loading && h1 && h1 !== 'Command') res();
            else requestAnimationFrame(check);
          };
          requestAnimationFrame(check);
        });
        return performance.now() - t;
      }, slug);
      navLat[slug]!.push(ms);
    }
  }
  out.navigationLatency = Object.fromEntries(Object.entries(navLat).map(([k, v]) => [k, { medianMs: Math.round(median(v)), samples: v.map(Math.round) }]));

  // 3. Table rendering: full permission matrix (67 capabilities × 14 actors = 938 cells).
  await page.goto('/#/users-and-roles?tab=matrix');
  await expect(page.getByTestId('permission-matrix')).toBeVisible();
  const matrix: number[] = [];
  for (let i = 0; i < RUNS; i++) {
    matrix.push(
      await page.evaluate(async () => {
        const sel = document.querySelector('select') as HTMLSelectElement | null;
        const modSel = Array.from(document.querySelectorAll('label')).find((l) => l.textContent?.trim() === 'Module');
        const select = document.getElementById(modSel!.htmlFor) as HTMLSelectElement;
        void sel;
        const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value')!.set!;
        setter.call(select, 'M01');
        select.dispatchEvent(new Event('change', { bubbles: true }));
        await new Promise((r) => requestAnimationFrame(() => r(null)));
        const t = performance.now();
        setter.call(select, '');
        select.dispatchEvent(new Event('change', { bubbles: true }));
        await new Promise<void>((res) => {
          const check = () => (document.querySelectorAll('[data-cell]').length === 938 ? res() : requestAnimationFrame(check));
          check();
        });
        await new Promise((r) => requestAnimationFrame(() => r(null)));
        return performance.now() - t;
      }),
    );
  }
  out.tableRendering = { workload: 'Permission matrix, all modules: 67 rows × 14 actor columns = 938 cells', medianMs: Math.round(median(matrix)), samples: matrix.map(Math.round) };

  // Asset table page (25 rows) from filter change to rendered rows (includes 250 ms simulated latency).
  await page.goto('/#/assets');
  await expect(page.locator('[data-state="loading"]')).toHaveCount(0);
  const assetT: number[] = [];
  for (let i = 0; i < RUNS; i++) {
    const t = Date.now();
    await page.getByLabel('Class').selectOption(i % 2 ? 'SERVER' : 'ENDPOINT');
    await expect(page.locator('[data-state="loading"]')).toHaveCount(0);
    await page.getByRole('table', { name: /Synthetic assets/ }).waitFor();
    assetT.push(Date.now() - t);
  }
  out.assetTableFilter = { workload: 'Asset inventory filter change, ≤25 rows per page of 175 synthetic assets in scope', medianMsIncludingSimulatedLatency: median(assetT), samples: assetT };

  // 4. Chart rendering: table view → chart view toggle for the 3-series, 24-point trend chart.
  await page.addInitScript(() => sessionStorage.setItem('vt.actor', 'ACT-SOC-MANAGER'));
  await page.goto('/#/assets');
  await page.goto('/#/command');
  await page.reload();
  await page.locator('[data-assessment]').first().waitFor();
  const chart: number[] = [];
  for (let i = 0; i < RUNS; i++) {
    const btns = page.getByRole('button', { name: 'Show table' });
    await btns.nth(1).click();
    chart.push(
      await page.evaluate(async () => {
        const btn = Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('Show chart'))!;
        const t = performance.now();
        btn.click();
        await new Promise<void>((res) => {
          const check = () => (document.querySelectorAll('[data-testid="chart-canvas"] .recharts-line-curve').length >= 3 ? res() : requestAnimationFrame(check));
          requestAnimationFrame(check);
        });
        return performance.now() - t;
      }),
    );
  }
  out.chartRendering = { workload: 'Line chart, 3 series × 24 points (security event trends)', medianMs: Math.round(median(chart)), samples: chart.map(Math.round) };

  // 5. Memory after visiting all four A01 sections.
  const cdp = await page.context().newCDPSession(page);
  for (const s of ['command', 'assets', 'organizations', 'users-and-roles']) {
    await page.goto(`/#/${s}`);
    await expect(page.locator('[data-state="loading"]')).toHaveCount(0);
  }
  await cdp.send('HeapProfiler.collectGarbage');
  const { metrics } = await cdp.send('Performance.getMetrics').catch(async () => {
    await cdp.send('Performance.enable');
    return cdp.send('Performance.getMetrics');
  });
  await cdp.send('Performance.enable');
  const m = (await cdp.send('Performance.getMetrics')).metrics;
  const get = (n: string) => (m.find((x) => x.name === n) ?? metrics.find((x) => x.name === n))?.value ?? -1;
  out.memory = { jsHeapUsedMiB: +(get('JSHeapUsedSize') / 1048576).toFixed(2), jsHeapTotalMiB: +(get('JSHeapTotalSize') / 1048576).toFixed(2), domNodes: get('Nodes'), afterVisiting: 'Command, Assets, Organizations, Users and Roles (after forced GC)' };

  const dir = resolve(process.cwd(), '../../docs/cloud/package-a/a01');
  mkdirSync(dir, { recursive: true });
  writeFileSync(resolve(dir, 'A01_PERFORMANCE_RAW.json'), JSON.stringify(out, null, 2) + '\n');
  console.log(JSON.stringify(out, null, 2));
});
