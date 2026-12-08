import { expect, test, type Page } from '@playwright/test';
import { writeFileSync, mkdirSync, readFileSync, existsSync, readdirSync, statSync } from 'node:fs';
import { resolve } from 'node:path';
import { open } from './helpers';

// A02 graph and section performance (desktop only, opt-in with MEASURE_PERF=1). Writes only to a02.
// Same host, same conditions as the A01 measurements; values are this machine's, not a guarantee.
test.skip(!process.env.MEASURE_PERF, 'Set MEASURE_PERF=1 to run measurements');

const RUNS = 5;
const SIZES = [25, 100, 500, 1000] as const;
const median = (xs: number[]) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)]!;
const p95 = (xs: number[]) => [...xs].sort((a, b) => a - b)[Math.min(xs.length - 1, Math.floor(xs.length * 0.95))]!;
const r1 = (x: number) => Math.round(x * 10) / 10;

async function heapMiB(page: Page) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('HeapProfiler.collectGarbage');
  await cdp.send('Performance.enable');
  const m = (await cdp.send('Performance.getMetrics')).metrics;
  const get = (n: string) => m.find((x) => x.name === n)?.value ?? -1;
  return { jsHeapUsedMiB: +(get('JSHeapUsedSize') / 1048576).toFixed(2), domNodes: get('Nodes') };
}

test('collect A02 performance measurements', async ({ page, browser }) => {
  test.setTimeout(600_000);
  await page.addInitScript(() => localStorage.setItem('vt.e2eProbe', '1'));
  const out: Record<string, unknown> = {
    conditions: {
      browser: `chromium ${browser.version()}`, viewport: '1440x900', server: 'vite preview (production build, localhost)', runs: RUNS,
      simulatedAdapterLatencyMs: 250, cpuThrottling: 'none', network: 'loopback, no throttling', fixtureSet: 'A02-FIX-v1 (seeded scale projections)',
      notes: 'renderMs = Cytoscape construction with preset positions through two animation frames; selection/filter = input to highlighted/filtered frame; pan/zoom = programmatic panBy+zoom per frame.',
    },
  };

  const graph: Record<string, unknown> = {};
  for (const n of SIZES) {
    const samples = { prepareMs: [] as number[], layoutMs: [] as number[], renderMs: [] as number[], selectMs: [] as number[], filterMs: [] as number[], frameMs: [] as number[] };
    let heap = { jsHeapUsedMiB: -1, domNodes: -1 };
    let edges = 0;
    for (let i = 0; i < RUNS; i++) {
      await open(page, `#/evidence-provenance?projection=scale:${n}`, 'ACT-FORENSIC');
      await expect(page.locator('[data-graph-status="ready"]')).toBeVisible({ timeout: 30_000 });
      await expect.poll(() => page.evaluate(() => !!window.__vtGraphProbe?.metrics())).toBe(true);
      const m = await page.evaluate(() => window.__vtGraphProbe!.metrics()!);
      edges = m.edges;
      const met = page.getByTestId('graph-metrics');
      samples.prepareMs.push(Number(await met.getAttribute('data-prepare-ms')));
      samples.layoutMs.push(Number(await met.getAttribute('data-layout-ms')));
      samples.renderMs.push(m.renderMs);
      // Selection: choose a node with descendants highlighted (mode=descendants) — end-to-end to highlighted frame.
      const target = await page.evaluate(() => Object.keys(window.__vtGraphProbe!.positions()).find((id) => /-E\d+$/.test(id))!);
      await page.getByLabel('Highlight').selectOption('descendants');
      await expect(page.getByTestId('graph-metrics')).toBeVisible();
      samples.selectMs.push(await page.evaluate(async (id) => {
        const before = window.__vtGraphProbe!.metrics()!.lastSelectMs;
        const t = performance.now();
        window.__vtGraphProbe!.select(id);
        await new Promise<void>((res) => { const c = () => (document.querySelector('[data-testid="node-detail"]')?.getAttribute('data-node') === id && window.__vtGraphProbe!.metrics()!.lastSelectMs !== before ? res() : requestAnimationFrame(c)); c(); });
        return performance.now() - t;
      }, target));
      // Filter: hide one node type (display only) — end-to-end to filtered frame.
      await page.getByText('Display filters').click();
      samples.filterMs.push(await page.evaluate(async () => {
        const before = window.__vtGraphProbe!.metrics()!.lastFilterMs;
        const box = Array.from(document.querySelectorAll('label')).find((l) => l.textContent?.trim() === 'Activity (transformation)')!.querySelector('input')!;
        const t = performance.now();
        box.click();
        await new Promise<void>((res) => { const c = () => (window.__vtGraphProbe!.metrics()!.lastFilterMs !== before ? res() : requestAnimationFrame(c)); c(); });
        return performance.now() - t;
      }));
      samples.frameMs.push(...(await page.evaluate(() => window.__vtGraphProbe!.panZoomFrames(30))));
      if (i === RUNS - 1) heap = await heapMiB(page);
    }
    graph[`nodes_${n}`] = {
      nodes: n, edges,
      validateBoundIndexMedianMs: r1(median(samples.prepareMs)), layoutMedianMs: r1(median(samples.layoutMs)), renderMedianMs: median(samples.renderMs),
      selectionHighlightMedianMs: r1(median(samples.selectMs)), filterMedianMs: r1(median(samples.filterMs)),
      panZoomFrameMedianMs: r1(median(samples.frameMs)), panZoomFrameP95Ms: r1(p95(samples.frameMs)),
      memoryAfterGc: heap, samples: Object.fromEntries(Object.entries(samples).map(([k, v]) => [k, k === 'frameMs' ? `${v.length} frames` : v.map(r1)])),
    };
  }
  out.graph = graph;

  // Render bound: 1,600 supplied nodes → 1,200 drawn.
  await open(page, '#/evidence-provenance?projection=scale:1600', 'ACT-FORENSIC');
  await expect(page.locator('[data-graph-status="ready"]')).toBeVisible({ timeout: 30_000 });
  const bound = await page.evaluate(() => window.__vtGraphProbe!.metrics()!);
  out.renderBound = { supplied: 1600, drawn: bound.nodes, renderMs: bound.renderMs, completenessLabel: await page.getByTestId('projection-status').getAttribute('data-completeness') };

  // Section time-to-ready (includes 250 ms simulated latency), and initial load compared with A01.
  const sections: Record<string, number[]> = { 'evidence-vault': [], 'chain-of-custody': [], 'incident-management': [] };
  for (let i = 0; i < RUNS; i++) {
    for (const [slug, actor] of [['evidence-vault', 'ACT-FORENSIC'], ['chain-of-custody', 'ACT-CUSTODIAN'], ['incident-management', 'ACT-SOC-MANAGER']] as const) {
      const p = await browser.newPage({ viewport: { width: 1440, height: 900 } });
      await p.addInitScript((a) => sessionStorage.setItem('vt.actor', a), actor);
      const t0 = Date.now();
      await p.goto(`/#/${slug}`);
      await p.locator('main table').first().waitFor();
      sections[slug]!.push(Date.now() - t0);
      await p.close();
    }
  }
  out.sectionGotoToReadyMs = Object.fromEntries(Object.entries(sections).map(([k, v]) => [k, { medianMs: median(v), samples: v }]));

  // Detail views, cold load (includes 250 ms simulated latency): evidence detail checks, custody timeline, incident detail.
  const details: Record<string, number[]> = { 'evidence-detail EV-SYN-000310 v2': [], 'custody-timeline EV-SYN-000310 v3': [], 'incident-detail INC-SYN-0007': [] };
  const detailCases = [
    ['evidence-detail EV-SYN-000310 v2', '/#/evidence-vault/EV-SYN-000310?v=2', 'ACT-FORENSIC', '[data-testid="check-dimensions"] [data-check]'],
    ['custody-timeline EV-SYN-000310 v3', '/#/chain-of-custody/EV-SYN-000310?v=3', 'ACT-CUSTODIAN', '[data-event]'],
    ['incident-detail INC-SYN-0007', '/#/incident-management/INC-SYN-0007', 'ACT-SOC-MANAGER', '[data-incident="INC-SYN-0007"] [role="tabpanel"] table'],
  ] as const;
  for (let i = 0; i < RUNS; i++) {
    for (const [name, url, actor, ready] of detailCases) {
      const p = await browser.newPage({ viewport: { width: 1440, height: 900 } });
      await p.addInitScript((a) => sessionStorage.setItem('vt.actor', a), actor);
      const t0 = Date.now();
      await p.goto(url);
      await p.locator(ready).first().waitFor();
      details[name]!.push(Date.now() - t0);
      await p.close();
    }
  }
  out.detailGotoToReadyMs = Object.fromEntries(Object.entries(details).map(([k, v]) => [k, { medianMs: median(v), samples: v }]));

  // In-app navigation latency (warm app): click a link → destination content rendered (includes 250 ms simulated latency).
  const nav: Record<string, number[]> = { 'vault → custody (sidebar)': [], 'incident list → incident detail (row link)': [] };
  for (let i = 0; i < RUNS; i++) {
    const p = await browser.newPage({ viewport: { width: 1440, height: 900 } });
    await p.addInitScript(() => sessionStorage.setItem('vt.actor', 'ACT-FORENSIC'));
    await p.goto('/#/evidence-vault');
    await p.locator('main table').first().waitFor();
    let t = Date.now();
    await p.getByRole('navigation').getByRole('link', { name: 'Chain of Custody' }).click();
    await p.waitForFunction(() => location.hash.startsWith('#/chain-of-custody') && !!document.querySelector('main table'));
    nav['vault → custody (sidebar)']!.push(Date.now() - t);
    await p.close();
    const q = await browser.newPage({ viewport: { width: 1440, height: 900 } });
    await q.addInitScript(() => sessionStorage.setItem('vt.actor', 'ACT-SOC-MANAGER'));
    await q.goto('/#/incident-management');
    await q.locator('[data-incident-link="INC-SYN-0007"]').waitFor();
    t = Date.now();
    await q.locator('[data-incident-link="INC-SYN-0007"]').click();
    await q.locator('[data-incident="INC-SYN-0007"] [role="tabpanel"] table').first().waitFor();
    nav['incident list → incident detail (row link)']!.push(Date.now() - t);
    await q.close();
  }
  out.inAppNavigationMs = Object.fromEntries(Object.entries(nav).map(([k, v]) => [k, { medianMs: median(v), samples: v }]));

  const initial: { fcp: number; ready: number }[] = [];
  for (let i = 0; i < RUNS; i++) {
    const p = await browser.newPage({ viewport: { width: 1440, height: 900 } });
    const t0 = Date.now();
    await p.goto('/#/command');
    await p.locator('[data-assessment]').first().waitFor();
    const ready = Date.now() - t0;
    const fcp = await p.evaluate(() => performance.getEntriesByName('first-contentful-paint')[0]?.startTime ?? -1);
    initial.push({ fcp, ready });
    await p.close();
  }
  const a01Path = resolve(process.cwd(), '../../docs/cloud/package-a/a01/A01_PERFORMANCE_RAW.json');
  const a01 = existsSync(a01Path) ? (JSON.parse(readFileSync(a01Path, 'utf8')) as { initialRender?: { medianFirstContentfulPaintMs: number; medianGotoToCommandReadyMs: number } }) : null;
  out.a01Comparison = {
    a01Recorded: a01?.initialRender ?? 'A01_PERFORMANCE_RAW.json not found',
    a02Measured: { medianFirstContentfulPaintMs: Math.round(median(initial.map((x) => x.fcp))), medianGotoToCommandReadyMs: median(initial.map((x) => x.ready)), samples: initial },
    note: 'A01 values were recorded in the A01 run on the same host class; same-host reproduction only.',
  };

  const dist = resolve(process.cwd(), 'dist/assets');
  out.bundle = Object.fromEntries(readdirSync(dist).filter((f) => f.endsWith('.js') || f.endsWith('.css')).map((f) => [f.replace(/-[A-Za-z0-9_-]{8}\./, '.'), statSync(resolve(dist, f)).size]));

  const dir = resolve(process.cwd(), '../../docs/cloud/package-a/a02');
  mkdirSync(dir, { recursive: true });
  writeFileSync(resolve(dir, 'A02_PERFORMANCE_RAW.json'), JSON.stringify(out, null, 2) + '\n');
});
