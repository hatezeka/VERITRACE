import { expect, test } from '@playwright/test';
import { writeFileSync, mkdirSync, readdirSync, statSync, readFileSync, existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { open } from './helpers';

// A03 section performance (desktop only, opt-in with MEASURE_PERF=1). Writes only to a03.
// Mock-mode measurements on this host; they are not production predictions.
test.skip(!process.env.MEASURE_PERF, 'Set MEASURE_PERF=1 to run measurements');

const RUNS = 5;
const median = (xs: number[]) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)]!;

test('collect A03 performance measurements', async ({ page, browser }) => {
  test.setTimeout(600_000);
  const out: Record<string, unknown> = {
    conditions: {
      browser: `chromium ${browser.version()}`, viewport: '1440x900', server: 'vite preview (production build, localhost)', runs: RUNS,
      simulatedAdapterLatencyMs: 250, cpuThrottling: 'none', network: 'loopback, no throttling', fixtureSet: 'A03-FIX-v1',
      notes: 'All values include the synthetic adapter latency of 250 ms per projection. Mock mode only; not extrapolable to production.',
    },
  };

  // 1. Sidebar navigation: click → heading + no loading state (includes lazy chunk load on first visit in a fresh page).
  const navLat: Record<string, { cold: number[]; warm: number[] }> = {};
  for (const [slug, actor] of [['soc', 'ACT-ANALYST'], ['threat-intelligence', 'ACT-CTI'], ['artificial-intelligence', 'ACT-ANALYST'], ['registry', 'ACT-CUSTODIAN']] as const) {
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

  // 2. Detail render: list row link → detail ready.
  const detail: Record<string, number[]> = { 'SOC alert list → ALR-SYN-7001': [], 'CTI list → CTI-SYN-0101': [], 'AI NLP job (span highlighter)': [], 'Registry batch → Merkle recompute done': [] };
  for (let i = 0; i < RUNS; i++) {
    let p = await page.context().newPage();
    await open(p, '#/soc', 'ACT-ANALYST');
    let t = Date.now();
    await p.locator('[data-alert-link="ALR-SYN-7001"]').click();
    await p.getByTestId('trust-vector').waitFor();
    detail['SOC alert list → ALR-SYN-7001']!.push(Date.now() - t);
    await p.close();

    p = await page.context().newPage();
    await open(p, '#/threat-intelligence', 'ACT-CTI');
    t = Date.now();
    await p.locator('[data-cti-link="CTI-SYN-0101"]').first().click();
    await p.getByTestId('quality-vector').waitFor();
    detail['CTI list → CTI-SYN-0101']!.push(Date.now() - t);
    await p.close();

    p = await page.context().newPage();
    await open(p, '#/command', 'ACT-CTI');
    t = Date.now();
    await p.goto('/#/artificial-intelligence/JOB-SYN-NLP-0001');
    await p.getByTestId('span-text').waitFor();
    detail['AI NLP job (span highlighter)']!.push(Date.now() - t);
    await p.close();

    p = await page.context().newPage();
    await open(p, '#/command', 'ACT-CUSTODIAN');
    t = Date.now();
    await p.goto('/#/registry/BAT-SYN-0001?view=batches');
    await expect(p.getByTestId('merkle-recompute')).toHaveAttribute('data-recompute', 'MATCH');
    detail['Registry batch → Merkle recompute done']!.push(Date.now() - t);
    await p.close();
  }
  out.detailRenderMs = Object.fromEntries(Object.entries(detail).map(([k, v]) => [k, { medianMs: median(v), samples: v }]));

  // 3. In-page Merkle recomputation cost (WebCrypto), isolated from adapter latency.
  const p = await page.context().newPage();
  await open(p, '#/command', 'ACT-CUSTODIAN');
  out.merkleWebCryptoMs = await p.evaluate(async () => {
    const res: Record<string, number> = {};
    for (const n of [5, 64, 1024]) {
      const leaves = Array.from({ length: n }, (_, i) => new Uint8Array(32).fill(i % 256));
      const h = async (...parts: Uint8Array[]) => new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array(parts.flatMap((x) => [...x]))));
      const mth = async (d: Uint8Array[]): Promise<Uint8Array> => {
        if (d.length === 1) return h(new Uint8Array([0]), d[0]!);
        let k = 1; while (k * 2 < d.length) k *= 2;
        return h(new Uint8Array([1]), await mth(d.slice(0, k)), await mth(d.slice(k)));
      };
      const t = performance.now();
      await mth(leaves);
      res[`leaves_${n}`] = Math.round((performance.now() - t) * 10) / 10;
    }
    return { ...res, note: 'Inline RFC 9162 MTH with the same construction as src/domain/merkle.ts; single run per size.' };
  });
  await p.close();

  // 4. Initial load (A02 comparison).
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
  const a02Path = resolve(process.cwd(), '../../docs/cloud/package-a/a02/A02_PERFORMANCE_RAW.json');
  const a02 = existsSync(a02Path) ? (JSON.parse(readFileSync(a02Path, 'utf8')) as { a01Comparison?: { a02Measured?: unknown } }) : null;
  out.a02Comparison = {
    a02Recorded: a02?.a01Comparison?.a02Measured ?? 'A02_PERFORMANCE_RAW.json not found',
    a03Measured: { medianFirstContentfulPaintMs: Math.round(median(initial.map((x) => x.fcp))), medianGotoToCommandReadyMs: median(initial.map((x) => x.ready)), samples: initial },
    note: 'A02 values were recorded in the A02 run on the same host class; same-host reproduction only.',
  };

  const dist = resolve(process.cwd(), 'dist/assets');
  out.bundle = Object.fromEntries(readdirSync(dist).filter((f) => f.endsWith('.js') || f.endsWith('.css')).map((f) => [f.replace(/-[A-Za-z0-9_-]{8}\./, '.'), statSync(resolve(dist, f)).size]));

  const dir = resolve(process.cwd(), '../../docs/cloud/package-a/a03');
  mkdirSync(dir, { recursive: true });
  writeFileSync(resolve(dir, 'A03_PERFORMANCE_RAW.json'), JSON.stringify(out, null, 2) + '\n');
});
