#!/usr/bin/env node
/**
 * F03 SESSION BUILD (substitution DEV-F03-1; canonical build is `npm run build` with Vite 8).
 *
 *   node tools/session/build.mjs [--outdir dist] [--no-minify]
 *
 * Produces two strictly separated applications from the same canonical source:
 *   dist/index.html    LIVE product console      entry src/live/main.tsx  (product API only, no fixtures)
 *   dist/fixture.html  CONTROLLED_FIXTURE console entry src/main.tsx      (A01–A04 synthetic prototype)
 *
 * CSS: Tailwind 4.3.3 core `compile()` over src/styles.css; candidates are every whitespace/quote
 * delimited token in src/ (a superset; Tailwind discards non-utilities). JS: esbuild 0.28.2, ESM with
 * code splitting so the A03/A04 lazy routes stay separate chunks. No inline script or style is emitted,
 * so the output runs under the product CSP (script-src 'self'; style-src 'self').
 * Writes dist/build-manifest.json with every output file, its size and SHA-256.
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '../..');
const require = createRequire(path.join(ROOT, 'package.json'));
const esbuild = require('esbuild');
const args = process.argv.slice(2);
const OUT = path.resolve(ROOT, args.includes('--outdir') ? args[args.indexOf('--outdir') + 1] : 'dist');
const MINIFY = !args.includes('--no-minify');

function walk(dir, out = []) {
  for (const f of fs.readdirSync(dir)) {
    const p = path.join(dir, f);
    if (fs.statSync(p).isDirectory()) walk(p, out);
    else out.push(p);
  }
  return out;
}

async function buildCss() {
  const twDir = path.dirname(require.resolve('tailwindcss/package.json'));
  const tw = await import(path.join(twDir, 'dist/lib.mjs'));
  const input = fs.readFileSync(path.join(ROOT, 'src/styles.css'), 'utf8');
  const compiler = await tw.compile(input, {
    base: path.join(ROOT, 'src'),
    async loadStylesheet(id, base) {
      const file = id === 'tailwindcss' ? path.join(twDir, 'index.css')
        : id.startsWith('tailwindcss/') ? path.join(twDir, id.slice('tailwindcss/'.length))
        : path.resolve(base, id);
      return { path: file, base: path.dirname(file), content: fs.readFileSync(file, 'utf8') };
    },
    async loadModule() { throw new Error('Tailwind JS plugins/configs are not used by VERITRACE'); },
  });
  const candidates = new Set();
  for (const f of walk(path.join(ROOT, 'src'))) {
    if (!/\.(tsx?|html)$/.test(f)) continue;
    for (const tok of fs.readFileSync(f, 'utf8').split(/[\s"'`{}\\]+/)) {
      const t = tok.replace(/^[(,;:]+|[),;.]+$/g, '');
      if (t && t.length < 120) candidates.add(t);
    }
  }
  for (const f of ['index.html']) for (const tok of fs.readFileSync(path.join(ROOT, f), 'utf8').split(/[\s"'`]+/)) candidates.add(tok);
  return compiler.build([...candidates]);
}

const ignoreCss = {
  name: 'ignore-css-imports',
  setup(b) {
    b.onResolve({ filter: /\.css$/ }, (a) => ({ path: a.path, namespace: 'f03-css' }));
    b.onLoad({ filter: /.*/, namespace: 'f03-css' }, () => ({ contents: '', loader: 'js' }));
  },
};

function html({ title, script, banner }) {
  return `<!doctype html>
<html lang="en" class="dark">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <meta name="robots" content="noindex, nofollow" />
    <meta name="referrer" content="no-referrer" />
    <title>${title}</title>
    <link rel="icon" href="data:," />
    <meta name="veritrace-csp" id="__________cytoscape_stylesheet" content="cytoscape-container-css-in-stylesheet" />
    <link rel="stylesheet" href="/assets/app.css" />
    <script type="module" src="/assets/${script}"></script>
  </head>
  <body class="bg-surface-0 text-ink-1">
    <!-- ${banner} -->
    <div id="root"></div>
    <noscript>VERITRACE requires JavaScript.</noscript>
  </body>
</html>
`;
}

async function main() {
  const t0 = performance.now();
  fs.rmSync(OUT, { recursive: true, force: true });
  fs.mkdirSync(path.join(OUT, 'assets'), { recursive: true });
  const css = await buildCss();
  const cssOut = MINIFY ? (await esbuild.transform(css, { loader: 'css', minify: true })).code : css;
  fs.writeFileSync(path.join(OUT, 'assets/app.css'), cssOut);
  const result = await esbuild.build({
    absWorkingDir: ROOT,
    entryPoints: { live: 'src/live/main.tsx', fixture: 'src/main.tsx' },
    bundle: true, splitting: true, format: 'esm', outdir: path.join(OUT, 'assets'),
    entryNames: '[name]', chunkNames: 'chunks/[name]-[hash]', target: 'es2022', jsx: 'automatic',
    minify: MINIFY, sourcemap: false, metafile: true, legalComments: 'none', logLevel: 'warning',
    define: { 'process.env.NODE_ENV': '"production"', 'import.meta.env.MODE': '"production"', 'import.meta.env.DEV': 'false', 'import.meta.env.PROD': 'true' },
    loader: { '.json': 'json' },
    plugins: [ignoreCss],
  });
  fs.writeFileSync(path.join(OUT, 'index.html'), html({ title: 'VERITRACE — Cyber Trust & Intelligence Platform', script: 'live.js', banner: 'LIVE product console: product API only, no fixture data.' }));
  fs.writeFileSync(path.join(OUT, 'fixture.html'), html({ title: 'VERITRACE — Controlled fixture reference (synthetic data)', script: 'fixture.js', banner: 'CONTROLLED_FIXTURE reference console (A01–A04 synthetic data).' }));
  const files = walk(OUT).filter((f) => !f.endsWith('build-manifest.json')).map((f) => {
    const b = fs.readFileSync(f);
    return { file: path.relative(OUT, f), bytes: b.length, sha256: crypto.createHash('sha256').update(b).digest('hex') };
  }).sort((a, b) => a.file.localeCompare(b.file));
  const manifest = {
    toolchain: 'F03 session build (DEV-F03-1): esbuild ' + esbuild.version + ', tailwindcss ' + require('tailwindcss/package.json').version + ', react ' + require('react/package.json').version,
    canonical_build: 'npm run build (vite 8.4.1) — NOT executed in this session',
    minified: MINIFY, elapsed_ms: Math.round(performance.now() - t0), warnings: result.warnings.length,
    total_bytes: files.reduce((s, f) => s + f.bytes, 0), files,
  };
  fs.writeFileSync(path.join(OUT, 'build-manifest.json'), JSON.stringify(manifest, null, 2));
  fs.writeFileSync(path.join(OUT, 'meta.json'), JSON.stringify(result.metafile));
  console.log(JSON.stringify({ out: OUT, files: files.length, total_bytes: manifest.total_bytes, elapsed_ms: manifest.elapsed_ms, warnings: result.warnings.length }));
}

main().catch((e) => { console.error(e?.errors ?? e); process.exit(1); });
