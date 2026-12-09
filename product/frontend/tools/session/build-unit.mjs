#!/usr/bin/env node
// F03 session adapter for DOM-free unit tests. Compiles each src/**/*.test.ts (not .tsx) with esbuild into
// test-results/unit-build/**.test.js (CommonJS), giving each file the __dirname and import.meta.url of its
// SOURCE location and inlining JSON imports (both are Vitest behaviours the Playwright loader lacks).
// 'vitest' resolves to tools/session/shims/vitest.mjs; playwright/test stays external (single registry).
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '../..');
const esbuild = createRequire(path.join(ROOT, 'package.json'))('esbuild');
const OUT = path.join(ROOT, 'test-results/unit-build');
const SKIP = new Set(process.argv.slice(2).filter((a) => a.startsWith('--skip=')).map((a) => a.slice(7)));
function walk(directory, files = []) {
  for (const name of fs.readdirSync(directory)) {
    const entry = path.join(directory, name);
    if (fs.statSync(entry).isDirectory()) walk(entry, files);
    else files.push(entry);
  }
  return files;
}
fs.rmSync(OUT, { recursive: true, force: true });
fs.mkdirSync(OUT, { recursive: true });
fs.writeFileSync(path.join(OUT, 'package.json'), '{"type":"commonjs"}\n');
const files = walk(path.join(ROOT, 'src')).filter((f) => f.endsWith('.test.ts'));
const vitestShim = path.join(ROOT, 'tools/session/shims/vitest.mjs');
const built = [];
for (const f of files) {
  const rel = path.relative(path.join(ROOT, 'src'), f);
  if (SKIP.has(rel)) continue;
  const outfile = path.join(OUT, rel.replace(/\.ts$/, '.js'));
  await esbuild.build({
    entryPoints: [f], outfile, bundle: true, platform: 'node', format: 'cjs', target: 'node22', logLevel: 'error',
    external: ['playwright', 'playwright/*', 'playwright-core'], alias: { vitest: vitestShim },
    define: { __dirname: JSON.stringify(path.dirname(f)), __filename: JSON.stringify(f), 'import.meta.url': JSON.stringify(pathToFileURL(f).href) },
    loader: { '.json': 'json' }, jsx: 'automatic', sourcemap: 'inline',
  });
  built.push(rel);
}
console.log(JSON.stringify({ compiled: built.length, files: built }));
