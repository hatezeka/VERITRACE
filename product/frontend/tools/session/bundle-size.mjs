#!/usr/bin/env node
// F03: initial and total reachable JS (raw and gzip -9) per entry, from dist/meta.json. Writes JSON to stdout.
import fs from 'node:fs';
import zlib from 'node:zlib';
const D = new URL('../../dist/', import.meta.url);
const meta = JSON.parse(fs.readFileSync(new URL('meta.json', D)));
const outs = meta.outputs;
const key = (p) => Object.keys(outs).find((o) => o.endsWith(p.replace(/^.*?assets\//, 'assets/')));
function walk(entry, dyn) { const s = new Set(); const st = [key(entry)]; while (st.length) { const o = st.pop(); if (!o || s.has(o)) continue; s.add(o); for (const i of outs[o].imports) if (dyn || i.kind !== 'dynamic-import') st.push(key(i.path)); } return [...s]; }
const size = (files) => files.reduce((a, f) => { const b = fs.readFileSync(f); a.raw_bytes += b.length; a.gzip_bytes += zlib.gzipSync(b, { level: 9 }).length; a.files++; return a; }, { raw_bytes: 0, gzip_bytes: 0, files: 0 });
const r = { toolchain: JSON.parse(fs.readFileSync(new URL('build-manifest.json', D))).toolchain, css: size([new URL('assets/app.css', D).pathname]) };
for (const e of ['live', 'fixture']) { const i = walk(`assets/${e}.js`, false); const a = walk(`assets/${e}.js`, true); r[e] = { initial_js: size(i), all_reachable_js: size(a), lazy_chunks: a.length - i.length }; }
r.note = 'Session esbuild build (minified, ESM, code-split). The canonical Vite build was not executed; its sizes will differ.';
process.stdout.write(JSON.stringify(r, null, 2));
