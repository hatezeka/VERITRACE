#!/usr/bin/env node
// F03: proves the LIVE bundle cannot load fixture data. Walks dist/meta.json (esbuild metafile) from
// assets/live.js through every static and dynamic import and lists every source module reachable.
// Exit 1 if any module under src/data/adapters/synthetic, src/test, *fixture* or *Fixtures* is reachable.
import fs from 'node:fs';
const meta = JSON.parse(fs.readFileSync(new URL('../../dist/meta.json', import.meta.url)));
const outs = meta.outputs;
const key = (k) => Object.keys(outs).find((o) => o.endsWith(k));
const seen = new Set(); const inputs = new Set(); const stack = [key('assets/live.js')];
while (stack.length) {
  const o = stack.pop(); if (!o || seen.has(o)) continue; seen.add(o);
  for (const i of Object.keys(outs[o].inputs)) inputs.add(i);
  for (const imp of outs[o].imports) stack.push(Object.keys(outs).find((x) => x.endsWith(imp.path.replace(/^.*?assets\//, 'assets/'))) ?? imp.path);
}
const bad = [...inputs].filter((i) => /src\/data\/adapters\/synthetic|src\/test\/|fixture/i.test(i));
const srcInputs = [...inputs].filter((i) => i.startsWith('src/'));
const bytes = [...seen].reduce((s, o) => s + (outs[o]?.bytes ?? 0), 0);
console.log(JSON.stringify({ live_outputs_reachable: seen.size, live_reachable_bytes: bytes, src_modules: srcInputs.length, forbidden: bad }, null, 1));
process.exit(bad.length ? 1 : 0);
