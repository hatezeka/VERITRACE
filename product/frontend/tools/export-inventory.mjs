#!/usr/bin/env node
// Exports the live DASH inventory and the route table (src/live/domain/inventory.ts, src/live/api/endpoints.ts)
// as JSON for the F03 engineering records, so records and UI share one source.
import { createRequire } from 'node:module';
import path from 'node:path';
const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const esbuild = createRequire(path.join(ROOT, 'package.json'))('esbuild');
const r = await esbuild.build({ stdin: { contents: "export { INVENTORY, integrationCounts } from './src/live/domain/inventory'; export { ROUTES } from './src/live/api/endpoints';", resolveDir: ROOT, loader: 'ts' }, bundle: true, write: false, format: 'esm', platform: 'node', logLevel: 'error' });
const mod = await import('data:text/javascript;base64,' + Buffer.from(r.outputFiles[0].text).toString('base64'));
process.stdout.write(JSON.stringify({ inventory: mod.INVENTORY, counts: mod.integrationCounts(), routes: mod.ROUTES }, null, 2));
