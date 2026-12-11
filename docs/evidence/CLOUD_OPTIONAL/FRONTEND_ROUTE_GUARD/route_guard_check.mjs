// Replicates the route checks of product/frontend/src/live/domain/inventory.test.ts
// ("route table matches the core API ...") without vitest: same regexes, same filters.
import fs from 'node:fs';
import path from 'node:path';
const fe = process.argv[2];                       // product/frontend
const src = path.join(fe, '..', 'src');
const read = (p) => fs.readFileSync(p, 'utf8');
const ep = read(path.join(fe, 'src/live/api/endpoints.ts'));
const block = ep.slice(ep.indexOf('export const ROUTES = ['), ep.indexOf('] as const;'));
const ROUTES = [...block.matchAll(/\{ key: '([^']+)', method: '(\w+)', path: '([^']+)', operation: (null|'[^']+') \}/g)]
  .map((m) => ({ key: m[1], method: m[2], path: m[3], operation: m[4] === 'null' ? null : m[4].slice(1, -1) }));
const RS = Object.fromEntries([...ep.match(/ROUTE_SOURCES = \{([^}]*)\}/)[1].matchAll(/'([^']+)': (\d+)/g)].map((m) => [m[1], +m[2]]));
const parse = (s) => { const o = new Set(); for (const m of s.matchAll(/Route\("(\/api\/v1[^"]+)",\s*\w+(?:,\s*methods=\["(\w+)"\])?\)/g)) o.add(`${m[2] ?? 'GET'} ${m[1]}`); return o; };
const api = read(path.join(src, 'veritrace/api.py'));
const forensics = read(path.join(src, 'veritrace/api_forensics.py'));
const soc = read(path.join(src, 'veritrace/api_soc.py'));
const cti = read(path.join(src, 'veritrace/api_cti.py'));
const bcbcti = read(path.join(src, 'veritrace/api_bcbcti.py'));
const mec04 = parse(api), mec05 = parse(forensics);
const connectedSoc = [...parse(soc)].filter((r) => (r.includes('/incidents') && r !== 'POST /api/v1/incidents') || /\/soc\/(?:events|alerts)(?:$|\/)/.test(r));
const connectedCti = [...parse(cti)].filter((r) => (r.includes('/cti/matches') || r.includes('/cti/objects/{key}') || r.includes('/audience-grants')) && !r.endsWith('/correlations'));
const connectedBcbcti = parse(bcbcti);
const backend = new Set([...mec04, ...mec05, ...connectedSoc, ...connectedCti, ...connectedBcbcti]);
const feSet = new Set(ROUTES.map((r) => `${r.method} /api/v1${r.path}`));
const fails = [];
const eq = (name, a, b) => { if (a !== b) fails.push(`${name}: expected ${b}, got ${a}`); };
eq('api.py count', mec04.size, RS['api.py']); eq('api_forensics.py count', mec05.size, RS['api_forensics.py']);
eq('api_soc.py count', connectedSoc.length, RS['api_soc.py']); eq('api_cti.py count', connectedCti.length, RS['api_cti.py']);
eq('api_bcbcti.py count', connectedBcbcti.size, RS['api_bcbcti.py']);
eq('total routes', ROUTES.length, mec04.size + mec05.size + connectedSoc.length + connectedCti.length + connectedBcbcti.size);
for (const r of ROUTES) if (!backend.has(`${r.method} /api/v1${r.path}`)) fails.push(`frontend route not in backend: ${r.key}`);
for (const b of backend) if (!feSet.has(b)) fails.push(`backend route not bound: ${b}`);
const testSrc = read(path.join(fe, 'src/live/domain/inventory.test.ts'));
const perm = testSrc.match(/const ctiPermissions = \[([^\]]*)\]/)[1].match(/'([^']+)'/g).map((x) => x.slice(1, -1));
const alerts = read(path.join(src, 'veritrace_soc/alerts.py'));
const sources = [api, forensics, soc, alerts, cti, bcbcti, ...perm.map((n) => read(path.join(src, 'veritrace', n)))];
for (const r of ROUTES.filter((x) => x.operation)) if (!sources.some((s) => s.includes(`"${r.operation}"`))) fails.push(`operation not checked in backend: ${r.key} ${r.operation}`);
const keys = new Set(ROUTES.map((r) => r.key)); if (keys.size !== ROUTES.length) fails.push('duplicate route key');
const idx = ROUTES.findIndex((r) => r.key === 'forensic.create'); eq('MEC05 block starts after api.py block', idx, RS['api.py']);
console.log(JSON.stringify({ routes: ROUTES.length, routeSources: RS, backendRoutes: backend.size, failures: fails }, null, 1));
process.exit(fails.length ? 1 : 0);
