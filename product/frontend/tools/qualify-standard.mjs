#!/usr/bin/env node
// F03.01 standard-toolchain qualification runner (for a workstation with authorized, authenticated npm access).
//
// It runs the STANDARD commands only — no session substitute — and records each command, its exit code and the
// tail of its output in standard-qualification.json. It never edits package.json or package-lock.json, never
// bypasses a network or sandbox restriction and stops after `npm ci` fails (later steps would not be standard).
//
//   node tools/qualify-standard.mjs [--out <dir>] [--live]      (from product/frontend)
//
// --live also runs the live/MEC05 browser suite; it needs the isolated laboratory with the labelled TEST DOUBLE
// (product/scripts/lab-up.sh fresh --double on the MEC05 tree). The suite refuses a genuine upstream by itself.
// Cross-platform (Windows/Linux/macOS): uses `npm`/`npx` through the shell of the platform.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')), '..');
const args = process.argv.slice(2);
const OUT = path.resolve(args.includes('--out') ? args[args.indexOf('--out') + 1] : path.join(ROOT, 'test-results', 'standard'));
const LIVE = args.includes('--live');
fs.mkdirSync(OUT, { recursive: true });

const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
const hasEslint = ['eslint.config.js', 'eslint.config.mjs', 'eslint.config.ts', '.eslintrc.json', '.eslintrc.cjs'].some((f) => fs.existsSync(path.join(ROOT, f)))
  && !!(pkg.devDependencies?.eslint || pkg.dependencies?.eslint);

const steps = [
  { id: 'npm_ci', cmd: 'npm ci', stopOnFail: true },
  { id: 'typecheck_full', cmd: 'npm run typecheck' },
  { id: 'vite_build', cmd: 'npm run build' },
  hasEslint ? { id: 'eslint', cmd: 'npx --no-install eslint .' } : { id: 'eslint', skip: 'NOT_CONFIGURED: package.json declares no eslint dependency and no ESLint config exists. Adding it changes package-lock.json and needs an authorized lock regeneration (BR-F0301-T1).' },
  { id: 'vitest', cmd: 'npm test -- --reporter=default --reporter=json --outputFile=' + JSON.stringify(path.join(OUT, 'vitest.json')) },
  { id: 'playwright_install_check', cmd: 'npx --no-install playwright --version' },
  { id: 'playwright_reference_incl_axe', cmd: 'npx --no-install playwright test --trace off --reporter=list,json', env: { PLAYWRIGHT_JSON_OUTPUT_NAME: path.join(OUT, 'playwright-reference.json') } },
  LIVE ? { id: 'playwright_live_and_mec05', cmd: 'npx --no-install playwright test -c playwright.live.config.ts --reporter=list,json', env: { PLAYWRIGHT_JSON_OUTPUT_NAME: path.join(OUT, 'playwright-live.json') } }
    : { id: 'playwright_live_and_mec05', skip: 'not requested (--live); needs the isolated MEC05 laboratory with the TEST DOUBLE' },
  { id: 'npm_audit', cmd: 'npm audit --omit=optional --json', capture: path.join(OUT, 'npm-audit.json') },
];

const results = [];
let stopped = null;
for (const s of steps) {
  if (stopped) { results.push({ id: s.id, status: 'NOT_RUN', reason: `stopped after ${stopped} failed` }); continue; }
  if (s.skip) { results.push({ id: s.id, status: 'NOT_RUN', reason: s.skip }); continue; }
  const t0 = Date.now();
  const r = spawnSync(s.cmd, { cwd: ROOT, shell: true, encoding: 'utf8', env: { ...process.env, ...(s.env ?? {}) }, maxBuffer: 256 * 1024 * 1024 });
  const out = `${r.stdout ?? ''}${r.stderr ?? ''}`;
  if (s.capture) fs.writeFileSync(s.capture, r.stdout ?? '');
  fs.writeFileSync(path.join(OUT, `${s.id}.log`), `$ ${s.cmd}\n${out}\nEXIT=${r.status}\n`);
  results.push({ id: s.id, command: s.cmd, exit: r.status, status: r.status === 0 ? 'PASS' : 'FAIL', seconds: Math.round((Date.now() - t0) / 100) / 10, tail: out.split(/\r?\n/).slice(-15) });
  if (r.status !== 0 && s.stopOnFail) stopped = s.id;
}

const record = {
  record: 'F0301_STANDARD_QUALIFICATION', generated: new Date().toISOString(),
  host: { platform: `${os.platform()} ${os.release()}`, cpus: os.cpus().length, node: process.version },
  npm_registry: spawnSync('npm config get registry', { shell: true, encoding: 'utf8' }).stdout.trim(),
  note: 'Standard toolchain only. Session-substitute results (tools/session) are NOT part of this record.',
  results,
};
fs.writeFileSync(path.join(OUT, 'standard-qualification.json'), JSON.stringify(record, null, 2));
console.log(JSON.stringify(results.map(({ id, status, exit }) => ({ id, status, exit })), null, 1));
process.exit(results.some((r) => r.status === 'FAIL') ? 1 : 0);
