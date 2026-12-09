#!/usr/bin/env node
/**
 * F03 preview server (session substitute for `vite preview` + `server.proxy`). Dependency-free.
 *
 *   node tools/preview-server.mjs [--port 4173] [--dist dist] [--api http://127.0.0.1:8780] [--root fixture|live]
 *
 * - Serves dist/ with the SAME security headers the product API sets (strict CSP, no inline script or
 *   style, frame-ancestors 'none', nosniff, no-referrer), so CSP violations surface during browser tests.
 * - Proxies /api/* and /health/* to the product API on loopback, rewriting Host to the API's loopback
 *   address (the product rejects non-loopback Host headers as a DNS-rebinding defence).
 * - Never proxies to any other host. --api must be a loopback http URL.
 * - --root fixture makes "/" serve fixture.html (used only for the A01–A04 regression suite).
 */
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const argv = process.argv.slice(2);
const opt = (k, d) => (argv.includes(k) ? argv[argv.indexOf(k) + 1] : d);
const PORT = Number(opt('--port', '4173'));
const DIST = path.resolve(opt('--dist', fileURLToPath(new URL('../dist', import.meta.url))));
const API = new URL(opt('--api', 'http://127.0.0.1:8780'));
const ROOT_ENTRY = opt('--root', 'live') === 'fixture' ? 'fixture.html' : 'index.html';
if (API.protocol !== 'http:' || !['127.0.0.1', 'localhost', '[::1]'].includes(API.hostname)) {
  console.error('refusing non-loopback --api'); process.exit(64);
}

const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json', '.svg': 'image/svg+xml', '.png': 'image/png' };
const SECURITY = {
  'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'",
};

function proxy(req, res) {
  const headers = { ...req.headers, host: API.host };
  delete headers['x-forwarded-for'];
  const up = http.request({ hostname: API.hostname, port: API.port || 80, method: req.method, path: req.url, headers }, (r) => {
    res.writeHead(r.statusCode ?? 502, r.headers);
    r.pipe(res);
  });
  up.on('error', () => {
    if (!res.headersSent) res.writeHead(502, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify({ error: { code: 'UPSTREAM_UNAVAILABLE', message: 'The product API is not reachable from the preview server.' } }));
  });
  req.pipe(up);
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url ?? '/', 'http://local');
  if (url.pathname.startsWith('/api/') || url.pathname.startsWith('/health/')) return proxy(req, res);
  if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405, SECURITY); return res.end(); }
  let rel = decodeURIComponent(url.pathname);
  if (rel === '/' || rel === '') rel = '/' + ROOT_ENTRY;
  const file = path.resolve(DIST, '.' + rel);
  if (!file.startsWith(DIST + path.sep) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) {
    res.writeHead(404, { ...SECURITY, 'Content-Type': 'text/plain' });
    return res.end('not found');
  }
  const ext = path.extname(file);
  res.writeHead(200, { ...SECURITY, 'Content-Type': TYPES[ext] ?? 'application/octet-stream', 'Cache-Control': ext === '.html' ? 'no-store' : 'public, max-age=60' });
  if (req.method === 'HEAD') return res.end();
  fs.createReadStream(file).pipe(res);
});
server.listen(PORT, '127.0.0.1', () => console.log(`F03 preview on http://127.0.0.1:${PORT}/ (root=${ROOT_ENTRY}, api=${API.origin})`));
