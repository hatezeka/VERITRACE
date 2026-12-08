// F03 SESSION ADAPTER: runs DOM-free Vitest-style unit tests on the Playwright 1.63 runner.
// Supported: describe/it/test/expect/beforeEach/afterEach/beforeAll/afterAll, it.each/test.each,
// vi.fn, vi.stubGlobal, vi.unstubAllGlobals. vi.resetModules and module mocking are NOT supported
// and throw, so tests that need them fail visibly instead of passing silently.
import { test as pwTest, expect as pwExpect } from 'playwright/test';

const describe = (name, fn) => pwTest.describe(name, fn);
describe.skip = (name, fn) => pwTest.describe.skip(name, fn);
describe.only = (name, fn) => pwTest.describe.only(name, fn);
describe.each = (rows) => (name, fn) => rows.forEach((r, i) => pwTest.describe(fmt(name, r, i), () => fn(...(Array.isArray(r) ? r : [r]))));

function fmt(name, row, i) {
  const args = Array.isArray(row) ? row : [row];
  let k = 0;
  let out = String(name).replace(/%[sdiojp#]/g, (m) => (m === '%#' ? String(i) : String(typeof args[k] === 'object' ? JSON.stringify(args[k++]) : args[k++])));
  out = out.replace(/\$([a-zA-Z_]+)/g, (_, key) => (row && typeof row === 'object' && key in row ? String(row[key]) : `$${key}`));
  return `${out} [#${i}]`;
}

const it = (name, fn) => pwTest(name, async () => { await fn(); });
it.skip = (name, fn) => pwTest.skip(name, async () => { await fn?.(); });
it.only = (name, fn) => pwTest.only(name, async () => { await fn(); });
it.todo = (name) => pwTest.skip(name, () => {});
it.each = (rows) => (name, fn) => rows.forEach((r, i) => pwTest(fmt(name, r, i), async () => { await fn(...(Array.isArray(r) ? r : [r])); }));
const test = it;

export const beforeEach = (fn) => pwTest.beforeEach(async () => { await fn(); });
export const afterEach = (fn) => pwTest.afterEach(async () => { await fn(); });
export const beforeAll = (fn) => pwTest.beforeAll(async () => { await fn(); });
export const afterAll = (fn) => pwTest.afterAll(async () => { await fn(); });

const stubs = new Map();
function fn(impl = () => undefined) {
  const f = (...a) => { f.mock.calls.push(a); return impl(...a); };
  f.mock = { calls: [] };
  return f;
}
export const vi = {
  fn,
  stubGlobal(name, value) { if (!stubs.has(name)) stubs.set(name, Object.getOwnPropertyDescriptor(globalThis, name)); Object.defineProperty(globalThis, name, { value, configurable: true, writable: true }); },
  unstubAllGlobals() { for (const [n, d] of stubs) { if (d) Object.defineProperty(globalThis, n, d); else delete globalThis[n]; } stubs.clear(); },
  resetModules() { throw new Error('vi.resetModules is not supported by the F03 session adapter'); },
};

export const expect = pwExpect;
export { describe, it, test };
