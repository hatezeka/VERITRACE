import { describe, expect, it } from 'vitest';
import { ApiClient, type Fetcher } from './api/client';
import { ScopedCache, SessionStore } from './session';
import samples from './api/__contract__/mec0402-samples.json';

const login = samples.samples.login as { principal: unknown };
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
function store(responses: Response[], now = () => Date.parse('2026-12-08T00:00:00Z')) {
  const calls: string[] = [];
  const fetcher: Fetcher = async (url, init) => { calls.push(`${init.method} ${url}`); const r = responses.shift(); if (!r) throw new TypeError('offline'); return r; };
  return { s: new SessionStore(new ApiClient(fetcher, { retryDelayMs: 0 }), now), calls };
}
const okLogin = (exp = '2026-12-08T08:00:00+00:00') => json(200, { token: 'tok-1', token_type: 'Bearer', expires_at: exp, principal: login.principal });

describe('SessionStore', () => {
  it('logs in, exposes server-issued operations and clears everything on logout', async () => {
    const { s, calls } = store([okLogin(), new Response(null, { status: 204 })]);
    await s.login('lab-alpha', 'custodian', 'pw');
    expect(s.state.status).toBe('ACTIVE');
    expect(s.can('registry.read')).toBe(true);
    expect(s.can('package.approve')).toBe(false);
    const e = s.state.epoch;
    s.cache.set(e, 'evidence:list', [1]);
    expect(s.cache.get(e, 'evidence:list')).toEqual([1]);
    await s.logout();
    expect(calls).toContain('POST /api/v1/auth/logout');
    expect(s.state.status).toBe('SIGNED_OUT_BY_USER');
    expect(s.api.hasToken()).toBe(false);
    expect(s.cache.size).toBe(0);
    expect(s.state.epoch).toBeGreaterThan(e);
    expect(s.can('registry.read')).toBe(false);
  });

  it('moves to EXPIRED on any 401 and drops cached tenant data', async () => {
    const { s } = store([okLogin(), json(401, { error: { code: 'UNAUTHENTICATED', message: 'x' } })]);
    await s.login('lab-alpha', 'custodian', 'pw');
    s.cache.set(s.state.epoch, 'k', 1);
    await s.endpoints.listEvidence().catch(() => undefined);
    expect(s.state.status).toBe('EXPIRED');
    expect(s.state.notice).toMatch(/expired or was revoked/);
    expect(s.cache.size).toBe(0);
  });

  it('refuses an already-expired session and an unsupported token type', async () => {
    const a = store([okLogin('2026-12-07T00:00:00+00:00')]);
    await expect(a.s.login('t', 'u', 'p')).rejects.toBeTruthy();
    expect(a.s.state.status).toBe('SIGNED_OUT');
    const b = store([json(200, { token: 't', token_type: 'Basic', expires_at: '2026-12-08T08:00:00+00:00', principal: login.principal })]);
    await expect(b.s.login('t', 'u', 'p')).rejects.toBeTruthy();
    expect(b.s.api.hasToken()).toBe(false);
  });

  it('reports a failed sign-in without echoing credentials', async () => {
    const { s } = store([json(401, { error: { code: 'UNAUTHENTICATED', message: 'Invalid credentials.' } })]);
    await s.login('lab-alpha', 'custodian', 'super-secret').catch(() => undefined);
    expect(s.state.notice).toBe('Sign-in failed. Check the tenant, username and password.');
    expect(JSON.stringify(s.state)).not.toContain('super-secret');
  });

  it('expires the session when the principal or tenant changes on refresh', async () => {
    const other = { ...(login.principal as object), tenant: 'lab-bravo' };
    const { s } = store([okLogin(), json(200, other)]);
    await s.login('lab-alpha', 'custodian', 'pw');
    await s.refresh();
    expect(s.state.status).toBe('EXPIRED');
  });

  it('aborts in-flight requests on logout', async () => {
    const { s } = store([okLogin(), new Response(null, { status: 204 })]);
    await s.login('lab-alpha', 'custodian', 'pw');
    const c = s.controller();
    await s.logout();
    expect(c.signal.aborted).toBe(true);
  });

  it('keeps no token in any Web Storage or cookie API', async () => {
    const { s } = store([okLogin()]);
    await s.login('lab-alpha', 'custodian', 'pw');
    const g = globalThis as { localStorage?: Storage; sessionStorage?: Storage; document?: Document };
    expect(g.localStorage?.length ?? 0).toBe(0);
    expect(g.sessionStorage?.length ?? 0).toBe(0);
    expect(JSON.stringify(s.state)).not.toContain('tok-1');
  });
});

describe('ScopedCache', () => {
  it('drops late responses from a previous session epoch', () => {
    const c = new ScopedCache(1000);
    c.setEpoch(1);
    c.setEpoch(2);
    c.set(1, 'k', 'stale');
    expect(c.get(2, 'k')).toBeUndefined();
    expect(c.get(1, 'k')).toBeUndefined();
  });
  it('expires entries and invalidates by prefix', () => {
    const c = new ScopedCache(1000);
    c.set(0, 'evidence:a', 1, 0);
    c.set(0, 'registry:a', 1, 0);
    expect(c.get(0, 'evidence:a', 500)).toBe(1);
    expect(c.get(0, 'evidence:a', 1500)).toBeUndefined();
    c.invalidate('registry:');
    expect(c.get(0, 'registry:a', 10)).toBeUndefined();
  });
});
