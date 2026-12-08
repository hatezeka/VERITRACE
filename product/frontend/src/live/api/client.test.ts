import { ok } from 'node:assert/strict';
import { describe, expect, it } from 'vitest';
import { ApiClient, ApiError, type Fetcher } from './client';
import { obj, str } from './decode';

type Call = { url: string; init: RequestInit };
function fake(responses: Array<Response | Error>): { fetcher: Fetcher; calls: Call[] } {
  const calls: Call[] = [];
  return {
    calls,
    fetcher: async (url, init) => {
      calls.push({ url, init });
      const r = responses.shift();
      if (!r) throw new Error('no more responses');
      if (r instanceof Error) throw r;
      return r;
    },
  };
}
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', 'x-correlation-id': 'cid-123456789' } });
const D = obj({ a: str });

describe('ApiClient', () => {
  it('sends the token only in the Authorization header, never in the URL', async () => {
    const f = fake([json(200, { a: 'x' })]);
    const c = new ApiClient(f.fetcher, { retryDelayMs: 0 });
    c.setToken('secret-token-value');
    await c.get('/evidence', D, { query: { q: 'v' } });
    const [call] = f.calls;
    ok(call, 'The client must send a request');
    expect(call.url).toBe('/api/v1/evidence?q=v');
    expect(call.url).not.toContain('secret');
    expect(new Headers(call.init.headers).get('authorization')).toBe('Bearer secret-token-value');
    expect(call.init.credentials).toBe('omit');
    expect(call.init.referrerPolicy).toBe('no-referrer');
  });

  it('ignores a caller-supplied Authorization header', async () => {
    const f = fake([json(200, { a: 'x' })]);
    const c = new ApiClient(f.fetcher, { retryDelayMs: 0 });
    await c.get('/x', D, { headers: { Authorization: 'Bearer injected' } });
    const [call] = f.calls;
    ok(call, 'The client must send a request');
    expect(new Headers(call.init.headers).get('authorization')).toBeNull();
  });

  it('retries idempotent GET at most twice on 503/network errors, then reports UNAVAILABLE', async () => {
    const f = fake([json(503, {}), new TypeError('network'), json(503, {})]);
    const c = new ApiClient(f.fetcher, { retryDelayMs: 0 });
    await expect(c.get('/x', D)).rejects.toMatchObject({ kind: 'UNAVAILABLE' });
    expect(f.calls.length).toBe(3);
  });

  it('succeeds after a transient GET failure', async () => {
    const f = fake([new TypeError('network'), json(200, { a: 'ok' })]);
    const c = new ApiClient(f.fetcher, { retryDelayMs: 0 });
    await expect(c.get('/x', D)).resolves.toEqual({ a: 'ok' });
  });

  it('never retries a state-changing request; a transport failure is OUTCOME_UNKNOWN', async () => {
    const f = fake([new TypeError('network'), json(200, { a: 'x' })]);
    const c = new ApiClient(f.fetcher, { retryDelayMs: 0 });
    await expect(c.post('/evidence/x/commitments', undefined, D)).rejects.toMatchObject({ kind: 'OUTCOME_UNKNOWN' });
    expect(f.calls.length).toBe(1);
  });

  it('does not retry POST on 503 either', async () => {
    const f = fake([json(503, { error: { code: 'DEPENDENCY_UNAVAILABLE', message: 'down', correlation_id: 'c' } }), json(200, { a: 'x' })]);
    const c = new ApiClient(f.fetcher, { retryDelayMs: 0 });
    await expect(c.post('/p', {}, D)).rejects.toMatchObject({ kind: 'UNAVAILABLE', serverCode: 'DEPENDENCY_UNAVAILABLE' });
    expect(f.calls.length).toBe(1);
  });

  it('maps status codes to typed errors and keeps the correlation id', async () => {
    for (const [status, kind] of [[401, 'UNAUTHENTICATED'], [403, 'FORBIDDEN'], [404, 'NOT_VISIBLE'], [409, 'CONFLICT'], [413, 'PAYLOAD_TOO_LARGE'], [400, 'BAD_REQUEST'], [500, 'SERVER_ERROR']] as const) {
      const f = fake([json(status, { error: { code: 'X', message: 'server said', correlation_id: 'abc12345' } })]);
      const err = await new ApiClient(f.fetcher, { retryDelayMs: 0 }).post('/p', {}, D).catch((e) => e);
      expect(err).toBeInstanceOf(ApiError);
      expect(err.kind).toBe(kind);
      expect(err.correlationId).toBe('abc12345');
    }
  });

  it('uses a safe generic message when the error body is not the error contract', async () => {
    const f = fake([new Response('<html>boom</html>', { status: 500 })]);
    const err = await new ApiClient(f.fetcher).post('/p', {}, D).catch((e) => e);
    expect(err.message).toBe('The operation could not be completed.');
    expect(err.message).not.toContain('<html>');
  });

  it('rejects a 200 response that does not match the contract', async () => {
    const f = fake([json(200, { a: 5 })]);
    await expect(new ApiClient(f.fetcher).get('/x', D)).rejects.toMatchObject({ kind: 'MALFORMED_RESPONSE' });
    const g = fake([new Response('not json', { status: 200 })]);
    await expect(new ApiClient(g.fetcher).get('/x', D)).rejects.toMatchObject({ kind: 'MALFORMED_RESPONSE' });
  });

  it('notifies 401 once per token', async () => {
    const f = fake([json(401, {}), json(401, {})]);
    const c = new ApiClient(f.fetcher);
    let n = 0;
    c.onUnauthenticated(() => n++);
    c.setToken('t');
    await c.post('/a', {}, D).catch(() => undefined);
    await c.post('/b', {}, D).catch(() => undefined);
    expect(n).toBe(1);
  });

  it('honours cancellation', async () => {
    const ctrl = new AbortController();
    ctrl.abort();
    const f = fake([json(200, { a: 'x' })]);
    await expect(new ApiClient(f.fetcher).get('/x', D, { signal: ctrl.signal })).rejects.toMatchObject({ kind: 'ABORTED' });
    expect(f.calls.length).toBe(0);
  });

  it('refuses unsafe paths', () => {
    const c = new ApiClient(fake([]).fetcher);
    expect(() => c.url('//evil.example/x')).toThrow();
    expect(() => c.url('/a/../b')).toThrow();
    expect(() => c.url('relative')).toThrow();
  });

  it('accepts only a well-formed declared SHA-256 on downloads', async () => {
    const f = fake([new Response(new Uint8Array([1, 2]), { status: 200, headers: { 'x-content-sha256': 'not-hex' } })]);
    const r = await new ApiClient(f.fetcher).download('/x');
    expect(r.declaredSha256).toBeNull();
  });
});
