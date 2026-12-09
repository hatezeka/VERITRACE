import { act, render, waitFor } from '@testing-library/react';
import { useLayoutEffect } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { ApiClient } from '../api/client';
import samples from '../api/__contract__/mec0402-samples.json';
import { SessionStore } from '../session';
import { SessionProvider, useLive, useSession, type Load } from './core';

function fixtureStore(...tenants: string[]) {
  const expiresAt = '2026-12-08T00:01:00Z';
  const client = new ApiClient(async (_url, init) => {
    if (init.method === 'POST' && tenants.length === 0) return new Response(null, { status: 204 });
    const tenant = tenants.shift();
    return new Response(JSON.stringify({
      token: 'fixture-token',
      token_type: 'Bearer',
      expires_at: expiresAt,
      principal: { ...samples.samples.login.principal, tenant },
    }), { headers: { 'content-type': 'application/json' } });
  });
  return new SessionStore(client, () => Date.parse('2026-12-08T00:00:00Z'));
}

function Probe({ queryKey, fetcher, inspect }: {
  queryKey: string | null;
  fetcher: (signal: AbortSignal) => Promise<string>;
  inspect: (result: Load<string>) => void;
}) {
  const { epoch } = useSession();
  const result = useLive(queryKey, fetcher, { cache: false });
  useLayoutEffect(() => { inspect(result); }, [epoch, queryKey, result, inspect]);
  return null;
}

describe('live view request scope', () => {
  it('clears the committed result as soon as the query key disappears', async () => {
    const store = fixtureStore('lab-alpha');
    await store.login('lab-alpha', 'custodian', 'fixture');
    try {
      const inspect = vi.fn<(result: Load<string>) => void>();
      const fetcher = async () => 'synthetic alpha row';
      const view = render(<SessionProvider store={store}>
        <Probe queryKey="evidence" fetcher={fetcher} inspect={inspect} />
      </SessionProvider>);
      await waitFor(() => expect(inspect).toHaveBeenLastCalledWith(expect.objectContaining({ status: 'ok' })));
      inspect.mockClear();
      view.rerender(<SessionProvider store={store}>
        <Probe queryKey={null} fetcher={fetcher} inspect={inspect} />
      </SessionProvider>);
      expect(inspect.mock.calls.map(([result]) => result.status)).toEqual(['loading']);
    } finally {
      await act(() => store.logout());
    }
  });

  it('never commits a prior tenant result during an epoch change at the same query key', async () => {
    const store = fixtureStore('lab-alpha', 'lab-bravo');
    await store.login('lab-alpha', 'custodian', 'fixture');
    try {
      const inspect = vi.fn<(result: Load<string>) => void>();
      const fetcher = async () => store.state.principal?.tenant ?? '';
      render(<SessionProvider store={store}>
        <Probe queryKey="evidence" fetcher={fetcher} inspect={inspect} />
      </SessionProvider>);
      await waitFor(() => expect(inspect).toHaveBeenLastCalledWith(expect.objectContaining({ data: 'lab-alpha' })));
      inspect.mockClear();
      await act(() => store.login('lab-bravo', 'custodian', 'fixture'));
      await waitFor(() => expect(inspect).toHaveBeenLastCalledWith(expect.objectContaining({ data: 'lab-bravo' })));
      expect(inspect.mock.calls.flatMap(([result]) => result.status === 'ok' ? [result.data] : [])).not.toContain('lab-alpha');
    } finally {
      await act(() => store.logout());
    }
  });
});
