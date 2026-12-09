import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { ApiClient, type Fetcher } from '../api/client';
import samples from '../api/__contract__/mec0402-samples.json';
import { SessionStore } from '../session';
import { SessionProvider } from '../ui/core';
import { IncidentsLive } from './IncidentsLive';

const iid = '159b7013-41dd-4f99-b241-020e73493c0f';
const owner = 'ca7098c3-bd99-466f-9317-5a691c621d36';
const prepared = { incident_id: iid, title: 'Qualified fixture incident', state: 'TRIAGE', revision: 7,
  case_revision: 1, owner, assignees: [owner], hold: null, evidence: [], findings: [], handoffs: [] };
const response = (data: unknown) => new Response(JSON.stringify(data), {
  status: 200, headers: { 'content-type': 'application/json' },
});
const envelope = (data: unknown) => ({ contract: 'veritrace.soc-cti.view/v1', status: 'ok', data });

async function view(operations: string[], detail: string | null) {
  let current = prepared;
  const calls: Array<{ url: string; method: string; body?: string }> = [];
  const fetcher: Fetcher = async (url, init) => {
    const path = String(url);
    calls.push({ url: path, method: init.method ?? 'GET', body: typeof init.body === 'string' ? init.body : undefined });
    if (path.endsWith('/auth/login')) {
      return response({ token: 'synthetic-token', token_type: 'Bearer', expires_at: '2026-12-10T08:00:00+00:00',
        principal: { ...samples.samples.login.principal, operations } });
    }
    if (path.endsWith('/actions/investigate')) {
      current = { ...prepared, state: 'INVESTIGATING', revision: 8 };
      return response(envelope({ ...current, entity: 'INCIDENT' }));
    }
    if (path.endsWith(`/incidents/${iid}`)) return response(envelope({ ...current, entity: 'INCIDENT' }));
    if (path.endsWith('/incidents')) return response(envelope({ entity: 'INCIDENT_LIST', items: [prepared] }));
    throw new Error(`Unexpected fixture request ${path}`);
  };
  const store = new SessionStore(new ApiClient(fetcher, { retryDelayMs: 0 }), () => Date.parse('2026-12-09T00:00:00Z'));
  await store.login('synthetic', 'reviewer', 'fixture-password');
  render(<SessionProvider store={store}><IncidentsLive detail={detail} params={new URLSearchParams()} /></SessionProvider>);
  return calls;
}

describe('Incident Management live API', () => {
  it('lists an incident using its dedicated route', async () => {
    const calls = await view(['incident.read'], null);
    expect(await screen.findByRole('link', { name: prepared.title })).toHaveAttribute('href', `#/incident-management/${iid}`);
    expect(calls.some((call) => call.url === '/api/v1/incidents')).toBe(true);
    expect(calls.some((call) => call.url.includes('/forensics/'))).toBe(false);
  });

  it('does not offer changes to a read-only incident principal', async () => {
    await view(['incident.read'], iid);
    expect(await screen.findByText('Record revision 7')).toBeVisible();
    expect(screen.queryByRole('combobox', { name: 'Incident action' })).not.toBeInTheDocument();
  });

  it('submits the server revision and refreshes after a lifecycle transition', async () => {
    const calls = await view(['incident.read', 'incident.manage'], iid);
    fireEvent.change(await screen.findByRole('combobox', { name: 'Incident action' }), { target: { value: 'investigate' } });
    fireEvent.change(screen.getByRole('textbox', { name: 'Reason' }), { target: { value: 'Verified incident scope' } });
    fireEvent.click(screen.getByRole('button', { name: 'Apply action' }));
    await waitFor(() => expect(calls.find((call) => call.url.endsWith('/actions/investigate'))).toMatchObject({
      method: 'POST', body: JSON.stringify({ reason: 'Verified incident scope', expected_revision: 7 }),
    }));
    expect(await screen.findByText('Record revision 8')).toBeVisible();
  });
});
