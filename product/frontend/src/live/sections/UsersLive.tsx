import { inventoryFor } from '../domain/inventory';
import { LiveView, SectionHeader, useLive, useSession, useStore } from '../ui/core';
import { roleLabels } from '../ui/presentation';
import type { UserRow } from '../api/schemas';
import { Card } from '../../components/ui/Card';
import { DataTable } from '../../components/ui/DataTable';

export function UsersLive() {
  const store = useStore();
  const session = useSession();
  const load = useLive('identity:users', (signal) => store.endpoints.users({ signal }));
  const p = session.principal!;
  return (
    <div className="flex flex-col gap-4">
      <SectionHeader inv={inventoryFor('DASH-15')} />
      <Card title="Your effective access" subtitle="Server-issued for this session. The console uses it only to choose what to show; the server authorizes every request.">
        <dl className="grid grid-cols-1 gap-2 text-[13px] sm:grid-cols-3">
          <div><dt className="text-ink-3">Principal</dt><dd>{p.display_name ?? p.username} ({p.username})</dd></div>
          <div><dt className="text-ink-3">Tenant</dt><dd>{p.tenant}</dd></div>
          <div><dt className="text-ink-3">Roles</dt><dd className="text-[12px]">{roleLabels(p.roles)}</dd></div>
        </dl>
        <ul className="mt-3 flex flex-wrap gap-1" aria-label="Effective operations" data-testid="effective-operations">
          {p.operations.map((o) => <li key={o} className="rounded border border-line px-1.5 py-0.5 font-mono text-[11.5px] text-ink-2">{o}</li>)}
        </ul>
      </Card>
      <Card title="Principals in this tenant" subtitle="Read-only. Enrolment, suspension and revocation are not available in this product version.">
        <LiveView load={load} what="principals">
          {(items) => (
            <DataTable<UserRow> caption="Principals" rows={items} rowKey={(u) => u.username}
              columns={[
                { key: 'user', header: 'Username', rowHeader: true, render: (u) => u.username, sortValue: (u) => u.username },
                { key: 'name', header: 'Display name', render: (u) => u.display_name ?? '—' },
                { key: 'kind', header: 'Kind', render: (u) => u.kind },
                { key: 'state', header: 'Principal state', render: (u) => u.state },
                { key: 'roles', header: 'Roles', render: (u) => <span className="text-[12px]">{roleLabels(u.roles ?? []) || '—'}</span> },
                { key: 'membership', header: 'Membership', render: (u) => u.membership_state ?? '—' },
              ]} />
          )}
        </LiveView>
      </Card>
    </div>
  );
}
