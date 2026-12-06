import { useMemo, useState } from 'react';
import { ArrowLeft, KeyRound, UserPlus, Bot, User } from 'lucide-react';
import { useApp } from '../app/AppContext';
import { useView } from '../app/useView';
import { href, navigate, type Route } from '../app/router';
import { ViewStates } from '../components/ViewStates';
import { Card } from '../components/ui/Card';
import { DataTable, type Column } from '../components/ui/DataTable';
import { FilterBar } from '../components/ui/FilterBar';
import { SearchInput, Select } from '../components/ui/Input';
import { FormField } from '../components/ui/FormField';
import { LifecycleBadge, StatusBadge, SyntheticBadge } from '../components/ui/StatusBadge';
import { Button } from '../components/ui/Button';
import { Tabs } from '../components/ui/Tabs';
import { Alert } from '../components/ui/Alert';
import { SimulatedActionDialog } from './SimulatedActionDialog';
import { ACTORS, CAPABILITIES, GRANTS, projectAction } from '../domain/permissions';
import { CANONICAL_SOURCES } from '../data/canonical/canonical.generated';
import { LIFECYCLE } from '../domain/status';
import type { PrincipalQuery, PrincipalVM } from '../domain/viewModels';
import { SECTION_CAPS } from '../data/adapters/synthetic/syntheticAdapter';

const ENFORCEMENT_NOTE =
  'Visibility and enabled actions here are a projection of the canonical role-capability matrix for a simulated actor. They are not security enforcement; authorization is decided by the backend (M01/M02/M03).';

function actorName(id: string) {
  return ACTORS.find((a) => a.id === id)?.name ?? `Unrecognised profile`;
}

const OP_ABBR: Record<string, string> = {
  read: 'R', observe: 'O', request: 'Rq', prepare: 'P', manage: 'M', approve: 'A', adjudicate: 'Ad', verify: 'V', review: 'Rv', release: 'Rl', submit: 'S', execute: 'X',
};

/** Actors × capabilities matrix rendered from the canonical CSV (350 grants). */
export function PermissionMatrix() {
  const modules = useMemo(() => Array.from(new Set(CAPABILITIES.map((c) => c.module))).sort(), []);
  const [mod, setMod] = useState('M01');
  const [actorFilter, setActorFilter] = useState('');
  const caps = CAPABILITIES.filter((c) => !mod || c.module === mod);
  const actors = ACTORS.filter((a) => !actorFilter || a.id === actorFilter);
  const lookup = useMemo(() => {
    const m = new Map<string, string[]>();
    for (const g of GRANTS) {
      const k = `${g.actorId}|${g.capabilityId}`;
      m.set(k, [...(m.get(k) ?? []), g.operation]);
    }
    return m;
  }, []);
  const src = CANONICAL_SOURCES.find((s) => s.path.endsWith('ROLE_CAPABILITY_MATRIX.csv'));
  return (
    <div className="flex flex-col gap-3">
      <p className="text-xs text-ink-3">
        Source: <span className="mono">{src?.path}</span> (sha256 <span className="mono">{src?.sha256.slice(0, 16)}…</span>), {GRANTS.length} grants, all{' '}
        <span className="mono">GRANTABLE_WITH_SCOPE</span>. A cell lists the maximum grantable operations; omitted operations are denied.
      </p>
      <div className="flex flex-wrap items-end gap-3">
        <div className="w-40">
          <FormField label="Module">
            <Select value={mod} onChange={(e) => setMod(e.target.value)} options={[{ value: '', label: 'All modules' }, ...modules.map((m) => ({ value: m, label: m }))]} />
          </FormField>
        </div>
        <div className="w-60">
          <FormField label="Actor profile">
            <Select value={actorFilter} onChange={(e) => setActorFilter(e.target.value)} options={[{ value: '', label: 'All actor profiles' }, ...ACTORS.map((a) => ({ value: a.id, label: a.name }))]} />
          </FormField>
        </div>
        <p className="text-xs text-ink-3">
          Key: {Object.entries(OP_ABBR).map(([k, v]) => `${v}=${k}`).join(', ')}
        </p>
      </div>
      <div className="relative max-h-[32rem] overflow-auto rounded-lg border border-line" role="region" aria-label="Permission matrix (scrollable)" tabIndex={0}>
        <table className="border-collapse text-xs" data-testid="permission-matrix">
          <caption className="sr-only">Canonical role-capability matrix{mod ? ` for module ${mod}` : ''}. Rows are capabilities, columns are actor profiles.</caption>
          <thead className="sticky top-0 z-10 bg-surface-2">
            <tr>
              <th scope="col" className="sticky left-0 z-20 bg-surface-2 px-2 py-2 text-left text-ink-3">Capability</th>
              {actors.map((a) => (
                <th key={a.id} scope="col" className="px-2 py-2 text-left align-bottom font-semibold text-ink-2">
                  <span className="block w-20 leading-tight">{a.name}</span>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {caps.map((c) => (
              <tr key={c.id} className="border-t border-line">
                <th scope="row" className="sticky left-0 bg-surface-1 px-2 py-1.5 text-left font-normal">
                  <span className="mono block text-ink-1">{c.id}</span>
                  <span className="block w-56 text-ink-3">{c.name}</span>
                </th>
                {actors.map((a) => {
                  const ops = lookup.get(`${a.id}|${c.id}`) ?? [];
                  return (
                    <td key={a.id} className="px-2 py-1.5 align-top" data-cell={`${a.id}|${c.id}`}>
                      {ops.length === 0 ? (
                        <span className="text-ink-3">
                          <span aria-hidden="true">·</span>
                          <span className="sr-only">denied</span>
                        </span>
                      ) : (
                        <span className="flex flex-wrap gap-0.5">
                          {ops.map((o) => (
                            <abbr key={o} title={o} className="rounded bg-accent/15 px-1 font-semibold text-ink-1 no-underline">
                              {OP_ABBR[o] ?? o}
                            </abbr>
                          ))}
                        </span>
                      )}
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function RolesTab() {
  return (
    <ul className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
      {ACTORS.map((a) => {
        const grants = GRANTS.filter((g) => g.actorId === a.id);
        const caps = new Set(grants.map((g) => g.capabilityId));
        return (
          <li key={a.id} className="flex flex-col gap-1.5 rounded-lg border border-line bg-surface-2/50 p-3">
            <div className="flex items-center gap-2">
              {a.kind === 'Service' ? <Bot aria-hidden="true" size={15} className="text-ink-3" /> : <User aria-hidden="true" size={15} className="text-ink-3" />}
              <h3 className="text-[13px] font-semibold text-ink-1">{a.name}</h3>
            </div>
            <p className="mono text-[11px] text-ink-3">{a.id} · {a.kind}</p>
            <p className="text-xs text-ink-2">
              {caps.size} capabilities, {grants.length} grantable operations
            </p>
          </li>
        );
      })}
    </ul>
  );
}

function PrincipalList({ route }: { route: Route }) {
  const { adapter, scope, scenario } = useApp();
  const [q, setQ] = useState<PrincipalQuery>({ text: '', role: '', status: '', kind: '' });
  const [result, reload] = useView(() => adapter.listPrincipals(scope, q), [adapter, scope.actorId, scope.tenantId, scenario, JSON.stringify(q)]);
  const [requestOpen, setRequestOpen] = useState(false);
  const req = projectAction(scope.actorId, 'CAP-01-02', 'request');
  const active = Object.values(q).filter(Boolean).length;
  void route;

  const cols: Column<PrincipalVM>[] = [
    {
      key: 'n', header: 'Principal', rowHeader: true, sortValue: (p) => p.displayName,
      render: (p) => (
        <a href={href('users-and-roles', p.id)} className="flex flex-col hover:underline">
          <span className="text-ink-1">{p.displayName}</span>
          <span className="mono text-[11px] text-ink-3">{p.id}</span>
        </a>
      ),
    },
    { key: 'k', header: 'Kind', render: (p) => <span className="text-xs text-ink-2">{p.kind === 'SERVICE' ? 'Service identity' : 'Human'}</span>, sortValue: (p) => p.kind },
    { key: 's', header: 'Status', render: (p) => <LifecycleBadge status={p.status} /> },
    { key: 'r', header: 'Roles', render: (p) => <span className="text-xs text-ink-2">{p.roles.length ? p.roles.map((r) => actorName(r.actorProfile)).join(', ') : 'No role assigned'}</span> },
    { key: 't', header: 'Tenant', render: (p) => <span className="mono text-xs text-ink-2">{p.tenantId}</span> },
    { key: 'e', header: 'Earliest grant expiry', render: (p) => <span className="text-xs text-ink-2">{p.roles.map((r) => r.expiresAt).filter(Boolean).sort()[0] ?? 'No expiry'}</span> },
    { key: 'c', header: 'Credential rotation', render: (p) => (p.kind === 'SERVICE' ? <StatusBadge status={p.credentialRotation} context="Rotation" /> : <span className="text-xs text-ink-3">Not applicable</span>) },
  ];

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center justify-end gap-2">
        <Button variant="primary" size="sm" icon={<UserPlus aria-hidden="true" size={14} />} disabledReason={req.allowed ? undefined : req.reason} onClick={() => setRequestOpen(true)}>
          Request role grant
        </Button>
      </div>
      <FilterBar
        label="Principal filters"
        activeCount={active}
        onReset={() => setQ({ text: '', role: '', status: '', kind: '' })}
        summary={result.state === 'ready' ? `${result.data.length} synthetic principals match` : undefined}
      >
        <SearchInput label="Search principals" placeholder="Search name or ID" value={q.text} onChange={(v) => setQ({ ...q, text: v })} className="w-full sm:w-64" />
        <div className="w-full sm:w-52">
          <FormField label="Role">
            <Select value={q.role} onChange={(e) => setQ({ ...q, role: e.target.value })} options={[{ value: '', label: 'All roles' }, ...ACTORS.map((a) => ({ value: a.id, label: a.name }))]} />
          </FormField>
        </div>
        <div className="w-full sm:w-40">
          <FormField label="Status">
            <Select value={q.status} onChange={(e) => setQ({ ...q, status: e.target.value })} options={[{ value: '', label: 'All statuses' }, ...LIFECYCLE.map((s) => ({ value: s, label: s.replace('_', ' ').toLowerCase() }))]} />
          </FormField>
        </div>
        <div className="w-full sm:w-40">
          <FormField label="Kind">
            <Select value={q.kind} onChange={(e) => setQ({ ...q, kind: e.target.value })} options={[{ value: '', label: 'All kinds' }, { value: 'HUMAN', label: 'Human' }, { value: 'SERVICE', label: 'Service identity' }]} />
          </FormField>
        </div>
      </FilterBar>
      <ViewStates result={result} reload={reload} deniedCapabilities={SECTION_CAPS.users} emptyTitle="No eligible members or grants in visible scope">
        {(list) =>
          list.length === 0 ? (
            <p className="rounded-lg border border-line p-6 text-center text-sm text-ink-2" data-state="no-match">
              No principals match the current filters.
            </p>
          ) : (
            <DataTable caption="Synthetic principals in scope" columns={cols} rows={list} rowKey={(p) => p.id} dense />
          )
        }
      </ViewStates>
      <SimulatedActionDialog open={requestOpen} onClose={() => setRequestOpen(false)} title="Request role grant (simulated)" capabilityId="CAP-01-02" operation="request" targetId={scope.tenantId} askExpiry />
    </div>
  );
}

function PrincipalDetail({ id }: { id: string }) {
  const { adapter, scope, scenario } = useApp();
  const [result, reload] = useView(() => adapter.getPrincipal(scope, id), [adapter, scope.actorId, scope.tenantId, scenario, id]);
  const [dialog, setDialog] = useState<'approve' | 'revoke' | null>(null);
  return (
    <div className="flex flex-col gap-3">
      <a href={href('users-and-roles')} className="inline-flex items-center gap-1 self-start text-xs text-accent hover:underline">
        <ArrowLeft aria-hidden="true" size={13} /> Back to users
      </a>
      <ViewStates result={result} reload={reload} deniedCapabilities={SECTION_CAPS.users}>
        {(p) => {
          const approve = projectAction(scope.actorId, 'CAP-01-02', 'approve', { principalId: scope.principalId, requesterId: p.id });
          const revoke = projectAction(scope.actorId, 'CAP-02-02', 'manage');
          return (
            <div className="flex flex-col gap-4" data-principal={p.id}>
              <Card title={<span className="flex flex-wrap items-center gap-2">{p.displayName} <SyntheticBadge /></span>} subtitle={`${p.id} · ${p.kind === 'SERVICE' ? 'service identity' : 'human'} · issuer ${p.issuer}`} actions={<LifecycleBadge status={p.status} />}>
                <dl className="grid grid-cols-1 gap-x-6 gap-y-2 text-xs sm:grid-cols-2 lg:grid-cols-4">
                  <div><dt className="text-ink-3">Tenant</dt><dd className="mono text-ink-1">{p.tenantId}</dd></div>
                  <div><dt className="text-ink-3">Last session</dt><dd className="text-ink-1">{p.lastSession ?? 'No active session recorded'}</dd></div>
                  <div><dt className="text-ink-3">Multi-factor</dt><dd className="text-ink-1">{p.mfa === null ? 'Not applicable / unknown' : p.mfa ? 'Enrolled' : 'Not enrolled'}</dd></div>
                  <div><dt className="text-ink-3">Credential rotation</dt><dd>{p.kind === 'SERVICE' ? <StatusBadge status={p.credentialRotation} context="Rotation" /> : <span className="text-ink-3">Not applicable</span>}</dd></div>
                </dl>
                <p className="mt-3 flex items-center gap-1.5 text-xs text-ink-3">
                  <KeyRound aria-hidden="true" size={13} /> No credential material, secret or token is part of this view.
                </p>
              </Card>
              <Card
                title="Role assignments and grants"
                actions={
                  <>
                    <Button size="sm" disabledReason={approve.allowed ? undefined : approve.reason} onClick={() => setDialog('approve')}>Approve pending role</Button>
                    <Button size="sm" variant="danger" disabledReason={revoke.allowed ? undefined : revoke.reason} onClick={() => setDialog('revoke')}>Request revocation</Button>
                  </>
                }
              >
                {p.roles.length === 0 ? (
                  <p className="text-xs text-ink-3">No role is assigned. Membership may be pending approval.</p>
                ) : (
                  <DataTable
                    caption="Role assignments"
                    columns={[
                      { key: 'r', header: 'Actor profile', rowHeader: true, render: (r) => <span className="text-ink-1">{actorName(r.actorProfile)}</span> },
                      { key: 't', header: 'Tenant', render: (r) => <span className="mono text-ink-2">{r.tenantId}</span> },
                      { key: 'g', header: 'Granted', render: (r) => <span className="text-ink-2">{r.grantedAt}</span> },
                      { key: 'e', header: 'Expires', render: (r) => <span className="text-ink-2">{r.expiresAt ?? 'No expiry recorded'}</span> },
                      { key: 'a', header: 'Approval ref', render: (r) => <span className="mono text-ink-2">{r.approvalRef ?? '—'}</span> },
                    ]}
                    rows={p.roles}
                    rowKey={(r) => `${r.actorProfile}-${r.tenantId}`}
                    dense
                  />
                )}
              </Card>
              <SimulatedActionDialog open={dialog === 'approve'} onClose={() => setDialog(null)} title={`Approve role for ${p.id} (simulated)`} capabilityId="CAP-01-02" operation="approve" targetId={p.id} requesterId={p.id} askExpiry />
              <SimulatedActionDialog open={dialog === 'revoke'} onClose={() => setDialog(null)} title={`Request revocation for ${p.id} (simulated)`} capabilityId="CAP-02-02" operation="manage" targetId={p.id} askExpiry={false} />
            </div>
          );
        }}
      </ViewStates>
    </div>
  );
}

export function UsersRolesSection({ route }: { route: Route }) {
  const tabParam = route.params.get('tab');
  const tab = tabParam === 'roles' || tabParam === 'matrix' ? tabParam : 'users';
  if (route.detail) return <PrincipalDetail id={route.detail} />;
  return (
    <div className="flex flex-col gap-3">
      <Alert tone="info" title="Permission projection, not enforcement">
        {ENFORCEMENT_NOTE}
      </Alert>
      <Tabs
        label="Users and roles views"
        value={tab}
        onChange={(t) => navigate(href('users-and-roles', null, t === 'users' ? {} : { tab: t }), { replace: true })}
        items={[
          { id: 'users', label: 'Users', content: <PrincipalList route={route} /> },
          { id: 'roles', label: 'Roles', content: <RolesTab /> },
          { id: 'matrix', label: 'Permission matrix', content: <PermissionMatrix /> },
        ]}
      />
    </div>
  );
}
