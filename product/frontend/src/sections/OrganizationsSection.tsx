import { useState } from 'react';
import { ArrowLeft, Building2, ShieldAlert } from 'lucide-react';
import { useApp } from '../app/AppContext';
import { useView } from '../app/useView';
import { href, type Route } from '../app/router';
import { ViewStates } from '../components/ViewStates';
import { Card } from '../components/ui/Card';
import { DataTable } from '../components/ui/DataTable';
import { LifecycleBadge, StatusBadge, SyntheticBadge } from '../components/ui/StatusBadge';
import { Button } from '../components/ui/Button';
import { Alert } from '../components/ui/Alert';
import { SimulatedActionDialog } from './SimulatedActionDialog';
import { ACTORS, projectAction } from '../domain/permissions';
import type { OrganizationVM, PendingApprovalVM } from '../domain/viewModels';
import { SECTION_CAPS } from '../data/adapters/synthetic/syntheticAdapter';

const SCOPE_NOTE =
  'Presentation-layer scope simulation: records are filtered in the browser by the simulated tenant and role. This is not tenant isolation; isolation is enforced by M02 and the data plane.';

function actorName(id: string) {
  return ACTORS.find((a) => a.id === id)?.name ?? id;
}

function ApprovalList({ org, items }: { org: OrganizationVM; items: PendingApprovalVM[] }) {
  const { scope } = useApp();
  const [target, setTarget] = useState<PendingApprovalVM | null>(null);
  if (items.length === 0) return <p className="text-xs text-ink-3">No pending approvals visible in this scope.</p>;
  return (
    <>
      <ul className="flex flex-col gap-2">
        {items.map((p) => {
          const proj = projectAction(scope.actorId, p.capabilityId, 'approve', { principalId: scope.principalId, requesterId: p.requestedBy });
          return (
            <li key={p.id} className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-line px-3 py-2 text-xs" data-approval={p.id}>
              <span className="flex flex-col">
                <span className="text-ink-1">{p.subject}</span>
                <span className="text-ink-3">
                  {p.id} · {p.kind.toLowerCase()} · {p.capabilityId} · requested by <span className="mono">{p.requestedBy}</span> at {p.requestedAt}
                </span>
              </span>
              <Button size="sm" disabledReason={proj.allowed ? undefined : proj.reason} onClick={() => setTarget(p)}>
                Approve (simulated)<span className="sr-only"> {p.id}</span>
              </Button>
            </li>
          );
        })}
      </ul>
      <SimulatedActionDialog
        open={target !== null}
        onClose={() => setTarget(null)}
        title={`Approve ${target?.id ?? ''} (simulated)`}
        capabilityId={target?.capabilityId ?? ''}
        operation="approve"
        targetId={`${org.id}/${target?.id ?? ''}`}
        requesterId={target?.requestedBy}
        askExpiry={false}
      />
    </>
  );
}

function OrgDetail({ org }: { org: OrganizationVM }) {
  return (
    <div className="flex flex-col gap-4" data-org={org.id}>
      <Card title={<span className="flex items-center gap-2">{org.name} <SyntheticBadge /></span>} subtitle={`${org.id} · policy ${org.policyVersion} · region ${org.region} · created ${org.createdAt}`} actions={<LifecycleBadge status={org.status} />}>
        <dl className="grid grid-cols-1 gap-x-6 gap-y-3 text-xs sm:grid-cols-2">
          <div>
            <dt className="text-ink-3">Service scopes</dt>
            <dd className="mt-1 flex flex-wrap gap-1">
              {org.serviceScopes.length === 0 ? <span className="text-ink-3">None allocated</span> : org.serviceScopes.map((s) => <span key={s} className="rounded border border-line px-1.5 py-0.5 text-ink-2">{s}</span>)}
            </dd>
          </div>
          <div>
            <dt className="text-ink-3">Integration status (tenant operations projection)</dt>
            <dd className="mt-1 flex flex-col gap-1">
              {org.integrations.length === 0 ? (
                <span className="text-ink-3">No integration associated</span>
              ) : (
                org.integrations.map((i) => (
                  <span key={i.id} className="flex items-center justify-between gap-2">
                    <span className="text-ink-2">{i.name}</span>
                    <StatusBadge status={i.status} context={i.name} />
                  </span>
                ))
              )}
            </dd>
          </div>
        </dl>
      </Card>
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card title="Membership summary">
          {org.membership === null ? (
            <p className="flex items-start gap-1.5 text-xs text-ink-2" data-state="membership-withheld">
              <ShieldAlert aria-hidden="true" size={14} className="mt-0.5 text-ink-3" />
              Membership detail is not part of your simulated projection (requires a CAP-02-02 grant). No counts are shown.
            </p>
          ) : (
            <div className="flex flex-col gap-2">
              <p className="text-xs text-ink-2">
                <span className="text-xl font-semibold tabular-nums text-ink-1">{org.membership.total}</span> members · {org.membership.pending} pending
              </p>
              <DataTable
                caption="Members by actor profile"
                columns={[
                  { key: 'r', header: 'Actor profile', rowHeader: true, render: ([r]) => <span className="text-ink-1">{actorName(r)}</span> },
                  { key: 'c', header: 'Members', render: ([, c]) => <span className="tabular-nums text-ink-2">{c}</span>, sortValue: ([, c]) => c },
                ]}
                rows={Object.entries(org.membership.byRole)}
                rowKey={([r]) => r}
                dense
              />
            </div>
          )}
        </Card>
        <Card title="Pending approvals" subtitle="Approvals require a distinct approver (separation of duties)">
          <ApprovalList org={org} items={org.pendingApprovals} />
        </Card>
      </div>
    </div>
  );
}

function OrgDetailRoute({ id }: { id: string }) {
  const { adapter, scope, scenario } = useApp();
  const [result, reload] = useView(() => adapter.getOrganization(scope, id), [adapter, scope.actorId, scope.tenantId, scenario, id]);
  return (
    <div className="flex flex-col gap-3">
      <a href={href('organizations')} className="inline-flex items-center gap-1 self-start text-xs text-accent hover:underline">
        <ArrowLeft aria-hidden="true" size={13} /> Back to organizations
      </a>
      <ViewStates result={result} reload={reload} deniedCapabilities={SECTION_CAPS.organizations}>
        {(o) => <OrgDetail org={o} />}
      </ViewStates>
    </div>
  );
}

export function OrganizationsSection({ route }: { route: Route }) {
  const { adapter, scope, scenario } = useApp();
  const [result, reload] = useView(() => adapter.listOrganizations(scope), [adapter, scope.actorId, scope.tenantId, scenario]);
  const provision = projectAction(scope.actorId, 'CAP-02-01', 'request');
  const [provisionOpen, setProvisionOpen] = useState(false);
  if (route.detail) return <OrgDetailRoute id={route.detail} />;
  return (
    <div className="flex flex-col gap-3">
      <Alert tone="info" title="Tenant context is simulated">
        {SCOPE_NOTE}
      </Alert>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-xs text-ink-3">
          Current tenant context: <span className="mono text-ink-2">{scope.tenantId}</span>
        </p>
        <Button variant="primary" size="sm" icon={<Building2 aria-hidden="true" size={14} />} disabledReason={provision.allowed ? undefined : provision.reason} onClick={() => setProvisionOpen(true)}>
          Request tenant provisioning
        </Button>
      </div>
      <ViewStates result={result} reload={reload} deniedCapabilities={SECTION_CAPS.organizations} emptyTitle="No accessible organizations in the current context">
        {(orgs) =>
          orgs.length === 0 ? (
            <p className="text-xs text-ink-3">No accessible organizations in the current context.</p>
          ) : (
            <DataTable
              caption="Organizations visible in the simulated scope"
              columns={[
                {
                  key: 'n', header: 'Organization', rowHeader: true, sortValue: (o) => o.name,
                  render: (o) => (
                    <a href={href('organizations', o.id)} className="flex flex-col hover:underline">
                      <span className="text-ink-1">{o.name}</span>
                      <span className="mono text-[11px] text-ink-3">{o.id}</span>
                    </a>
                  ),
                },
                { key: 's', header: 'Status', render: (o) => <LifecycleBadge status={o.status} /> },
                { key: 'p', header: 'Policy version', render: (o) => <span className="mono text-xs text-ink-2">{o.policyVersion}</span> },
                { key: 'c', header: 'Current context', render: (o) => (o.id === scope.tenantId ? <span className="text-xs font-semibold text-accent">Current tenant</span> : <span className="text-xs text-ink-3">Metadata only</span>) },
                { key: 'm', header: 'Members', render: (o) => (o.membership ? <span className="tabular-nums text-ink-2">{o.membership.total}</span> : <span className="text-xs text-ink-3">Not in projection</span>) },
                { key: 'a', header: 'Pending approvals', render: (o) => <span className="tabular-nums text-ink-2">{o.pendingApprovals.length}</span> },
              ]}
              rows={orgs}
              rowKey={(o) => o.id}
            />
          )
        }
      </ViewStates>
      <SimulatedActionDialog open={provisionOpen} onClose={() => setProvisionOpen(false)} title="Request tenant provisioning (simulated)" capabilityId="CAP-02-01" operation="request" targetId="TEN-SYN-NEW" askExpiry={false} />
    </div>
  );
}
