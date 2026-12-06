import { useState } from 'react';
import { ArrowLeft, Plus, Radio } from 'lucide-react';
import { useApp } from '../app/AppContext';
import { useView } from '../app/useView';
import { href, navigate, type Route } from '../app/router';
import { ViewStates } from '../components/ViewStates';
import { Card } from '../components/ui/Card';
import { DataTable, type Column } from '../components/ui/DataTable';
import { Pagination } from '../components/ui/Pagination';
import { FilterBar } from '../components/ui/FilterBar';
import { SearchInput, Select } from '../components/ui/Input';
import { FormField } from '../components/ui/FormField';
import { LifecycleBadge, RiskBadge, StatusBadge, SyntheticBadge } from '../components/ui/StatusBadge';
import { EvidenceRef, UncertaintyIndicator } from '../components/ui/Evidence';
import { Button } from '../components/ui/Button';
import { Tabs } from '../components/ui/Tabs';
import { Tooltip } from '../components/ui/Tooltip';
import { SimulatedActionDialog } from './SimulatedActionDialog';
import { ASSET_CLASSES, type AssetQuery, type AssetVM } from '../domain/viewModels';
import { LIFECYCLE, OUTCOME_META, parseOutcome, summarizeChecks } from '../domain/status';
import { projectAction } from '../domain/permissions';
import { SECTION_CAPS } from '../data/adapters/synthetic/syntheticAdapter';

const PAGE_SIZE = 25;
const CLASS_LABEL: Record<string, string> = {
  ENDPOINT: 'Endpoint', SERVER: 'Server', NETWORK_DEVICE: 'Network device', CLOUD_WORKLOAD: 'Cloud workload', IDENTITY_SERVICE: 'Identity service', APPLICATION: 'Application',
};

function evidenceSummary(a: AssetVM) {
  if (a.evidence.length === 0) return 'NOT_APPLICABLE_NONE';
  return summarizeChecks(a.evidence.map((e) => ({ id: e.id, kind: 'DETERMINISTIC' as const, status: e.integrity, required: true }))).outcome;
}

function queryFromRoute(route: Route): AssetQuery {
  const p = route.params;
  const page = Number.parseInt(p.get('page') ?? '1', 10);
  const allowed = (v: string | null, list: readonly string[]) => (v && list.includes(v) ? v : '');
  return {
    text: (p.get('q') ?? '').slice(0, 200),
    assetClass: allowed(p.get('class'), ASSET_CLASSES),
    lifecycle: allowed(p.get('status'), LIFECYCLE),
    evidence: allowed(p.get('evidence'), ['VERIFIED', 'INVALID', 'MISSING', 'UNAVAILABLE', 'PENDING', 'INDETERMINATE', 'NONE']),
    page: Number.isFinite(page) && page > 0 ? page : 1,
    pageSize: PAGE_SIZE,
  };
}

function toParams(q: AssetQuery): Record<string, string> {
  return { q: q.text, class: q.assetClass, status: q.lifecycle, evidence: q.evidence, page: q.page > 1 ? String(q.page) : '' };
}

function AssetList({ route }: { route: Route }) {
  const { adapter, scope, scenario } = useApp();
  const query = queryFromRoute(route);
  const [result, reload] = useView(() => adapter.listAssets(scope, query), [adapter, scope.actorId, scope.tenantId, scenario, JSON.stringify(query)]);
  const [registerOpen, setRegisterOpen] = useState(false);
  const update = (patch: Partial<AssetQuery>) => navigate(href('assets', null, toParams({ ...query, page: 1, ...patch })), { replace: true });
  const active = [query.text, query.assetClass, query.lifecycle, query.evidence].filter(Boolean).length;
  const register = projectAction(scope.actorId, 'CAP-04-01', 'manage');

  const cols: Column<AssetVM>[] = [
    {
      key: 'id', header: 'Asset', rowHeader: true, sortValue: (a) => a.id,
      render: (a) => (
        <a href={href('assets', a.id, toParams(query))} className="flex flex-col hover:underline">
          <span className="text-ink-1">{a.name}</span>
          <span className="mono text-[11px] text-ink-3">{a.id} · v{a.version}</span>
        </a>
      ),
    },
    { key: 'class', header: 'Class', sortValue: (a) => a.assetClass, render: (a) => <span className="text-ink-2">{CLASS_LABEL[a.assetClass] ?? 'Unrecognised class'}</span> },
    { key: 'status', header: 'Status', render: (a) => <LifecycleBadge status={a.lifecycle} /> },
    { key: 'alias', header: 'Current alias', render: (a) => <span className="mono whitespace-nowrap text-xs text-ink-2">{a.aliases.find((x) => !x.effectiveTo)?.value ?? '—'}</span> },
    {
      key: 'coll', header: 'Collector', render: (a) =>
        a.collectors.length ? (
          <span className="flex items-center gap-1.5 whitespace-nowrap text-xs text-ink-2">
            <Radio aria-hidden="true" size={12} /> {a.collectors[0]!.id}
          </span>
        ) : (
          <span className="text-xs text-ink-3">None linked</span>
        ),
    },
    {
      key: 'ev', header: 'Evidence integrity', render: (a) => {
        const s = evidenceSummary(a);
        return s === 'NOT_APPLICABLE_NONE' ? <span className="whitespace-nowrap text-xs text-ink-3">No references</span> : <StatusBadge status={s} context="Evidence integrity" />;
      },
    },
    { key: 'unc', header: 'ID uncertainty', render: (a) => <span className="text-xs text-ink-2">{a.identityUncertainty.level ? a.identityUncertainty.level.toLowerCase() : 'not assessed'}</span> },
    { key: 'crit', header: 'Criticality', render: (a) => <RiskBadge risk={a.criticality} /> },
  ];

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-xs text-ink-3">Asset inventory for tenant <span className="mono text-ink-2">{scope.tenantId}</span>. No network scanning or external discovery is performed.</p>
        <Button variant="primary" size="sm" icon={<Plus aria-hidden="true" size={14} />} disabledReason={register.allowed ? undefined : register.reason} onClick={() => setRegisterOpen(true)}>
          Register asset
        </Button>
      </div>
      <FilterBar
        label="Asset filters"
        activeCount={active}
        onReset={() => navigate(href('assets'), { replace: true })}
        summary={result.state === 'ready' || result.state === 'partial' ? `${result.data.total} of ${result.data.scopeTotal} synthetic assets in scope match` : undefined}
      >
        <SearchInput label="Search assets by name, ID, alias or collector" placeholder="Search name, ID, alias, collector" value={query.text} onChange={(v) => update({ text: v })} className="w-full sm:w-72" />
        <div className="w-full sm:w-44">
          <FormField label="Class">
            <Select value={query.assetClass} onChange={(e) => update({ assetClass: e.target.value })} options={[{ value: '', label: 'All classes' }, ...ASSET_CLASSES.map((c) => ({ value: c, label: CLASS_LABEL[c]! }))]} />
          </FormField>
        </div>
        <div className="w-full sm:w-44">
          <FormField label="Status">
            <Select value={query.lifecycle} onChange={(e) => update({ lifecycle: e.target.value })} options={[{ value: '', label: 'All statuses' }, ...LIFECYCLE.map((c) => ({ value: c, label: c.replace('_', ' ').toLowerCase() }))]} />
          </FormField>
        </div>
        <div className="w-full sm:w-48">
          <FormField label="Evidence integrity">
            <Select
              value={query.evidence}
              onChange={(e) => update({ evidence: e.target.value })}
              options={[
                { value: '', label: 'Any' },
                ...(['VERIFIED', 'INVALID', 'MISSING', 'UNAVAILABLE', 'PENDING', 'INDETERMINATE'] as const).map((o) => ({ value: o, label: `Has ${OUTCOME_META[o].label.toLowerCase()}` })),
                { value: 'NONE', label: 'No evidence references' },
              ]}
            />
          </FormField>
        </div>
      </FilterBar>
      <ViewStates result={result} reload={reload} deniedCapabilities={SECTION_CAPS.assets} emptyTitle="No permitted assets in this tenant" loadingLines={10}>
        {(page) =>
          page.items.length === 0 ? (
            <div className="rounded-lg border border-line p-6 text-center text-sm text-ink-2" data-state="no-match">
              No assets match the current filters. {page.scopeTotal} assets are in scope.
              <div className="mt-2">
                <Button size="sm" onClick={() => navigate(href('assets'), { replace: true })}>Clear filters</Button>
              </div>
            </div>
          ) : (
            <div className="flex flex-col gap-2">
              <DataTable caption={`Synthetic assets, page ${query.page}`} columns={cols} rows={page.items} rowKey={(a) => a.id} dense />
              <Pagination page={query.page} pageSize={PAGE_SIZE} total={page.total} onPageChange={(p) => navigate(href('assets', null, toParams({ ...query, page: p })), { replace: true })} label="Asset pages" />
            </div>
          )
        }
      </ViewStates>
      <SimulatedActionDialog
        open={registerOpen}
        onClose={() => setRegisterOpen(false)}
        title="Register asset (simulated)"
        capabilityId="CAP-04-01"
        operation="manage"
        targetId={scope.tenantId}
        askExpiry={false}
      />
    </div>
  );
}

function AssetDetail({ id, route }: { id: string; route: Route }) {
  const { adapter, scope, scenario } = useApp();
  const [result, reload] = useView(() => adapter.getAsset(scope, id), [adapter, scope.actorId, scope.tenantId, scenario, id]);
  const [tab, setTab] = useState('aliases');
  const back = href('assets', null, Object.fromEntries(route.params.entries()));
  return (
    <div className="flex flex-col gap-3">
      <a href={back} className="inline-flex items-center gap-1 self-start text-xs text-accent hover:underline">
        <ArrowLeft aria-hidden="true" size={13} /> Back to inventory (filters preserved)
      </a>
      <ViewStates result={result} reload={reload} deniedCapabilities={SECTION_CAPS.assets} loadingLines={8}>
        {(a) => (
          <div className="flex flex-col gap-4" data-asset={a.id}>
            <Card
              title={<span className="flex flex-wrap items-center gap-2">{a.name} <SyntheticBadge /></span>}
              subtitle={`${a.id} · version ${a.version} · owner ${a.owningOrgId} · updated ${a.updatedAt}`}
              actions={<LifecycleBadge status={a.lifecycle} />}
            >
              <dl className="grid grid-cols-1 gap-x-6 gap-y-2 text-xs sm:grid-cols-2 lg:grid-cols-4">
                <div><dt className="text-ink-3">Class</dt><dd className="text-ink-1">{CLASS_LABEL[a.assetClass] ?? 'Unrecognised class'}</dd></div>
                <div><dt className="text-ink-3">Origin</dt><dd className="text-ink-1">{a.origin.replace(/_/g, ' ').toLowerCase()}</dd></div>
                <div><dt className="text-ink-3">Criticality (operational)</dt><dd><RiskBadge risk={a.criticality} /></dd></div>
                <div>
                  <dt className="flex items-center gap-1 text-ink-3">
                    Identity uncertainty
                    <Tooltip label="About identity uncertainty" content="Describes confidence that the aliases refer to one asset over time. It is not an integrity or trust verdict." />
                  </dt>
                  <dd><UncertaintyIndicator value={a.identityUncertainty} /></dd>
                </div>
              </dl>
            </Card>
            <Card title="Asset detail">
              <Tabs
                label="Asset detail views"
                value={tab}
                onChange={setTab}
                items={[
                  {
                    id: 'aliases', label: `Aliases (${a.aliases.length})`,
                    content: (
                      <DataTable
                        caption="Alias history with effective times"
                        columns={[
                          { key: 'v', header: 'Alias', rowHeader: true, render: (x) => <span className="mono text-ink-1">{x.value}</span> },
                          { key: 'k', header: 'Kind', render: (x) => <span className="text-ink-2">{x.kind}</span> },
                          { key: 'f', header: 'Effective from', render: (x) => <span className="text-ink-2">{x.effectiveFrom}</span> },
                          { key: 't', header: 'Effective to', render: (x) => <span className="text-ink-2">{x.effectiveTo ?? 'current'}</span> },
                          { key: 'a', header: 'Asserted by', render: (x) => <span className="mono text-ink-2">{x.assertedBy}</span> },
                          { key: 'r', header: 'Revision', render: (x) => <span className="text-ink-2">r{x.revision}</span> },
                          { key: 'c', header: 'Conflict', render: (x) => (x.conflict ? <LifecycleBadge status="CONFLICT" /> : <span className="text-xs text-ink-3">None recorded</span>) },
                        ]}
                        rows={a.aliases}
                        rowKey={(x) => `${x.value}-${x.revision}`}
                        dense
                      />
                    ),
                  },
                  {
                    id: 'collectors', label: `Sources & collectors (${a.collectors.length})`,
                    content:
                      a.collectors.length === 0 ? (
                        <p className="text-xs text-ink-3">No collector or source association is recorded for this asset.</p>
                      ) : (
                        <ul className="flex flex-col gap-2">
                          {a.collectors.map((c) => (
                            <li key={c.id} className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-line px-3 py-2 text-xs">
                              <span className="flex flex-col">
                                <span className="mono text-ink-1">{c.id}</span>
                                <span className="text-ink-3">{c.kind} · enrollment {c.enrollmentRef} · sources {a.sources.join(', ') || 'none'}</span>
                              </span>
                              <span className="flex items-center gap-2">
                                <span className="text-ink-3">last delivery {c.lastDelivery ?? 'never'}</span>
                                <StatusBadge status={c.status} context="Collector delivery" />
                              </span>
                            </li>
                          ))}
                        </ul>
                      ),
                  },
                  {
                    id: 'evidence', label: `Evidence references (${a.evidence.length})`,
                    content:
                      a.evidence.length === 0 ? (
                        <p className="text-xs text-ink-3">No evidence references are linked. This is not a verified state.</p>
                      ) : (
                        <ul className="flex flex-col gap-2">
                          {a.evidence.map((e) => (
                            <li key={e.id}>
                              <EvidenceRef ev={e} />
                              {parseOutcome(e.integrity).unrecognized && (
                                <p className="mt-1 text-xs text-st-uncertain">Unrecognised integrity value was received and is displayed as Unknown.</p>
                              )}
                            </li>
                          ))}
                        </ul>
                      ),
                  },
                ]}
              />
            </Card>
          </div>
        )}
      </ViewStates>
    </div>
  );
}

export function AssetsSection({ route }: { route: Route }) {
  return route.detail ? <AssetDetail id={route.detail} route={route} /> : <AssetList route={route} />;
}
