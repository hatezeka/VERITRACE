import { inventoryFor } from '../domain/inventory';
import { HEALTH_STATUS } from '../domain/vocabulary';
import { decode, DecodeError } from '../api/decode';
import { DependencyStatus } from '../api/schemas';
import { Badge, LiveView, Mono, SectionHeader, UpstreamNotice, fmtTime, useLive, useStore } from '../ui/core';
import { Card } from '../../components/ui/Card';
import { DataTable } from '../../components/ui/DataTable';
import { Alert } from '../../components/ui/Alert';

const LABEL: Record<string, string> = {
  database: 'PostgreSQL', migrations: 'Schema migrations', signing_keys: 'Signing keys', jcs_backend: 'RFC 8785 canonicalization',
  registry: 'Registry upstream', chain_rpc: 'Chain RPC', contract_identity_pin: 'Contract identity pin', chain_trust: 'Chain trust pins',
};

function depStatus(v: unknown): string {
  try { return decode(DependencyStatus, v).status; } catch (e) { return e instanceof DecodeError ? 'UNRECOGNISED' : 'UNRECOGNISED'; }
}

function details(v: unknown): Array<[string, string]> {
  if (typeof v !== 'object' || v === null) return [];
  return Object.entries(v as Record<string, unknown>).filter(([k]) => k !== 'status').slice(0, 12)
    .map(([k, x]) => [k, typeof x === 'object' ? JSON.stringify(x).slice(0, 200) : String(x).slice(0, 200)]);
}

export function HealthLive() {
  const store = useStore();
  const load = useLive('health', (signal) => store.endpoints.systemHealth({ signal }), { cache: false });
  return (
    <div className="flex flex-col gap-4">
      <SectionHeader inv={inventoryFor('DASH-16')} />
      <LiveView load={load} what="system health">
        {(h) => {
          const reg = h.dependencies.registry as { declared_upstream_kind?: string } | undefined;
          return (
            <>
              <Alert tone={h.ready ? 'success' : 'error'} title={h.ready ? 'Ready' : 'Not ready'}>Profile <span className="font-mono">{h.profile}</span>, version <span className="font-mono">{h.version}</span>. {h.metrics_note}</Alert>
              {reg?.declared_upstream_kind && <UpstreamNotice kinds={new Set([reg.declared_upstream_kind])} />}
              <Card title="Dependencies" subtitle="Live readiness probe. Each dependency is reported on its own.">
                <DataTable caption="Dependencies" rows={Object.entries(h.dependencies)} rowKey={([k]) => k}
                  columns={[
                    { key: 'name', header: 'Dependency', rowHeader: true, render: ([k]) => LABEL[k] ?? k },
                    { key: 'status', header: 'Status', render: ([k, v]) => <span data-dependency={k}><Badge vocab={HEALTH_STATUS} value={depStatus(v)} context={LABEL[k] ?? k} /></span> },
                    { key: 'detail', header: 'Details', render: ([, v]) => <dl className="grid grid-cols-1 gap-x-3 text-[11.5px] sm:grid-cols-2">{details(v).map(([k, x]) => <div key={k} className="min-w-0"><dt className="inline text-ink-3">{k}: </dt><dd className="inline break-all text-ink-2">{x}</dd></div>)}</dl> },
                  ]} />
              </Card>
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                <Card title="Queues and lifecycle counts">
                  <DataTable caption="Counts by category and state" rows={h.counts} rowKey={(c) => `${c.category}:${c.state}`} dense
                    columns={[
                      { key: 'cat', header: 'Category', rowHeader: true, render: (c) => c.category },
                      { key: 'state', header: 'State', render: (c) => <span className="font-mono text-[12px]">{c.state}</span> },
                      { key: 'n', header: 'Count', render: (c) => c.n, className: 'text-right tabular-nums' },
                    ]} />
                </Card>
                <Card title="Audit chain">
                  <Badge vocab={HEALTH_STATUS} value={h.audit_chain.valid ? 'CURRENT' : 'DIFFERS_FROM_PIN'} context="Audit chain" />
                  <p className="mt-2 text-[13px] text-ink-2">{h.audit_chain.entries} entries; head <Mono value={h.audit_chain.head} short label="audit head" /></p>
                </Card>
              </div>
              <Card title="Recent work" subtitle="Newest 25 background jobs.">
                <DataTable caption="Recent work items" rows={h.work_recent} rowKey={(w) => `${w.kind}:${w.updated_at}:${w.state}`} dense
                  columns={[
                    { key: 'kind', header: 'Kind', rowHeader: true, render: (w) => <span className="font-mono text-[12px]">{w.kind}</span> },
                    { key: 'state', header: 'State', render: (w) => <span className="font-mono text-[12px]">{w.state}</span> },
                    { key: 'att', header: 'Attempts', render: (w) => w.attempts, className: 'text-right' },
                    { key: 'err', header: 'Last error', render: (w) => <span className="text-[12px] text-ink-2">{w.last_error ?? '—'}</span> },
                    { key: 'upd', header: 'Updated', render: (w) => <span className="text-[12px]">{fmtTime(w.updated_at)}</span> },
                  ]} />
              </Card>
            </>
          );
        }}
      </LiveView>
    </div>
  );
}
