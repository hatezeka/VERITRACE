/**
 * DASH-16 System Health (M24; CAP-24-01..04) over SYNTHETIC, fixture-declared observations.
 *
 * No component is probed, contacted, restarted or reconfigured. The effective state follows a
 * deterministic precedence (effectiveHealth): NOT_CONFIGURED → NO_TELEMETRY → malformed/future
 * timestamp (UNKNOWN) → STALE → reported status. Missing or stale telemetry is never healthy. There is
 * no aggregate health score. Component health is not proof and not authorization (CAP-24-02).
 */
import { useState } from 'react';
import { Activity, ArrowLeft } from 'lucide-react';
import { useApp } from '../app/AppContext';
import { useView } from '../app/useView';
import { href, type Route } from '../app/router';
import { ViewStates } from '../components/ViewStates';
import { Card } from '../components/ui/Card';
import { DataTable } from '../components/ui/DataTable';
import { Button } from '../components/ui/Button';
import { Alert } from '../components/ui/Alert';
import { SyntheticBadge } from '../components/ui/StatusBadge';
import { KeyValue, TokenBadge } from '../components/forensic/Forensic';
import { A04BasisChip, A04Boundary, ExportControls } from '../components/a04/A04';
import { SimulatedActionDialog } from './SimulatedActionDialog';
import { A04_CAPS, HEALTH_EFFECTIVE, HEALTH_STATUS, effectiveHealth, formatAge } from '../domain/a04';
import { projectAction } from '../domain/permissions';
import { REPORT_DISCLAIMER, toCsv } from '../domain/a04/exports';
import type { ServiceHealthVM, SystemHealthVM } from '../domain/a04ViewModels';

const SLUG = 'system-health';

/** Section owning the module a service supports (navigation only; the destination applies its own scope). */
const SERVICE_SECTION: Record<string, string> = {
  'SVC-SYN-VAULT': 'evidence-vault',
  'SVC-SYN-COLLECTOR-02': 'soc',
  'SVC-SYN-REGISTRY': 'registry',
  'SVC-SYN-CHAIN': 'registry',
  'SVC-SYN-BCBCTI': 'threat-intelligence',
  'SVC-SYN-ML': 'artificial-intelligence',
  'SVC-SYN-NLP': 'artificial-intelligence',
  'SVC-SYN-LLM': 'artificial-intelligence',
  'SVC-SYN-OUTBOX': 'registry',
};

function EffectiveBadge({ s, now }: { s: ServiceHealthVM; now: string }) {
  const e = effectiveHealth(s, now);
  return <span data-service-state={e.state}><TokenBadge vocab={HEALTH_EFFECTIVE} value={e.state} context={`${s.name} state`} /></span>;
}

const healthCsv = (d: SystemHealthVM) => toCsv(
  [{ key: 'id', label: 'service' }, { key: 'name', label: 'name' }, { key: 'effective', label: 'effective_state' }, { key: 'reported', label: 'reported_status' }, { key: 'observed', label: 'last_observed_at' }, { key: 'age', label: 'age' }, { key: 'basis', label: 'basis' }],
  d.services.map((s) => {
    const e = effectiveHealth(s, d.observedAt);
    return { id: s.id, name: s.name, effective: e.state, reported: typeof s.reportedStatus === 'string' ? s.reportedStatus : '', observed: s.lastObservedAt ?? '', age: formatAge(e.ageSeconds), basis: s.basis };
  }),
  [REPORT_DISCLAIMER, `fixture observation time ${d.observedAt} · projection ${d.projection}`],
);

function Overview({ d }: { d: SystemHealthVM }) {
  const counts = new Map<string, number>();
  for (const s of d.services) {
    const k = effectiveHealth(s, d.observedAt).state;
    counts.set(k, (counts.get(k) ?? 0) + 1);
  }
  return (
    <div className="flex flex-col gap-3">
      <p className="text-xs text-ink-2" data-testid="health-projection" data-projection={d.projection}>
        {d.projection === 'FULL' ? 'Full component projection.' : 'Recovery and continuity projection only (CAP-24-04): other components are outside this scope and are not counted.'} Fixture observation time {d.observedAt}.
      </p>
      <ul className="flex flex-wrap gap-2" aria-label="Components by effective state (counts, not a score)" data-testid="health-counts">
        {HEALTH_EFFECTIVE.values.filter((v) => counts.has(v)).map((v) => (
          <li key={v} className="flex items-center gap-1.5 rounded-md border border-line px-2 py-1 text-xs" data-count-state={v}>
            <TokenBadge vocab={HEALTH_EFFECTIVE} value={v} context="Effective state" /><span className="tabular-nums text-ink-1">{counts.get(v)}</span>
          </li>
        ))}
      </ul>
      <DataTable caption="Components (synthetic fixture-declared observations)" captionVisible dense rows={d.services} rowKey={(s) => s.id} columns={[
        { key: 'n', header: 'Component', rowHeader: true, render: (s) => <a className="text-accent hover:underline" href={href(SLUG, s.id)} data-service-link={s.id}>{s.name}</a> },
        { key: 'k', header: 'Kind', render: (s) => <span className="text-ink-2">{s.kind} · {s.module}</span> },
        { key: 'e', header: 'Effective state', render: (s) => <EffectiveBadge s={s} now={d.observedAt} /> },
        { key: 'r', header: 'Reported status', render: (s) => (s.reportedStatus === null ? <span className="text-ink-3">none</span> : <TokenBadge vocab={HEALTH_STATUS} value={s.reportedStatus} context="Reported status" />) },
        { key: 'o', header: 'Last observation', render: (s) => <span className="whitespace-nowrap text-ink-2">{formatAge(effectiveHealth(s, d.observedAt).ageSeconds)}</span> },
        { key: 'b', header: 'Basis', render: (s) => <A04BasisChip basis={s.basis} /> },
      ]} />
      <Card title="Recovery and continuity">
        <ul className="flex flex-col gap-1 text-xs" data-testid="recovery-items">
          {d.recovery.map((r) => <li key={r.id} className="flex flex-wrap gap-2 border-l-2 border-line pl-2" data-recovery={r.id}><span className="mono text-ink-1">{r.id}</span><span className="text-ink-3">{r.kind}</span><span className="font-semibold text-ink-2">{r.state}</span><span className="text-ink-3">{r.at ?? 'never'}</span><span className="text-ink-2">{r.note}</span><A04BasisChip basis="FIXTURE_DECLARED" /></li>)}
        </ul>
      </Card>
      <ul className="list-disc pl-5 text-xs text-ink-2">{d.notes.map((n) => <li key={n}>{n}</li>)}</ul>
      <ExportControls name="system-health-snapshot" content={() => ({ kind: 'A04 synthetic system health snapshot (prototype)', observedAt: d.observedAt, projection: d.projection, services: d.services.map((s) => ({ ...s, effective: effectiveHealth(s, d.observedAt) })), recovery: d.recovery })} csv={() => healthCsv(d)} printTitle="System health snapshot" printBody={() => <ul className="flex flex-col gap-0.5">{d.services.map((s) => <li key={s.id}>{s.name}: {effectiveHealth(s, d.observedAt).state}</li>)}</ul>} />
    </div>
  );
}

type SimAction = { cap: string; op: 'request'; label: string };
const ACTIONS: SimAction[] = [
  { cap: 'CAP-24-02', op: 'request', label: 'Request diagnostic review' },
  { cap: 'CAP-24-04', op: 'request', label: 'Request restore validation' },
];

function ServiceDetail({ s, d }: { s: ServiceHealthVM; d: SystemHealthVM }) {
  const { scope } = useApp();
  const [action, setAction] = useState<SimAction | null>(null);
  const e = effectiveHealth(s, d.observedAt);
  const owner = SERVICE_SECTION[s.id];
  return (
    <div className="flex flex-col gap-3 text-xs" data-service={s.id} data-service-state={e.state}>
      <dl className="grid grid-cols-1 gap-x-6 gap-y-2 sm:grid-cols-2 lg:grid-cols-4">
        <KeyValue label="Effective state"><TokenBadge vocab={HEALTH_EFFECTIVE} value={e.state} context="Effective state" /></KeyValue>
        <KeyValue label="Reported status">{s.reportedStatus === null ? 'none' : <TokenBadge vocab={HEALTH_STATUS} value={s.reportedStatus} context="Reported status" />}</KeyValue>
        <KeyValue label="Last observation">{s.lastObservedAt ?? 'never'} ({formatAge(e.ageSeconds)})</KeyValue>
        <KeyValue label="Freshness bound">{s.staleAfterSeconds} s</KeyValue>
        <KeyValue label="Configuration">{s.configuration === 'NOT_CONFIGURED' ? 'Not configured' : 'Configured (synthetic)'}</KeyValue>
        <KeyValue label="Kind · module">{s.kind} · {s.module}</KeyValue>
        <KeyValue label="Basis"><A04BasisChip basis={s.basis} /></KeyValue>
        <KeyValue label="Related section">{owner ? <a className="text-accent hover:underline" href={href(owner)} data-related-section={owner}>{owner}</a> : '—'}</KeyValue>
      </dl>
      <p className="text-ink-2">{s.detail}</p>
      <p className="text-ink-3">{HEALTH_EFFECTIVE.meta[e.state].description}</p>
      {(e.state === 'STALE' || e.state === 'NO_TELEMETRY' || e.state === 'UNKNOWN') && <Alert tone="warning" title="Not shown as healthy">The current state of this component is not known from fresh telemetry. Nothing is inferred from an older or missing report.</Alert>}
      {s.dependsOn.length > 0 && (
        <p className="flex flex-wrap items-center gap-2"><span className="text-ink-3">Depends on:</span>{s.dependsOn.map((dep) => <a key={dep} className="mono text-accent hover:underline" href={href(SLUG, dep)}>{dep}</a>)}</p>
      )}
      <Card title="Metrics" level={3}>
        {s.metrics.length === 0 ? <p className="text-ink-3">No metric is available for this component.</p> : (
          <ul className="flex flex-col gap-1">{s.metrics.map((m) => <li key={m.name} className="flex flex-wrap items-center gap-2"><A04BasisChip basis={m.basis} /><span className="text-ink-2">{m.name}: {m.value}</span></li>)}</ul>
        )}
      </Card>
      <Card title="Observation history" level={3}>
        {s.history.length === 0 ? <p className="text-ink-3">No observation has been recorded.</p> : <ol className="flex flex-col gap-1">{s.history.map((h, i) => <li key={i} className="flex flex-wrap gap-2 border-l-2 border-line pl-2"><span className="text-ink-3">{h.at}</span><span className="font-semibold text-ink-2">{h.status}</span><span className="text-ink-1">{h.note}</span></li>)}</ol>}
      </Card>
      {s.limitations.length > 0 && <ul className="list-disc pl-5 text-ink-2">{s.limitations.map((l) => <li key={l}>{l}</li>)}</ul>}
      <Card title="Operations (simulated requests only)" level={3}>
        <div className="flex flex-wrap gap-2">
          {ACTIONS.map((a) => {
            const p = projectAction(scope.actorId, a.cap, a.op);
            return <Button key={a.cap} size="sm" disabledReason={p.allowed ? undefined : p.reason} onClick={() => setAction(a)} data-health-action={a.cap}>{a.label} (simulated)</Button>;
          })}
        </div>
        <p className="mt-2 text-ink-3">Restart, container, database, Registry, chain, credential and security-response actions do not exist in this prototype. A request only records a simulated intent.</p>
        {action && <SimulatedActionDialog open onClose={() => setAction(null)} title={`${action.label}: ${s.name} (simulated)`} capabilityId={action.cap} operation={action.op} targetId={s.id} askExpiry={false} />}
      </Card>
    </div>
  );
}

function HealthView({ id }: { id: string | null }) {
  const { adapter, scope, scenario } = useApp();
  const [result, reload] = useView(() => adapter.getSystemHealth(scope), [adapter, scope.actorId, scope.tenantId, scenario]);
  const prov = result.state === 'loading' ? { mode: 'SYNTHETIC' as const, fixtureSet: 'A04-FIX-v1', adapter: 'synthetic' } : result.provenance;
  return (
    <ViewStates result={result} reload={reload} deniedCapabilities={[...A04_CAPS.health]} loadingLines={8}>
      {(d) => {
        if (!id) return <Overview d={d} />;
        const s = d.services.find((x) => x.id === id);
        // A service outside the projection and a non-existent identifier render identically.
        if (!s) return <ViewStates result={{ state: 'denied', provenance: prov }} reload={reload} deniedCapabilities={[...A04_CAPS.health]}>{() => null}</ViewStates>;
        return <Card title={<span className="flex flex-wrap items-center gap-2"><Activity aria-hidden="true" size={15} />{s.name} <SyntheticBadge /></span>}><ServiceDetail s={s} d={d} /></Card>;
      }}
    </ViewStates>
  );
}

export function SystemHealthSection({ route }: { route: Route }) {
  return (
    <div className="flex flex-col gap-3">
      {route.detail ? (
        <a href={href(SLUG)} className="inline-flex items-center gap-1 self-start text-xs text-accent hover:underline"><ArrowLeft aria-hidden="true" size={13} /> Back to System Health</a>
      ) : (
        <A04Boundary>All health values are fixture-declared synthetic observations. No component is probed, contacted or changed. Missing or stale telemetry is never shown as healthy, and there is no aggregate health score.</A04Boundary>
      )}
      <HealthView id={route.detail ?? null} />
    </div>
  );
}
