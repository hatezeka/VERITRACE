/**
 * DASH-06 SOC (M13, M14; CAP-13-01/02, CAP-14-01/02; SM-08, SM-06) over SYNTHETIC fixtures.
 *
 * No SOC/SIEM processing engine is connected. Rule results, alerts and health are fixture values.
 * An alert is a detection signal; it does not establish that an attack occurred. Parser lag,
 * unavailable source health and query errors are kept separate from a true no-match. Alert
 * transitions are simulated requests; no response action is executed.
 */
import { useState } from 'react';
import { ArrowLeft, ArrowRight, Radar } from 'lucide-react';
import { useApp } from '../app/AppContext';
import { useView } from '../app/useView';
import { href, navigate, type Route } from '../app/router';
import { ViewStates } from '../components/ViewStates';
import { Card } from '../components/ui/Card';
import { DataTable } from '../components/ui/DataTable';
import { FilterBar } from '../components/ui/FilterBar';
import { Input, SearchInput, Select } from '../components/ui/Input';
import { FormField } from '../components/ui/FormField';
import { Button } from '../components/ui/Button';
import { Alert } from '../components/ui/Alert';
import { SyntheticBadge } from '../components/ui/StatusBadge';
import { SimulatedActionDialog } from './SimulatedActionDialog';
import { GapList, KeyValue, SeverityBadge, TokenBadge } from '../components/forensic/Forensic';
import { DeterministicPrecedence, RiskPanel, SyntheticBoundary, TrustVectorPanel, ViewNav } from '../components/a03/A03';
import { ALERT_STATE, GAP_STATE, parseToken } from '../domain/forensics';
import { CLOCK_QUALITY, DETECTION_FAMILY, PARSE_STATE, QUERY_COVERAGE, RULE_RESULT, SM08_TRANSITIONS, SOURCE_HEALTH } from '../domain/a03';
import type { SocAlertVM, SocEventVM, SocObservationsVM, SocQuery, SocRuleVM, SocSourceHealthVM } from '../domain/a03ViewModels';
import { findGrant, projectAction } from '../domain/permissions';
import { A03_CAPS, hasA03Projection } from '../domain/a03Capabilities';

const SLUG = 'soc';
const VIEWS = ['alerts', 'events', 'gaps', 'sources'] as const;
type SocView = (typeof VIEWS)[number];
const LIST_KEYS = ['view', 'q', 'asset', 'rule', 'from', 'to', 'stream', 'status', 'gap', 'ingestion'];

export function socQueryFromParams(p: URLSearchParams): SocQuery {
  const allowed = (v: string | null, list: readonly string[]) => (v && list.includes(v) ? v : '');
  const date = (v: string | null) => (v && /^\d{4}-\d{2}-\d{2}$/.test(v) && !Number.isNaN(Date.parse(v)) ? v : '');
  const id = (v: string | null) => (v ?? '').match(/^[A-Z0-9-]{3,60}$/)?.[0] ?? '';
  return {
    text: (p.get('q') ?? '').slice(0, 200),
    asset: id(p.get('asset')),
    rule: id(p.get('rule')),
    from: date(p.get('from')),
    to: date(p.get('to')),
    stream: (p.get('stream') ?? '').match(/^[a-z0-9./-]{1,60}$/)?.[0] ?? '',
    status: allowed(p.get('status'), [...ALERT_STATE.values, 'UNRECOGNISED']),
    gap: allowed(p.get('gap'), ['WITH_OPEN_GAP', 'NO_OPEN_GAP']),
    ingestion: allowed(p.get('ingestion'), SOURCE_HEALTH.values),
  };
}
const toParams = (q: SocQuery, view: string): Record<string, string> => ({ view, q: q.text, asset: q.asset, rule: q.rule, from: q.from, to: q.to, stream: q.stream, status: q.status, gap: q.gap, ingestion: q.ingestion });

function parseView(p: URLSearchParams): SocView {
  const v = p.get('view');
  return (VIEWS as readonly string[]).includes(v ?? '') ? (v as SocView) : 'alerts';
}

function CoverageNotice({ data, matches }: { data: SocObservationsVM; matches: number }) {
  const cov = parseToken(QUERY_COVERAGE, data.coverage).value;
  const trueNoMatch = matches === 0 && cov === 'COMPLETE';
  return (
    <div className="flex flex-col gap-1 rounded-md border border-line px-3 py-2 text-xs" data-testid="coverage" data-coverage={cov ?? 'UNRECOGNISED'}>
      <span className="flex flex-wrap items-center gap-2">
        <span className="font-semibold text-ink-1">Observation window</span>
        <span className="text-ink-2">{data.window.from} → {data.window.to}</span>
        <TokenBadge vocab={QUERY_COVERAGE} value={data.coverage} context="Query coverage" />
      </span>
      <span className="text-ink-2">{data.coverageNote}</span>
      {matches === 0 && (
        <span className="font-semibold text-ink-1" data-testid="no-match-kind" data-kind={trueNoMatch ? 'TRUE_NO_MATCH' : 'NOT_A_TRUE_NEGATIVE'}>
          {trueNoMatch ? 'No match within complete coverage for this window and scope.' : 'No match, but coverage is incomplete: this is not a true negative.'}
        </span>
      )}
    </div>
  );
}

const ruleName = (rules: SocRuleVM[], id: string) => rules.find((r) => r.id === id);

function AlertsTable({ data, query }: { data: SocObservationsVM; query: SocQuery }) {
  if (data.alerts.length === 0) return <p className="rounded-lg border border-line p-4 text-center text-sm text-ink-2" data-state="no-match">No alerts match the current filters.</p>;
  return (
    <DataTable caption="Synthetic alerts (SM-08)" dense rows={data.alerts} rowKey={(a) => a.id} initialSort={{ key: 'w', dir: 'desc' }} columns={[
      { key: 'id', header: 'Alert', rowHeader: true, sortValue: (a) => a.id, render: (a) => (
        <a href={href(SLUG, a.id, toParams(query, 'alerts'))} className="mono text-accent hover:underline" data-alert-link={a.id}>{a.id}</a>
      ) },
      { key: 's', header: 'State', render: (a) => <TokenBadge vocab={ALERT_STATE} value={a.state} context="Alert state" /> },
      { key: 'r', header: 'Rule (synthetic)', render: (a) => {
        const r = ruleName(data.rules, a.ruleId);
        return <span className="flex flex-col"><span className="mono text-[11px] text-ink-2">{a.ruleId} v{a.ruleVersion}</span>{r && <span className="text-[11px] text-ink-3">{parseToken(DETECTION_FAMILY, r.family).value ? DETECTION_FAMILY.meta[parseToken(DETECTION_FAMILY, r.family).value!].label : 'Unrecognised family'}</span>}</span>;
      } },
      { key: 'sev', header: 'Severity', render: (a) => <SeverityBadge severity={a.severity} /> },
      { key: 'in', header: 'Inputs', render: (a) => <span className="text-xs text-ink-2">{a.inputEvents.length} event(s){a.duplicateObservations ? ` · ${a.duplicateObservations} duplicate obs.` : ''}{a.gapIds.length ? ` · ${a.gapIds.length} gap` : ''}</span> },
      { key: 'c', header: 'Case', render: (a) => (a.incidentId ? <a className="mono text-[11px] text-accent hover:underline" href={href('incident-management', a.incidentId)}>{a.incidentId}</a> : <span className="text-ink-3">—</span>) },
      { key: 'w', header: 'Window end', sortValue: (a) => a.window.to, render: (a) => <span className="whitespace-nowrap text-ink-2">{a.window.to}</span> },
    ]} />
  );
}

function EventsTable({ data, query }: { data: SocObservationsVM; query: SocQuery }) {
  if (data.events.length === 0) return <p className="rounded-lg border border-line p-4 text-center text-sm text-ink-2" data-state="no-match">No event revisions match the current filters.</p>;
  return (
    <DataTable caption="Normalized event revisions (synthetic)" dense rows={data.events} rowKey={(e) => `${e.id}@${e.revision}`} initialSort={{ key: 't', dir: 'desc' }} columns={[
      { key: 'id', header: 'Event revision', rowHeader: true, sortValue: (e) => e.id, render: (e) => <a href={href(SLUG, e.id, toParams(query, 'events'))} className="mono text-accent hover:underline" data-event-link={e.id}>{e.id} r{e.revision}</a> },
      { key: 'src', header: 'Stream / epoch', render: (e) => <span className="mono text-[11px] text-ink-2">{e.stream} · {e.epoch}{e.sequence !== null ? ` · #${e.sequence}` : ''}</span> },
      { key: 'cat', header: 'Category / action', render: (e) => <span className="text-xs text-ink-2">{e.category} · {e.action ?? <em className="text-ink-3">null</em>} · {e.result ?? <em className="text-ink-3">null</em>}</span> },
      { key: 'p', header: 'Parse', render: (e) => <TokenBadge vocab={PARSE_STATE} value={e.parse} context="Parse state" /> },
      { key: 'clk', header: 'Clock', render: (e) => <TokenBadge vocab={CLOCK_QUALITY} value={e.clock} context="Clock" /> },
      { key: 'r', header: 'Rule results', render: (e) => <span className="text-xs text-ink-2">{e.ruleResults.length ? e.ruleResults.map((r) => `${r.ruleId.replace('RULE-SYN-', '')}: ${String(r.result).toLowerCase()}`).join(' · ') : 'none evaluated'}</span> },
      { key: 't', header: 'Receipt time', sortValue: (e) => e.receiptTime, render: (e) => <span className="whitespace-nowrap text-ink-2">{e.receiptTime}</span> },
    ]} />
  );
}

function HealthTimeline({ s }: { s: SocSourceHealthVM }) {
  return (
    <div className="flex flex-col gap-1" data-source={s.sourceId}>
      <p className="text-xs text-ink-2"><span className="mono text-ink-1">{s.sourceId}</span> · {s.stream} · epoch {s.epoch} · asset {s.assetId ? <a className="mono text-accent hover:underline" href={href('assets', s.assetId)}>{s.assetId}</a> : '—'} · last checked {s.lastChecked ?? 'never'}</p>
      <ol className="flex flex-col gap-1">
        {s.timeline.map((t, i) => (
          <li key={i} className="flex flex-wrap items-center gap-2 border-l-2 border-line pl-2 text-xs">
            <TokenBadge vocab={SOURCE_HEALTH} value={t.state} context="Source health" />
            <span className="text-ink-3">{t.from} → {t.to}</span>
            <span className="text-ink-2">{t.note}</span>
          </li>
        ))}
      </ol>
    </div>
  );
}

function SocOverview({ route }: { route: Route }) {
  const { adapter, scope, scenario } = useApp();
  const query = socQueryFromParams(route.params);
  const view = parseView(route.params);
  const [result, reload] = useView(() => adapter.getSocObservations(scope, query), [adapter, scope.actorId, scope.tenantId, scenario, JSON.stringify(query)]);
  const update = (patch: Partial<SocQuery>) => navigate(href(SLUG, null, toParams({ ...query, ...patch }, view)), { replace: true });
  const active = Object.entries(toParams(query, view)).filter(([k, v]) => k !== 'view' && v).length;
  const canEvents = hasA03Projection(scope.actorId, A03_CAPS.socEvents);
  const canAlerts = hasA03Projection(scope.actorId, A03_CAPS.socAlerts);
  const canGaps = hasA03Projection(scope.actorId, A03_CAPS.socGaps);
  const firstAllowed = (['alerts', 'events', 'gaps'] as const).find((v) => (v === 'alerts' ? canAlerts : v === 'events' ? canEvents : canGaps));
  const effective: SocView = view === 'alerts' && !canAlerts && firstAllowed ? firstAllowed : view;
  return (
    <div className="flex flex-col gap-3">
      <SyntheticBoundary>No SOC/SIEM processing engine is connected. Rules are synthetic <span className="mono">RULE-SYN-*</span> identifiers grouped by the canonical detection families. An alert is a detection signal, not proof that an attack occurred.</SyntheticBoundary>
      <ViewNav label="SOC views" active={effective} items={[
        { id: 'alerts', label: 'Alerts', to: href(SLUG, null, toParams(query, 'alerts')), hidden: !canAlerts },
        { id: 'events', label: 'Event revisions', to: href(SLUG, null, toParams(query, 'events')), hidden: !canEvents },
        { id: 'gaps', label: 'Gaps', to: href(SLUG, null, toParams(query, 'gaps')), hidden: !canGaps },
        { id: 'sources', label: 'Source health', to: href(SLUG, null, toParams(query, 'sources')), hidden: !canGaps && !canEvents },
      ]} />
      <FilterBar label="SOC filters" activeCount={active} onReset={() => navigate(href(SLUG, null, { view: effective }), { replace: true })}
        summary={result.state === 'ready' || result.state === 'partial' ? `${result.data.alerts.length} alerts · ${result.data.events.length} events · ${result.data.gaps.length} gaps match (scope: ${result.data.scopeTotals.alerts}/${result.data.scopeTotals.events}/${result.data.scopeTotals.gaps})` : undefined}>
        <SearchInput label="Search SOC records by ID, actor or raw text" placeholder="ID, actor, raw text" value={query.text} onChange={(v) => update({ text: v })} className="w-full sm:w-64" />
        <div className="w-full sm:w-40"><FormField label="Asset"><Select value={query.asset} onChange={(e) => update({ asset: e.target.value })} options={[{ value: '', label: 'Any asset' }, ...['AST-SYN-0017', 'AST-SYN-0031', 'AST-SYN-0042'].map((a) => ({ value: a, label: a }))]} /></FormField></div>
        <div className="w-full sm:w-52"><FormField label="Rule (synthetic)"><Select value={query.rule} onChange={(e) => update({ rule: e.target.value })} options={[{ value: '', label: 'Any rule' }, ...['RULE-SYN-AUTH-BURST', 'RULE-SYN-PRIV-CHANGE', 'RULE-SYN-VOLUME', 'RULE-SYN-INTEGRITY-REREAD', 'RULE-SYN-SEQ-GAP', 'RULE-SYN-IOC-MATCH'].map((r) => ({ value: r, label: r }))]} /></FormField></div>
        <div className="w-full sm:w-40"><FormField label="Stream / epoch"><Select value={query.stream} onChange={(e) => update({ stream: e.target.value })} options={[{ value: '', label: 'Any stream' }, ...['idp-01/auth', 'fw-01/conn', 'edge-02/auth'].map((s) => ({ value: s, label: s }))]} /></FormField></div>
        <div className="w-full sm:w-36"><FormField label="Alert status"><Select value={query.status} onChange={(e) => update({ status: e.target.value })} options={[{ value: '', label: 'Any' }, ...ALERT_STATE.values.map((s) => ({ value: s, label: ALERT_STATE.meta[s].label })), { value: 'UNRECOGNISED', label: 'Unrecognised value' }]} /></FormField></div>
        <div className="w-full sm:w-40"><FormField label="Gap"><Select value={query.gap} onChange={(e) => update({ gap: e.target.value })} options={[{ value: '', label: 'Any' }, { value: 'WITH_OPEN_GAP', label: 'Open gap in stream' }, { value: 'NO_OPEN_GAP', label: 'No open gap' }]} /></FormField></div>
        <div className="w-full sm:w-40"><FormField label="Ingestion (now)"><Select value={query.ingestion} onChange={(e) => update({ ingestion: e.target.value })} options={[{ value: '', label: 'Any' }, ...SOURCE_HEALTH.values.map((s) => ({ value: s, label: SOURCE_HEALTH.meta[s].label }))]} /></FormField></div>
        <div className="w-full sm:w-36"><FormField label="From"><Input type="date" value={query.from} onChange={(e) => update({ from: e.target.value })} /></FormField></div>
        <div className="w-full sm:w-36"><FormField label="To"><Input type="date" value={query.to} onChange={(e) => update({ to: e.target.value })} /></FormField></div>
      </FilterBar>
      <ViewStates result={result} reload={reload} deniedCapabilities={[...A03_CAPS.soc]} emptyTitle="No permitted SOC observations" emptyBody={<p>The observation window has no permitted results for this simulated role and tenant. Coverage is not established by an empty result.</p>} loadingLines={8}>
        {(data) => {
          const matches = effective === 'alerts' ? data.alerts.length : effective === 'events' ? data.events.length : effective === 'gaps' ? data.gaps.length : data.sources.length;
          return (
            <div className="flex flex-col gap-3">
              <CoverageNotice data={data} matches={matches} />
              {effective === 'alerts' && (canAlerts ? <AlertsTable data={data} query={query} /> : <ProjectionNote what="alerts" />)}
              {effective === 'events' && (canEvents ? <EventsTable data={data} query={query} /> : <ProjectionNote what="event revisions" />)}
              {effective === 'gaps' && (canGaps ? (
                <div className="flex flex-col gap-2">
                  <GapList gaps={data.gaps} caption="Observable sequence gaps (SM-06)" />
                  <ul className="flex flex-wrap gap-2 text-xs">{data.gaps.map((g) => <li key={g.id}><a className="mono text-accent hover:underline" href={href(SLUG, g.id, toParams(query, 'gaps'))}>{g.id}: expectation and health</a></li>)}</ul>
                </div>
              ) : <ProjectionNote what="gaps" />)}
              {effective === 'sources' && (
                <Card title="Source health timelines" subtitle="Fixture-declared states. No collector heartbeat values are measured or shown.">
                  {data.sources.length ? <div className="flex flex-col gap-3">{data.sources.map((s) => <HealthTimeline key={s.sourceId} s={s} />)}</div> : <p className="text-xs text-ink-3">Source health was not loaded in this projection.</p>}
                </Card>
              )}
            </div>
          );
        }}
      </ViewStates>
    </div>
  );
}

function ProjectionNote({ what }: { what: string }) {
  return <p className="rounded-lg border border-line p-4 text-sm text-ink-2" data-testid="projection-note">The simulated role has no projection of SOC {what}. Frontend projection is not enforcement.</p>;
}

function AlertTransitions({ alert }: { alert: SocAlertVM }) {
  const { scope } = useApp();
  const [active, setActive] = useState<{ to: string; op: 'manage' | 'adjudicate' } | null>(null);
  const state = parseToken(ALERT_STATE, alert.state).value;
  if (!state) return <Alert tone="warning" title="Unrecognised alert state">The supplied state is not an SM-08 value, so no transition is offered. Nothing is inferred.</Alert>;
  const ts = SM08_TRANSITIONS.filter((t) => t.from === state);
  return (
    <div className="flex flex-col gap-2" data-testid="alert-transitions">
      <p className="text-xs text-ink-2">SM-08 transitions from <strong>{ALERT_STATE.meta[state].label}</strong>. Each is a simulated request: the alert does not change and no security-response action is executed.</p>
      {ts.length === 0 ? <p className="text-xs text-ink-3">No SM-08 transition leaves this state.</p> : (
        <ul className="flex flex-col gap-1.5">
          {ts.map((t) => {
            const op = t.operations.find((o) => findGrant(scope.actorId, t.capabilityId, o)) ?? t.operations[0]!;
            const proj = projectAction(scope.actorId, t.capabilityId, op);
            return (
              <li key={t.to} className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-line px-3 py-1.5 text-xs" data-transition={`${t.from}->${t.to}`} data-allowed={proj.allowed ? 'true' : 'false'}>
                <span className="flex flex-wrap items-center gap-1.5">
                  <TokenBadge vocab={ALERT_STATE} value={t.from} /><ArrowRight aria-hidden="true" size={13} className="text-ink-3" /><TokenBadge vocab={ALERT_STATE} value={t.to} />
                  <span className="text-ink-3">{t.guard}</span>
                  <span className="mono text-ink-3">{t.capabilityId} · {op}</span>
                </span>
                <Button size="sm" disabledReason={proj.allowed ? undefined : proj.reason} onClick={() => setActive({ to: t.to, op })}>Request transition</Button>
              </li>
            );
          })}
        </ul>
      )}
      {active && <SimulatedActionDialog open onClose={() => setActive(null)} title={`Request ${state} → ${active.to} (simulated)`} capabilityId="CAP-14-01" operation={active.op} targetId={alert.id} askExpiry={false} />}
    </div>
  );
}

function EventCard({ e, rules }: { e: SocEventVM; rules: SocRuleVM[] }) {
  return (
    <div className="flex flex-col gap-3" data-event={e.id}>
      <dl className="grid grid-cols-1 gap-x-6 gap-y-2 text-xs sm:grid-cols-2 lg:grid-cols-4">
        <KeyValue label="Revision">r{e.revision}</KeyValue>
        <KeyValue label="Source / stream / epoch"><span className="mono">{e.sourceId} · {e.stream} · {e.epoch}</span></KeyValue>
        <KeyValue label="Sequence">{e.sequence ?? <em>null</em>}</KeyValue>
        <KeyValue label="Asset">{e.assetId ? <a className="mono text-accent hover:underline" href={href('assets', e.assetId)}>{e.assetId}</a> : <em>null</em>}</KeyValue>
        <KeyValue label="Original time (source claim)">{e.originalTime ?? <em>null — not supplied</em>}</KeyValue>
        <KeyValue label="Collector receipt time">{e.receiptTime}</KeyValue>
        <KeyValue label="Clock qualification"><TokenBadge vocab={CLOCK_QUALITY} value={e.clock} context="Clock" /></KeyValue>
        <KeyValue label="Parse"><TokenBadge vocab={PARSE_STATE} value={e.parse} context="Parse" /></KeyValue>
        <KeyValue label="Actor">{e.actor ?? <em>null</em>}</KeyValue>
        <KeyValue label="Action / result">{e.action ?? <em>null</em>} / {e.result ?? <em>null</em>}</KeyValue>
        <KeyValue label="Raw / source reference">{e.rawRef ? <a className="mono text-accent hover:underline" href={href('evidence-vault', e.rawRef.id, { v: String(e.rawRef.version) })}>{e.rawRef.id}@{e.rawRef.version}</a> : <em>none</em>}</KeyValue>
      </dl>
      {e.parseIssues.length > 0 && <ul className="list-disc pl-5 text-xs text-ink-2">{e.parseIssues.map((p) => <li key={p}>{p}</li>)}</ul>}
      <div>
        <h3 className="mb-1 text-xs font-semibold text-ink-2">Raw payload (untrusted; shown as inert text)</h3>
        <pre className="mono max-h-40 overflow-auto whitespace-pre-wrap break-all rounded-md border border-line bg-surface-2 p-2 text-[11.5px] text-ink-2" data-testid="raw-payload">{e.raw}</pre>
      </div>
      <DataTable caption="Rule evaluations for this revision" captionVisible dense rows={e.ruleResults} rowKey={(r) => r.ruleId} columns={[
        { key: 'r', header: 'Rule (synthetic)', rowHeader: true, render: (r) => <a className="mono text-accent hover:underline" href={href(SLUG, null, { view: 'alerts', rule: r.ruleId })}>{r.ruleId} v{r.ruleVersion}</a> },
        { key: 'f', header: 'Family', render: (r) => <TokenBadge vocab={DETECTION_FAMILY} value={rules.find((x) => x.id === r.ruleId)?.family} /> },
        { key: 'res', header: 'Result', render: (r) => <TokenBadge vocab={RULE_RESULT} value={r.result} context="Rule result" /> },
        { key: 'm', header: 'Missing fields', render: (r) => <span className="mono text-[11px] text-ink-2">{r.missingFields.join(', ') || '—'}</span> },
      ]} empty={<p className="p-3 text-xs text-ink-3">No rule evaluation is recorded for this revision.</p>} />
      {e.alertIds.length > 0 && <p className="text-xs text-ink-2">Linked alerts: {e.alertIds.map((a) => <a key={a} className="mono mr-2 text-accent hover:underline" href={href(SLUG, a)}>{a}</a>)}</p>}
    </div>
  );
}

function AlertCard({ a, rule, events }: { a: SocAlertVM; rule: SocRuleVM | null; events: SocEventVM[] }) {
  return (
    <div className="flex flex-col gap-3" data-alert={a.id}>
      <Alert tone="info" title="An alert is not a finding">
        A rule match is a detection signal. It does not establish that an attack occurred, and closing an alert does not establish that none did.
      </Alert>
      <dl className="grid grid-cols-1 gap-x-6 gap-y-2 text-xs sm:grid-cols-2 lg:grid-cols-4">
        <KeyValue label="State (SM-08)"><TokenBadge vocab={ALERT_STATE} value={a.state} context="Alert state" /></KeyValue>
        <KeyValue label="Severity (triage)"><SeverityBadge severity={a.severity} /></KeyValue>
        <KeyValue label="Window">{a.window.from} → {a.window.to}</KeyValue>
        <KeyValue label="Duplicate observations">{a.duplicateObservations} (attached as references)</KeyValue>
        <KeyValue label="Case">{a.incidentId ? <a className="mono text-accent hover:underline" href={href('incident-management', a.incidentId)}>{a.incidentId}</a> : '—'}</KeyValue>
        <KeyValue label="Assets">{a.assetIds.length ? a.assetIds.map((x) => <a key={x} className="mono mr-2 text-accent hover:underline" href={href('assets', x)}>{x}</a>) : '—'}</KeyValue>
        <KeyValue label="Threat intelligence">{a.ctiRefs.length ? a.ctiRefs.map((c) => <a key={c.id} className="mono mr-2 text-accent hover:underline" href={href('threat-intelligence', c.id, { v: String(c.version) })}>{c.id}@{c.version}</a>) : '—'}</KeyValue>
        <KeyValue label="ML context">{a.mlJobId ? <a className="mono text-accent hover:underline" href={href('artificial-intelligence', a.mlJobId)}>{a.mlJobId}</a> : '—'}</KeyValue>
      </dl>
      {a.disposition && <p className="rounded-md bg-surface-2 px-3 py-2 text-xs text-ink-2"><span className="font-semibold text-ink-1">Recorded disposition: </span>{a.disposition}</p>}
      <Card title="Rule and inputs" level={3}>
        {rule ? (
          <div className="flex flex-col gap-1 text-xs">
            <span className="flex flex-wrap items-center gap-2"><span className="mono text-ink-1">{rule.id} v{rule.version}</span><TokenBadge vocab={DETECTION_FAMILY} value={rule.family} context="Detection family" /><span className="text-ink-3">synthetic rule</span></span>
            <span className="text-ink-1">{rule.name}</span>
            <span className="text-ink-2">{rule.description}</span>
            <span className="text-ink-3">Required fields: <span className="mono">{rule.requiredFields.join(', ')}</span></span>
          </div>
        ) : <p className="text-xs text-ink-3" data-testid="rule-unknown">Rule <span className="mono">{a.ruleId}</span> is not in the visible rule set; nothing is inferred about it.</p>}
        <ul className="mt-2 flex flex-wrap gap-2 text-xs">
          {a.inputEvents.map((ie) => <li key={ie.id}><a className="mono text-accent hover:underline" href={href(SLUG, ie.id)}>{ie.id} r{ie.revision}</a>{events.some((e) => e.id === ie.id) ? '' : <span className="text-ink-3"> (not in projection)</span>}</li>)}
          {a.gapIds.map((g) => <li key={g}><a className="mono text-accent hover:underline" href={href(SLUG, g)}>{g}</a></li>)}
          {a.evidence.map((e) => <li key={`${e.id}@${e.version}`}><a className="mono text-accent hover:underline" href={href('evidence-vault', e.id, { v: String(e.version) })}>{e.id}@{e.version}</a></li>)}
        </ul>
      </Card>
      {a.evidence.length > 0 && a.trust && <DeterministicPrecedence subject={a.trust.subject} inputs={a.trust.dims.find((d) => d.dim === 'I')?.inputs ?? []} />}
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
        <div className="lg:col-span-2"><Card title="Trust vector (Engine I)" level={3}><TrustVectorPanel trust={a.trust} /></Card></div>
        <RiskPanel risk={a.risk} />
      </div>
      <Card title="State history (preserved)" level={3}>
        {a.history.length === 0 ? <p className="text-xs text-ink-3">No history supplied.</p> : (
          <ol className="flex flex-col gap-1 text-xs">{a.history.map((h, i) => <li key={i} className="flex flex-wrap gap-2 border-l-2 border-line pl-2"><span className="text-ink-3">{h.at}</span><span className="text-ink-2">{h.from ?? '∅'} → {h.to}</span><span className="mono text-ink-3">{h.actor}</span><span className="text-ink-1">{h.reason}</span></li>)}</ol>
        )}
      </Card>
      <Card title="Triage and escalation (simulated)" level={3}><AlertTransitions alert={a} /></Card>
    </div>
  );
}

function SocDetail({ id, route }: { id: string; route: Route }) {
  const { adapter, scope, scenario } = useApp();
  const [result, reload] = useView(() => adapter.getSocRecord(scope, id), [adapter, scope.actorId, scope.tenantId, scenario, id]);
  const listParams = Object.fromEntries([...route.params.entries()].filter(([k]) => LIST_KEYS.includes(k)));
  return (
    <div className="flex flex-col gap-3">
      <a href={href(SLUG, null, listParams)} className="inline-flex items-center gap-1 self-start text-xs text-accent hover:underline"><ArrowLeft aria-hidden="true" size={13} /> Back to SOC (filters preserved)</a>
      <ViewStates result={result} reload={reload} deniedCapabilities={[...A03_CAPS.soc]} loadingLines={10}>
        {(r) => (
          <Card title={<span className="flex flex-wrap items-center gap-2"><Radar aria-hidden="true" size={15} />{r.kind === 'event' ? `Event ${r.event.id} r${r.event.revision}` : r.kind === 'alert' ? `Alert ${r.alert.id}` : `Gap ${r.gap.id}`} <SyntheticBadge /></span>}>
            {r.kind === 'event' && <EventCard e={r.event} rules={r.rules} />}
            {r.kind === 'alert' && <AlertCard a={r.alert} rule={r.rule} events={r.events} />}
            {r.kind === 'gap' && (
              <div className="flex flex-col gap-3" data-gap={r.gap.id}>
                <dl className="grid grid-cols-1 gap-x-6 gap-y-2 text-xs sm:grid-cols-2 lg:grid-cols-4">
                  <KeyValue label="State (SM-06)"><TokenBadge vocab={GAP_STATE} value={r.gap.state} context="Gap state" /></KeyValue>
                  <KeyValue label="Expectation">Indices {r.gap.interval.fromSeq}–{r.gap.interval.toSeq} unobserved in {r.gap.scope.stream} · epoch {r.gap.scope.epoch}</KeyValue>
                  <KeyValue label="Source"><span className="mono">{r.gap.scope.source}</span></KeyValue>
                  <KeyValue label="First seen">{r.gap.tSeen}</KeyValue>
                </dl>
                <p className="text-xs text-ink-2"><span className="font-semibold text-ink-1">Basis: </span>{r.gap.basis}</p>
                <GapList gaps={[r.gap]} caption="Gap record and transition history" />
                {r.health ? <Card title="Health timeline for the source" level={3}><HealthTimeline s={r.health} /></Card> : <p className="text-xs text-ink-3">No health timeline is available for this source.</p>}
              </div>
            )}
          </Card>
        )}
      </ViewStates>
    </div>
  );
}

export function SocSection({ route }: { route: Route }) {
  return route.detail ? <SocDetail id={route.detail} route={route} /> : <SocOverview route={route} />;
}
