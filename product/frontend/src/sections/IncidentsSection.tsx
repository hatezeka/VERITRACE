/**
 * DASH-05 Incident Management (M15; CAP-15-01/02; SM-09) over SYNTHETIC fixtures. Severity and
 * operational risk are separate axes and separate from evidence trust. State transitions are
 * offered only where SM-09 allows them and are recorded as simulated requests; the fixture state
 * never changes and no real response action is taken.
 */
import { useState } from 'react';
import { ArrowLeft, ArrowRight, GitBranch, Siren } from 'lucide-react';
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
import { Tabs } from '../components/ui/Tabs';
import { RiskBadge, SyntheticBadge } from '../components/ui/StatusBadge';
import { UncertaintyIndicator } from '../components/ui/Evidence';
import { SimulatedActionDialog } from './SimulatedActionDialog';
import { GapList, KeyValue, SeverityBadge, TokenBadge } from '../components/forensic/Forensic';
import { ALERT_STATE, INCIDENT_STATE, SUPPORT_STATUS, parseToken, transitionsFrom, type IncidentTransition } from '../domain/forensics';
import type { IncidentQuery, IncidentVM } from '../domain/forensicViewModels';
import { projectAction } from '../domain/permissions';
import { A02_SECTION_CAPS } from '../data/adapters/synthetic/syntheticForensics';

const SLUG = 'incident-management';
const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const;
const LIST_KEYS = ['q', 'state', 'severity', 'owner', 'rule', 'evidence', 'from', 'to'];

export function incidentQueryFromParams(p: URLSearchParams): IncidentQuery {
  const allowed = (v: string | null, list: readonly string[]) => (v && list.includes(v) ? v : '');
  const date = (v: string | null) => (v && /^\d{4}-\d{2}-\d{2}$/.test(v) && !Number.isNaN(Date.parse(v)) ? v : '');
  return {
    text: (p.get('q') ?? '').slice(0, 200),
    state: allowed(p.get('state'), [...INCIDENT_STATE.values, 'UNRECOGNISED']),
    severity: allowed(p.get('severity'), SEVERITIES),
    owner: (p.get('owner') ?? '').slice(0, 60),
    rule: (p.get('rule') ?? '').match(/^[A-Z0-9-]{3,60}$/)?.[0] ?? '',
    evidence: allowed(p.get('evidence'), ['LINKED', 'GAPS', 'NONE']),
    from: date(p.get('from')),
    to: date(p.get('to')),
  };
}
const toParams = (q: IncidentQuery): Record<string, string> => ({ q: q.text, state: q.state, severity: q.severity, owner: q.owner, rule: q.rule, evidence: q.evidence, from: q.from, to: q.to });

function IncidentList({ route }: { route: Route }) {
  const { adapter, scope, scenario } = useApp();
  const query = incidentQueryFromParams(route.params);
  const [result, reload] = useView(() => adapter.listIncidents(scope, query), [adapter, scope.actorId, scope.tenantId, scenario, JSON.stringify(query)]);
  const update = (patch: Partial<IncidentQuery>) => navigate(href(SLUG, null, toParams({ ...query, ...patch })), { replace: true });
  const active = Object.values(toParams(query)).filter(Boolean).length;
  return (
    <div className="flex flex-col gap-3">
      <p className="text-xs text-ink-3">
        Evidence-linked incident cases in tenant <span className="mono text-ink-2">{scope.tenantId}</span> visible to the simulated role. Severity (triage) and operational
        risk are separate from evidence trust outcomes.
      </p>
      <FilterBar label="Incident filters" activeCount={active} onReset={() => navigate(href(SLUG), { replace: true })} summary={result.state === 'ready' || result.state === 'partial' ? `${result.data.length} incidents match` : undefined}>
        <SearchInput label="Search incidents by ID, title, owner, rule, alert or evidence" placeholder="ID, title, owner, rule, alert, evidence" value={query.text} onChange={(v) => update({ text: v })} className="w-full sm:w-72" />
        <div className="w-full sm:w-40">
          <FormField label="State (SM-09)">
            <Select value={query.state} onChange={(e) => update({ state: e.target.value })} options={[{ value: '', label: 'All states' }, ...INCIDENT_STATE.values.map((s) => ({ value: s, label: INCIDENT_STATE.meta[s].label })), { value: 'UNRECOGNISED', label: 'Unrecognised value' }]} />
          </FormField>
        </div>
        <div className="w-full sm:w-36">
          <FormField label="Severity">
            <Select value={query.severity} onChange={(e) => update({ severity: e.target.value })} options={[{ value: '', label: 'Any' }, ...SEVERITIES.map((s) => ({ value: s, label: s.toLowerCase() }))]} />
          </FormField>
        </div>
        <div className="w-full sm:w-44">
          <FormField label="Evidence">
            <Select value={query.evidence} onChange={(e) => update({ evidence: e.target.value })} options={[{ value: '', label: 'Any' }, { value: 'LINKED', label: 'Has linked evidence' }, { value: 'GAPS', label: 'Has missing-evidence gaps' }, { value: 'NONE', label: 'No linked evidence' }]} />
          </FormField>
        </div>
        <div className="w-full sm:w-40">
          <FormField label="Owner">
            <Input value={query.owner} onChange={(e) => update({ owner: e.target.value.slice(0, 60) })} placeholder="syn.incident.01" />
          </FormField>
        </div>
        <div className="w-full sm:w-36">
          <FormField label="Updated from">
            <Input type="date" value={query.from} onChange={(e) => update({ from: e.target.value })} />
          </FormField>
        </div>
        <div className="w-full sm:w-36">
          <FormField label="Updated to">
            <Input type="date" value={query.to} onChange={(e) => update({ to: e.target.value })} />
          </FormField>
        </div>
        {query.rule && <p className="w-full text-xs text-ink-2">Rule filter: <span className="mono">{query.rule}</span> <button type="button" className="ml-2 text-accent hover:underline" onClick={() => update({ rule: '' })}>Remove</button></p>}
      </FilterBar>
      <ViewStates result={result} reload={reload} deniedCapabilities={A02_SECTION_CAPS.incidents} emptyTitle="No permitted incidents" loadingLines={8}>
        {(list) =>
          list.length === 0 ? (
            <div className="rounded-lg border border-line p-6 text-center text-sm text-ink-2" data-state="no-match">No incidents match the current filters.</div>
          ) : (
            <DataTable
              caption="Synthetic incidents"
              dense
              rows={list}
              rowKey={(i) => i.id}
              initialSort={{ key: 'u', dir: 'desc' }}
              columns={[
                { key: 'id', header: 'Incident', rowHeader: true, sortValue: (i) => i.id, render: (i) => (
                  <a href={href(SLUG, i.id, toParams(query))} className="flex flex-col hover:underline" data-incident-link={i.id}>
                    <span className="max-w-[24rem] truncate text-ink-1">{i.title}</span>
                    <span className="mono text-[11px] text-ink-3">{i.id} · case v{i.caseVersion}</span>
                  </a>
                ) },
                { key: 's', header: 'State', render: (i) => <TokenBadge vocab={INCIDENT_STATE} value={i.state} context="Incident state" /> },
                { key: 'sev', header: 'Severity', render: (i) => <SeverityBadge severity={i.severity} /> },
                { key: 'r', header: 'Operational risk', render: (i) => <RiskBadge risk={i.risk} /> },
                { key: 'o', header: 'Owner', render: (i) => <span className="mono text-[11px] text-ink-2">{i.owner}</span> },
                { key: 'ev', header: 'Evidence', render: (i) => <span className="text-xs text-ink-2">{i.evidence.length} linked{i.gaps.length ? ` · ${i.gaps.length} gap(s)` : ''}</span> },
                { key: 'a', header: 'Alerts', render: (i) => <span className="tabular-nums text-ink-2">{i.alerts.length}</span> },
                { key: 'u', header: 'Updated', sortValue: (i) => i.updatedAt, render: (i) => <span className="whitespace-nowrap text-ink-2">{i.updatedAt}</span> },
              ]}
            />
          )
        }
      </ViewStates>
    </div>
  );
}

function TransitionPanel({ inc }: { inc: IncidentVM }) {
  const { scope } = useApp();
  const [active, setActive] = useState<IncidentTransition | null>(null);
  const state = parseToken(INCIDENT_STATE, inc.state);
  const transitions = transitionsFrom(inc.state);
  if (!state.value) return <Alert tone="warning" title="Unrecognised incident state">The supplied state is not an SM-09 value, so no transition is offered. Nothing is inferred.</Alert>;
  return (
    <div className="flex flex-col gap-2" data-testid="transition-panel">
      <p className="text-xs text-ink-2">
        SM-09 transitions from <strong>{INCIDENT_STATE.meta[state.value].label}</strong>. Each is a simulated request; the case state does not change and no response action is executed.
        The capability mapping is a prototype interpretation (OD-A02-04).
      </p>
      {transitions.length === 0 ? <p className="text-xs text-ink-3">No SM-09 transition leaves this state.</p> : (
        <ul className="flex flex-col gap-1.5">
          {transitions.map((t) => {
            const proj = projectAction(scope.actorId, t.capabilityId, t.operation, { principalId: scope.principalId, requesterId: t.separationOfDuties ? inc.submittedBy ?? undefined : undefined });
            return (
              <li key={`${t.from}-${t.to}`} className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-line px-3 py-1.5 text-xs" data-transition={`${t.from}->${t.to}`} data-allowed={proj.allowed ? 'true' : 'false'}>
                <span className="flex flex-wrap items-center gap-1.5">
                  <TokenBadge vocab={INCIDENT_STATE} value={t.from} /><ArrowRight aria-hidden="true" size={13} className="text-ink-3" /><TokenBadge vocab={INCIDENT_STATE} value={t.to} />
                  <span className="mono text-ink-3">{t.capabilityId} · {t.operation}{t.separationOfDuties ? ' · reviewer ≠ submitter' : ''}</span>
                </span>
                <Button size="sm" disabledReason={proj.allowed ? undefined : proj.reason} onClick={() => setActive(t)}>Request transition</Button>
              </li>
            );
          })}
        </ul>
      )}
      {active && (
        <SimulatedActionDialog
          open
          onClose={() => setActive(null)}
          title={`Request ${active.from} → ${active.to} (simulated)`}
          capabilityId={active.capabilityId}
          operation={active.operation}
          targetId={`${inc.id}@v${inc.caseVersion}`}
          requesterId={active.separationOfDuties ? inc.submittedBy ?? undefined : undefined}
          askExpiry={false}
        />
      )}
    </div>
  );
}

function IncidentDetail({ id, route }: { id: string; route: Route }) {
  const { adapter, scope, scenario } = useApp();
  const [result, reload] = useView(() => adapter.getIncident(scope, id), [adapter, scope.actorId, scope.tenantId, scenario, id]);
  const [tab, setTab] = useState('overview');
  const listParams = Object.fromEntries([...route.params.entries()].filter(([k]) => LIST_KEYS.includes(k)));
  return (
    <div className="flex flex-col gap-3">
      <a href={href(SLUG, null, listParams)} className="inline-flex items-center gap-1 self-start text-xs text-accent hover:underline">
        <ArrowLeft aria-hidden="true" size={13} /> Back to incidents (filters preserved)
      </a>
      <ViewStates result={result} reload={reload} deniedCapabilities={A02_SECTION_CAPS.incidents} loadingLines={10}>
        {(i) => (
          <div className="flex flex-col gap-3" data-incident={i.id}>
            <Card
              title={<span className="flex flex-wrap items-center gap-2"><Siren aria-hidden="true" size={15} />{i.title} <SyntheticBadge /></span>}
              subtitle={`${i.id} · case version ${i.caseVersion} · opened ${i.openedAt} · updated ${i.updatedAt}`}
              actions={<TokenBadge vocab={INCIDENT_STATE} value={i.state} context="Incident state" />}
            >
              {i.staleVersion && (
                <Alert tone="warning" title="Stale case version" actions={<Button size="sm" onClick={reload}>Reload</Button>}>
                  This projection of case version {i.caseVersion} is older than the supplier’s current version. Decisions must use the current version.
                </Alert>
              )}
              <dl className="mt-2 grid grid-cols-1 gap-x-6 gap-y-2 text-xs sm:grid-cols-2 lg:grid-cols-4">
                <KeyValue label="Severity (triage)"><SeverityBadge severity={i.severity} /></KeyValue>
                <KeyValue label="Operational risk"><RiskBadge risk={i.risk} /></KeyValue>
                <KeyValue label="Uncertainty"><UncertaintyIndicator value={i.uncertainty} /></KeyValue>
                <KeyValue label="Detection rule"><a className="mono text-accent hover:underline" href={href(SLUG, null, { rule: i.rule })}>{i.rule}</a></KeyValue>
                <KeyValue label="Owner"><span className="mono">{i.owner}</span></KeyValue>
                <KeyValue label="Assignees"><span className="mono">{i.assignees.join(', ') || '—'}</span></KeyValue>
                <KeyValue label="Submitted for review by"><span className="mono">{i.submittedBy ?? '—'}</span></KeyValue>
                <KeyValue label="Assets">{i.assetIds.length ? i.assetIds.map((a) => <a key={a} className="mono mr-2 text-accent hover:underline" href={href('assets', a)}>{a}</a>) : '—'}</KeyValue>
              </dl>
              <p className="mt-2 text-[11px] text-ink-3">Severity and operational risk describe triage priority. They are not trust, integrity or verification outcomes.</p>
              {i.provenanceProjectionId && (
                <a className="mt-2 inline-flex items-center gap-1 text-xs text-accent hover:underline" href={href('evidence-provenance', null, { projection: i.provenanceProjectionId })}><GitBranch aria-hidden="true" size={13} />Provenance projection</a>
              )}
            </Card>
            <Card title="Case detail">
              <Tabs
                label="Incident detail views"
                value={tab}
                onChange={setTab}
                items={[
                  {
                    id: 'overview', label: `Alerts & evidence (${i.alerts.length + i.evidence.length})`,
                    content: (
                      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
                        <DataTable caption="Alerts (SM-08)" captionVisible dense rows={i.alerts} rowKey={(a) => a.id} columns={[
                          { key: 'id', header: 'Alert', rowHeader: true, render: (a) => <span className="mono text-ink-1">{a.id}</span> },
                          { key: 's', header: 'State', render: (a) => <TokenBadge vocab={ALERT_STATE} value={a.state} context="Alert state" /> },
                          { key: 'r', header: 'Rule', render: (a) => <span className="mono text-[11px] text-ink-2">{a.rule}</span> },
                          { key: 't', header: 'At', render: (a) => <span className="text-ink-2">{a.at}</span> },
                        ]} empty={<p className="p-3 text-xs text-ink-3">No alerts linked.</p>} />
                        <DataTable caption="Linked evidence versions" captionVisible dense rows={i.evidence} rowKey={(e) => `${e.id}@${e.version}`} columns={[
                          { key: 'id', header: 'Evidence', rowHeader: true, render: (e) => <a className="mono text-accent hover:underline" href={href('evidence-vault', e.id, { v: String(e.version) })}>{e.id}@{e.version}</a> },
                          { key: 'r', header: 'Role', render: (e) => <span className="text-ink-2">{e.role}</span> },
                          { key: 'c', header: 'Custody', render: (e) => <a className="text-accent hover:underline" href={href('chain-of-custody', e.id, { v: String(e.version) })}>Timeline</a> },
                        ]} empty={<p className="p-3 text-xs text-ink-3">No evidence is linked to this case.</p>} />
                        <div className="lg:col-span-2">
                          <h3 className="mb-1 text-xs font-semibold text-ink-2">External commitments</h3>
                          <ul className="flex flex-col gap-1 text-xs">
                            {i.externalCommitments.map((c) => <li key={c.target} className="text-ink-2"><span className="font-semibold text-st-unavailable">{c.state.replace(/_/g, ' ').toLowerCase()}</span> — {c.target}: {c.note}</li>)}
                          </ul>
                        </div>
                      </div>
                    ),
                  },
                  {
                    id: 'findings', label: `Findings (${i.findings.length})`,
                    content: i.findings.length === 0 ? <p className="text-xs text-ink-3">No findings recorded.</p> : (
                      <ul className="flex flex-col gap-2">
                        {i.findings.map((f) => (
                          <li key={f.id} className="flex flex-col gap-1 rounded-md border border-line px-3 py-2 text-xs" data-finding={f.id}>
                            <span className="flex flex-wrap items-center gap-2">
                              <span className="mono text-ink-3">{f.id}</span>
                              <TokenBadge vocab={SUPPORT_STATUS} value={f.support} context="Finding support" />
                              <span className="text-ink-3">review: {f.reviewState.toLowerCase()}</span>
                              <span className="text-ink-3">asserted by <span className="mono">{f.assertedBy}</span></span>
                            </span>
                            <p className="text-ink-1">{f.statement}</p>
                            <span className="text-ink-3">Evidence: {f.evidenceRefs.map((r) => <a key={`${r.id}@${r.version}`} className="mono mr-2 text-accent hover:underline" href={href('evidence-vault', r.id, { v: String(r.version) })}>{r.id}@{r.version}</a>)}</span>
                            {f.model && <p className="rounded bg-surface-2 px-2 py-1 text-ink-2">Model context ({f.model.label}, reported confidence {String(f.model.confidence)}): informational only. Model output never establishes a fact and does not change support status.</p>}
                          </li>
                        ))}
                      </ul>
                    ),
                  },
                  { id: 'gaps', label: `Missing evidence (${i.gaps.length})`, content: <GapList gaps={i.gaps} /> },
                  {
                    id: 'cti', label: `Threat intelligence (${i.cti.length})`,
                    content: i.cti.length === 0 ? <p className="text-xs text-ink-3">No intelligence linked.</p> : (
                      <ul className="flex flex-col gap-1 text-xs">{i.cti.map((c) => <li key={c.id} className="text-ink-2"><span className="mono">{c.id}</span> v{c.version} · {c.kind} · {c.label} — <span className="text-st-unavailable">{c.sharing}</span></li>)}</ul>
                    ),
                  },
                  {
                    id: 'timeline', label: `Timeline (${i.timeline.length})`,
                    content: (
                      <ol className="flex flex-col gap-1 text-xs">
                        {[...i.timeline].sort((a, b) => a.at.localeCompare(b.at)).map((t, k) => (
                          <li key={k} className="flex flex-wrap gap-2 border-l-2 border-line pl-2"><span className="text-ink-3">{t.at}</span><span className="font-semibold text-ink-2">{t.kind}</span><span className="text-ink-1">{t.text}</span><span className="mono text-ink-3">{t.actor}</span></li>
                        ))}
                      </ol>
                    ),
                  },
                  {
                    id: 'review', label: 'Review & transitions',
                    content: (
                      <div className="flex flex-col gap-3">
                        <p className="text-xs text-ink-2">{i.review.required ? 'Review required: ' : 'No review trigger: '}{i.review.reason}</p>
                        <TransitionPanel inc={i} />
                      </div>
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

export function IncidentsSection({ route }: { route: Route }) {
  return route.detail ? <IncidentDetail id={route.detail} route={route} /> : <IncidentList route={route} />;
}
