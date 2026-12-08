import { useMemo, useState } from 'react';
import { ArrowRight, Clock, Eye, ShieldQuestion } from 'lucide-react';
import { useApp } from '../app/AppContext';
import { useView } from '../app/useView';
import { href } from '../app/router';
import { ViewStates } from '../components/ViewStates';
import { Card } from '../components/ui/Card';
import { DataTable, type Column } from '../components/ui/DataTable';
import { StatusBadge, RiskBadge, SyntheticBadge } from '../components/ui/StatusBadge';
import { VerificationResult } from '../components/ui/Evidence';
import { OutcomeBar } from '../components/viz/OutcomeBar';
import { TrendChart } from '../components/viz/TrendChart';
import { Button } from '../components/ui/Button';
import { Dialog } from '../components/ui/Dialog';
import { Select } from '../components/ui/Input';
import { FormField } from '../components/ui/FormField';
import { Alert } from '../components/ui/Alert';
import { summarizeChecks, OUTCOME_META, VERIFICATION_OUTCOMES } from '../domain/status';
import type { AssessmentVM, CommandOverviewVM, IncidentVM } from '../domain/viewModels';
import { SECTION_CAPS } from '../data/adapters/synthetic/syntheticAdapter';

const DIMENSION_LABEL = {
  INTEGRITY_AUTHENTICITY: 'Integrity & authenticity',
  COMPLETENESS: 'Completeness',
  RELIABILITY_QUALITY: 'Reliability & quality',
} as const;

function AssessmentCard({ a, onOpen }: { a: AssessmentVM; onOpen: (a: AssessmentVM) => void }) {
  const summary = summarizeChecks(a.checks);
  return (
    <li className="flex flex-col gap-2 rounded-lg border border-line bg-surface-2/60 p-3" data-assessment={a.id} data-summary={summary.outcome}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="min-w-0">
          <p className="mono text-xs text-ink-3">{a.id}{a.incidentId ? ` · ${a.incidentId}` : ''}</p>
          <p className="truncate text-[13px] font-medium text-ink-1">{a.subject}</p>
        </div>
        <div className="flex items-center gap-2">
          <StatusBadge status={summary.outcome} context="Verification summary" />
          <RiskBadge risk={a.risk} />
        </div>
      </div>
      <ul className="grid grid-cols-1 gap-1.5 sm:grid-cols-3" aria-label={`Trust dimensions for ${a.id}`}>
        {a.dimensions.map((d) => (
          <li key={d.dimension} className="flex flex-col gap-1 rounded-md border border-line px-2 py-1.5">
            <span className="text-[11px] uppercase tracking-wide text-ink-3">{DIMENSION_LABEL[d.dimension]}</span>
            <StatusBadge status={d.status} context={DIMENSION_LABEL[d.dimension]} className="self-start" />
            <span className="text-xs text-ink-2">{d.reason}</span>
          </li>
        ))}
      </ul>
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-ink-3">
        <span>
          Trust and operational risk are separate axes. As of {a.asOf} · {a.dimensions[0]?.assessmentVersion}
        </span>
        <Button size="sm" variant="ghost" icon={<Eye aria-hidden="true" size={13} />} onClick={() => onOpen(a)}>
          Inspect checks<span className="sr-only"> for {a.id}</span>
        </Button>
      </div>
    </li>
  );
}

function IncidentTable({ rows }: { rows: IncidentVM[] }) {
  const cols: Column<IncidentVM>[] = [
    { key: 'id', header: 'Incident', rowHeader: true, render: (r) => <span className="mono text-ink-1">{r.id}</span>, sortValue: (r) => r.id },
    { key: 'title', header: 'Title', className: 'min-w-56', render: (r) => <span className="text-ink-1">{r.title}</span> },
    { key: 'status', header: 'Case status', render: (r) => <span className="text-ink-2">{r.status}</span>, sortValue: (r) => r.status },
    { key: 'sev', header: 'Risk', render: (r) => <RiskBadge risk={r.severity} /> },
    { key: 'ev', header: 'Evidence state', render: (r) => <StatusBadge status={r.evidenceState} context="Evidence" /> },
    { key: 'upd', header: 'Updated', render: (r) => <time dateTime={r.updatedAt} className="whitespace-nowrap text-ink-3">{r.updatedAt.slice(5, 16).replace('T', ' ')} UTC</time>, sortValue: (r) => r.updatedAt },
  ];
  return <DataTable caption="Synthetic incidents in scope" columns={cols} rows={rows} rowKey={(r) => r.id} dense initialSort={{ key: 'upd', dir: 'desc' }} empty="No permitted incidents in the selected range." />;
}

function NotLoaded({ what }: { what: string }) {
  return (
    <p className="flex items-center gap-1.5 rounded-md border border-dashed border-st-missing/60 px-3 py-4 text-xs text-ink-2" data-state="not-loaded">
      <ShieldQuestion aria-hidden="true" size={14} className="text-st-missing" />
      {what} did not load in this partial result. Not shown as zero.
    </p>
  );
}

function Overview({ d, partial }: { d: CommandOverviewVM; partial: string[] }) {
  const [inspect, setInspect] = useState<AssessmentVM | null>(null);
  const [trustFilter, setTrustFilter] = useState('');
  const assessments = useMemo(
    () => d.assessments.filter((a) => !trustFilter || summarizeChecks(a.checks).outcome === trustFilter),
    [d.assessments, trustFilter],
  );
  const missing = d.missingEvidence.filter((m) => m.status === 'MISSING').length;
  const unavailableGaps = d.missingEvidence.filter((m) => m.status === 'UNAVAILABLE').length;
  const trendsMissing = partial.includes('Security event trends');
  const servicesMissing = partial.includes('Service availability');

  return (
    <div className="flex flex-col gap-4">
      {d.projectionNote && (
        <Alert tone="info" title="Reduced projection">
          {d.projectionNote}
        </Alert>
      )}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <Card title="Evidence integrity summary" subtitle="Synthetic counts by outcome; unavailable is never counted as verified">
          <OutcomeBar counts={d.integritySummary} label="Evidence integrity outcomes" />
        </Card>
        <Card title="External Registry and integrations" subtitle="Genuine integrations are not connected in A01">
          <ul className="flex flex-col gap-2">
            {d.external.map((e) => (
              <li key={e.id} className="flex flex-col gap-0.5 rounded-md border border-dashed border-line px-2.5 py-1.5" data-external={e.id}>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[13px] text-ink-1">{e.name}</span>
                  <StatusBadge status={e.status} context={e.name} />
                </div>
                <span className="text-xs text-ink-3">
                  Last observed: {e.lastObserved ?? 'never'} · {e.note}
                </span>
              </li>
            ))}
          </ul>
        </Card>
        <Card title="Missing-evidence summary" subtitle="Missing (expected and absent) is distinct from unavailable (could not check)">
          <div className="mb-3 flex gap-6">
            <div className="flex flex-col">
              <span className="text-xs text-ink-3">Missing</span>
              <span className="text-xl font-semibold tabular-nums text-ink-1">{missing}</span>
            </div>
            <div className="flex flex-col">
              <span className="text-xs text-ink-3">Unavailable to check</span>
              <span className="text-xl font-semibold tabular-nums text-ink-1">{unavailableGaps}</span>
            </div>
          </div>
          <ul className="flex flex-col gap-1.5 text-xs">
            {d.missingEvidence.length === 0 && <li className="text-ink-3">No evidence gaps are part of this projection.</li>}
            {d.missingEvidence.map((m) => (
              <li key={m.id} className="flex flex-wrap items-center justify-between gap-2">
                <span className="min-w-0 text-ink-2">
                  <span className="mono text-ink-1">{m.id}</span> {m.expected} <span className="text-ink-3">({m.scope})</span>
                </span>
                <StatusBadge status={m.status} />
              </li>
            ))}
          </ul>
        </Card>
      </div>

      <Card
        title="Verification outcomes by assessment"
        subtitle="Per-dimension trust with noncompensating summary; model confidence never overrides a deterministic failure"
        actions={
          <div className="w-44">
            <FormField label="Filter by summary">
              <Select
                className="h-8"
                value={trustFilter}
                onChange={(e) => setTrustFilter(e.target.value)}
                options={[{ value: '', label: 'All outcomes' }, ...VERIFICATION_OUTCOMES.map((o) => ({ value: o, label: OUTCOME_META[o].label }))]}
              />
            </FormField>
          </div>
        }
      >
        {d.assessments.length === 0 ? (
          <p className="text-xs text-ink-3">No trust assessments are part of this projection.</p>
        ) : assessments.length === 0 ? (
          <p className="text-xs text-ink-3">No assessments match the selected outcome. Filter: {trustFilter}.</p>
        ) : (
          <ul className="flex flex-col gap-3">
            {assessments.map((a) => (
              <AssessmentCard key={a.id} a={a} onOpen={setInspect} />
            ))}
          </ul>
        )}
      </Card>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-5">
        <Card title="Incident overview" className="xl:col-span-3" actions={<a className="text-xs text-accent hover:underline" href={href('incident-management')}>Incident Management</a>}>
          <IncidentTable rows={d.incidents} />
        </Card>
        <Card title="Evidence activity" subtitle="Captured items per hour, last 24 h (synthetic)" className="xl:col-span-2">
          <TrendChart title="Evidence activity, captured items per hour" data={d.evidenceActivity} series={[{ key: 'captured', label: 'Captured', slot: 1 }]} kind="area" height={180} />
        </Card>
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <Card title="Security event trends" subtitle="Events per hour by category; gaps are unknown, not zero" className="xl:col-span-2">
          {trendsMissing ? (
            <NotLoaded what="Security event trends" />
          ) : (
            <TrendChart
              title="Security event trends per hour"
              data={d.eventTrends}
              series={[
                { key: 'authentication', label: 'Authentication', slot: 1 },
                { key: 'network', label: 'Network', slot: 2 },
                { key: 'endpoint', label: 'Endpoint', slot: 3 },
              ]}
              height={220}
            />
          )}
        </Card>
        <Card title="Service availability" subtitle="Synthetic service checks">
          {servicesMissing ? (
            <NotLoaded what="Service availability" />
          ) : (
            <ul className="flex flex-col gap-2">
              {d.services.map((s) => (
                <li key={s.id} className="flex items-center justify-between gap-2 text-xs">
                  <span className="text-ink-1">{s.name}</span>
                  <span className="flex items-center gap-2">
                    <span className="text-ink-3">{s.lastCheck ? `checked ${s.lastCheck.slice(11, 16)} UTC` : 'no sample'}</span>
                    <StatusBadge status={s.status} context={s.name} />
                  </span>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <Card title="Recent activity" subtitle="Synthetic audit-style events" className="xl:col-span-2">
          {d.activity.length === 0 ? (
            <p className="text-xs text-ink-3">No activity is part of this projection.</p>
          ) : (
            <ol className="flex flex-col divide-y divide-line">
              {d.activity.map((a) => (
                <li key={a.id} className="flex flex-wrap items-center gap-x-3 gap-y-0.5 py-1.5 text-xs">
                  <Clock aria-hidden="true" size={12} className="text-ink-3" />
                  <time className="mono text-ink-3" dateTime={a.at}>{a.at.slice(11, 16)}</time>
                  <span className="text-ink-1">{a.actor}</span>
                  <span className="text-ink-2">{a.action}</span>
                  <span className="mono text-ink-2">{a.target}</span>
                  <span className="ml-auto text-ink-3">{a.section}</span>
                </li>
              ))}
            </ol>
          )}
        </Card>
        <Card title="Navigation actions">
          <ul className="flex flex-col gap-1.5 text-[13px]">
            {[
              { to: href('assets', null, { evidence: 'INVALID' }), label: 'Assets with invalid evidence' },
              { to: href('assets', null, { evidence: 'MISSING' }), label: 'Assets with missing evidence' },
              { to: href('organizations'), label: 'Pending organization approvals' },
              { to: href('users-and-roles', null, { tab: 'matrix' }), label: 'Permission matrix' },
              { to: href('registry'), label: 'Registry commitment intents' },
              { to: href('independent-verification'), label: 'Independent verification packages' },
              { to: href('reports'), label: 'Reports' },
              { to: href('audit', null, { view: 'segments' }), label: 'Audit segment integrity' },
              { to: href('system-health'), label: 'System health' },
            ].map((l) => (
              <li key={l.label}>
                <a href={l.to} className="flex items-center justify-between rounded-md px-2 py-1.5 text-ink-2 hover:bg-surface-3 hover:text-ink-1">
                  {l.label}
                  <ArrowRight aria-hidden="true" size={14} />
                </a>
              </li>
            ))}
          </ul>
        </Card>
      </div>

      <Dialog open={inspect !== null} onClose={() => setInspect(null)} title={`Checks for ${inspect?.id ?? ''}`} description={inspect ? `${inspect.subject} · synthetic` : undefined}>
        {inspect && (
          <div className="flex flex-col gap-3">
            <VerificationResult checks={inspect.checks} modelConfidence={inspect.modelConfidence} modelLabel={inspect.modelLabel} />
            <p className="text-xs text-ink-3">
              Cryptographic integrity describes whether bytes match what was recorded. It does not establish that the content is factually accurate.
            </p>
            <SyntheticBadge />
          </div>
        )}
      </Dialog>
    </div>
  );
}

export function CommandSection() {
  const { adapter, scope, scenario } = useApp();
  const [result, reload] = useView(() => adapter.getCommandOverview(scope), [adapter, scope.actorId, scope.tenantId, scenario]);
  return (
    <ViewStates
      result={result}
      reload={reload}
      deniedCapabilities={SECTION_CAPS.command}
      emptyTitle="No permitted evidence or incidents in the selected scope"
      emptyBody={<p>Filters: tenant {scope.tenantId}, last 24 hours.</p>}
      loadingLines={8}
    >
      {(d) => <Overview d={d} partial={result.state === 'partial' ? result.missingParts : []} />}
    </ViewStates>
  );
}
