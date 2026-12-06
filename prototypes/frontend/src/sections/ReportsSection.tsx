/**
 * DASH-11 Reports (M22; CAP-23-02, CAP-23-03; CAP-23-05 not implemented) over SYNTHETIC fixtures.
 *
 * Report categories are PROTOTYPE groupings mapped to the canonical ENT-REPORT type (product/audit);
 * no canonical category list exists (OD-A04-06). Lifecycle states follow ENT-REPORT (draft, reviewed,
 * released, withdrawn, superseded). Drafts are visible to participants only. Every workflow action is a
 * simulated request; nothing is signed, certified, submitted or released. Exports are produced locally.
 */
import { useState } from 'react';
import { ArrowLeft, FileText } from 'lucide-react';
import { useApp } from '../app/AppContext';
import { useView } from '../app/useView';
import { href, navigate, type Route } from '../app/router';
import { ViewStates } from '../components/ViewStates';
import { Card } from '../components/ui/Card';
import { DataTable } from '../components/ui/DataTable';
import { FilterBar } from '../components/ui/FilterBar';
import { Input, Select } from '../components/ui/Input';
import { FormField } from '../components/ui/FormField';
import { Button } from '../components/ui/Button';
import { Alert } from '../components/ui/Alert';
import { Pagination } from '../components/ui/Pagination';
import { SyntheticBadge } from '../components/ui/StatusBadge';
import { KeyValue, TokenBadge } from '../components/forensic/Forensic';
import { A04BasisChip, A04Boundary, ExportControls, OutcomePill } from '../components/a04/A04';
import { SimulatedActionDialog } from './SimulatedActionDialog';
import { A04_CAPS, CATEGORY_TYPE, REPORT_CATEGORY, REPORT_STATE } from '../domain/a04';
import { parseToken } from '../domain/forensics';
import { projectAction } from '../domain/permissions';
import { REPORT_DISCLAIMER, toCsv } from '../domain/a04/exports';
import { sectionBySlug } from '../app/sections';
import type { ReportQuery, ReportVM } from '../domain/a04ViewModels';

const SLUG = 'reports';
const PAGE_SIZE = 10;
const LIST_KEYS = ['q', 'category', 'state', 'from', 'to', 'page'];

export function reportQueryFromParams(p: URLSearchParams): ReportQuery {
  const allowed = (v: string | null, list: readonly string[]) => (v && list.includes(v) ? v : '');
  const date = (v: string | null) => (v && /^\d{4}-\d{2}-\d{2}$/.test(v) && !Number.isNaN(Date.parse(v)) ? v : '');
  const page = Number(p.get('page'));
  return {
    text: (p.get('q') ?? '').slice(0, 200),
    category: allowed(p.get('category'), REPORT_CATEGORY.values),
    state: allowed(p.get('state'), REPORT_STATE.values),
    from: date(p.get('from')),
    to: date(p.get('to')),
    page: Number.isInteger(page) && page > 0 && page < 10_000 ? page : 1,
    pageSize: PAGE_SIZE,
  };
}
const toParams = (q: ReportQuery): Record<string, string> => ({ q: q.text, category: q.category, state: q.state, from: q.from, to: q.to, page: q.page > 1 ? String(q.page) : '' });

function CategoryLabel({ category }: { category: unknown }) {
  const c = parseToken(REPORT_CATEGORY, category).value;
  return (
    <span className="inline-flex flex-wrap items-center gap-1 text-xs" data-category={c ?? 'UNRECOGNISED'}>
      <span className="text-ink-1">{c ? REPORT_CATEGORY.meta[c].label : 'Unrecognised category'}</span>
      <span className="text-ink-3">(prototype category → type “{c ? CATEGORY_TYPE[c] : '?'}”)</span>
    </span>
  );
}

function ReportList({ route }: { route: Route }) {
  const { adapter, scope, scenario } = useApp();
  const query = reportQueryFromParams(route.params);
  const [text, setText] = useState(query.text);
  const [result, reload] = useView(() => adapter.listReports(scope, query), [adapter, scope.actorId, scope.tenantId, scenario, JSON.stringify(query)]);
  const update = (patch: Partial<ReportQuery>) => navigate(href(SLUG, null, toParams({ ...query, page: 1, ...patch })), { replace: true });
  const active = [query.text, query.category, query.state, query.from, query.to].filter(Boolean).length;
  return (
    <div className="flex flex-col gap-3">
      <FilterBar label="Report filters" activeCount={active} onReset={() => { setText(''); navigate(href(SLUG), { replace: true }); }} summary={result.state === 'ready' || result.state === 'partial' ? `${result.data.total} of ${result.data.scopeTotal} permitted reports match` : undefined}>
        <form className="w-full sm:w-64" role="search" onSubmit={(e) => { e.preventDefault(); update({ text: text.trim().slice(0, 200) }); }}>
          <FormField label="Search reports" hint="Identifier, title, summary or source; press Enter">
            <Input type="search" value={text} maxLength={200} onChange={(e) => setText(e.target.value)} data-testid="report-search" />
          </FormField>
        </form>
        <div className="w-full sm:w-48"><FormField label="Category (prototype)"><Select value={query.category} onChange={(e) => update({ category: e.target.value })} data-testid="report-category" options={[{ value: '', label: 'Any' }, ...REPORT_CATEGORY.values.map((c) => ({ value: c, label: REPORT_CATEGORY.meta[c].label }))]} /></FormField></div>
        <div className="w-full sm:w-40"><FormField label="State"><Select value={query.state} onChange={(e) => update({ state: e.target.value })} data-testid="report-state" options={[{ value: '', label: 'Any' }, ...REPORT_STATE.values.map((s) => ({ value: s, label: REPORT_STATE.meta[s].label }))]} /></FormField></div>
        <div className="w-full sm:w-36"><FormField label="Updated from"><Input type="date" value={query.from} onChange={(e) => update({ from: e.target.value })} /></FormField></div>
        <div className="w-full sm:w-36"><FormField label="Updated to"><Input type="date" value={query.to} onChange={(e) => update({ to: e.target.value })} /></FormField></div>
      </FilterBar>
      <ViewStates result={result} reload={reload} deniedCapabilities={[...A04_CAPS.reports]} emptyTitle="No permitted reports" emptyBody={<p>No report is visible in this scope. Unpublished drafts are visible only to their participants.</p>} loadingLines={8}>
        {(page) => page.items.length === 0 ? <p className="rounded-lg border border-line p-4 text-center text-sm text-ink-2" data-state="no-match">No reports match the current filters.</p> : (
          <div className="flex flex-col gap-2">
            <DataTable caption="Synthetic reports (latest permitted version per report)" dense rows={page.items} rowKey={(r) => `${r.id}@${r.version}`} columns={[
              { key: 'id', header: 'Report', rowHeader: true, render: (r) => <a className="mono text-accent hover:underline" href={href(SLUG, r.id, { ...toParams(query), v: String(r.version) })} data-report-link={r.id}>{r.id} v{r.version}</a> },
              { key: 't', header: 'Title', render: (r) => <span className="text-ink-1">{r.title}</span> },
              { key: 'c', header: 'Category', render: (r) => <CategoryLabel category={r.category} /> },
              { key: 's', header: 'State', render: (r) => <TokenBadge vocab={REPORT_STATE} value={r.state} context="Report state" /> },
              { key: 'u', header: 'Updated', render: (r) => <span className="whitespace-nowrap text-ink-2">{r.updatedAt}</span> },
            ]} />
            <Pagination page={query.page} pageSize={PAGE_SIZE} total={page.total} label="Report pages" onPageChange={(p) => navigate(href(SLUG, null, toParams({ ...query, page: p })), { replace: true })} />
          </div>
        )}
      </ViewStates>
    </div>
  );
}

type Action = { op: 'prepare' | 'review' | 'approve' | 'release'; label: string };
const ACTIONS: Record<string, Action[]> = {
  DRAFT: [{ op: 'prepare', label: 'Prepare revision' }, { op: 'review', label: 'Record review' }],
  REVIEWED: [{ op: 'approve', label: 'Approve' }, { op: 'release', label: 'Release' }],
};

function reportCsv(r: ReportVM): string {
  return toCsv(
    [{ key: 'claim', label: 'claim' }, { key: 'outcome', label: 'outcome' }, { key: 'basis', label: 'basis' }, { key: 'ref', label: 'reference' }, { key: 'qualification', label: 'qualification' }],
    r.claims.map((c) => ({ claim: c.text, outcome: c.outcome ?? '', basis: c.basis, ref: c.ref ? `${c.ref.section}/${c.ref.id}` : '', qualification: c.qualification ?? '' })),
    [REPORT_DISCLAIMER, `report ${r.id} v${r.version} · state ${r.state} · tenant ${r.tenantId}`],
  );
}

function ReportBody({ r }: { r: ReportVM }) {
  return (
    <>
      <p className="text-ink-2">{r.summary}</p>
      <h3 className="mt-2 text-sm font-semibold text-ink-1">Claims</h3>
      <ol className="flex flex-col gap-2" data-testid="report-claims">
        {r.claims.map((c, i) => {
          const target = c.ref ? sectionBySlug(c.ref.section) : undefined;
          return (
            <li key={i} className="flex flex-col gap-1 rounded-md border border-line px-3 py-2" data-claim={i}>
              <span className="text-ink-1">{c.text}</span>
              <span className="flex flex-wrap items-center gap-2">
                <OutcomePill outcome={c.outcome} context="Claim outcome" />
                <A04BasisChip basis={c.basis} />
                {c.ref && target && <a className="mono text-[11px] text-accent hover:underline" href={href(c.ref.section, c.ref.id, c.ref.params)} data-claim-link={`${c.ref.section}/${c.ref.id}`}>{target.name}: {c.ref.id}</a>}
              </span>
              {c.qualification && <span className="text-ink-3">{c.qualification}</span>}
            </li>
          );
        })}
      </ol>
      <h3 className="mt-2 text-sm font-semibold text-ink-1">Limitations</h3>
      <ul className="list-disc pl-5 text-ink-2" data-testid="report-limitations">{r.limitations.map((l) => <li key={l}>{l}</li>)}</ul>
    </>
  );
}

function ReportDetail({ id, route }: { id: string; route: Route }) {
  const { adapter, scope, scenario } = useApp();
  const vParam = route.params.get('v');
  const key = vParam && /^\d{1,3}$/.test(vParam) ? `${id}@${vParam}` : id;
  const [result, reload] = useView(() => adapter.getReport(scope, key), [adapter, scope.actorId, scope.tenantId, scenario, key]);
  const [action, setAction] = useState<Action | null>(null);
  const listParams = Object.fromEntries([...route.params.entries()].filter(([k]) => LIST_KEYS.includes(k)));
  return (
    <div className="flex flex-col gap-3">
      <a href={href(SLUG, null, listParams)} className="inline-flex items-center gap-1 self-start text-xs text-accent hover:underline"><ArrowLeft aria-hidden="true" size={13} /> Back to Reports (filters preserved)</a>
      <ViewStates result={result} reload={reload} deniedCapabilities={[...A04_CAPS.reports]} loadingLines={10}>
        {({ item: r, versions }) => {
          const state = parseToken(REPORT_STATE, r.state).value;
          const actions = (state && ACTIONS[state]) ?? [];
          return (
            <Card title={<span className="flex flex-wrap items-center gap-2"><FileText aria-hidden="true" size={15} />{r.id} v{r.version}: {r.title} <SyntheticBadge /></span>}>
              <div className="flex flex-col gap-3 text-xs" data-report={r.id} data-report-version={r.version} data-report-state={state ?? 'UNRECOGNISED'}>
                <dl className="grid grid-cols-1 gap-x-6 gap-y-2 sm:grid-cols-2 lg:grid-cols-4">
                  <KeyValue label="State (ENT-REPORT)"><TokenBadge vocab={REPORT_STATE} value={r.state} context="Report state" /></KeyValue>
                  <KeyValue label="Category"><CategoryLabel category={r.category} /></KeyValue>
                  <KeyValue label="Capability"><span className="mono">{r.capability}</span></KeyValue>
                  <KeyValue label="Tenant"><span className="mono">{r.tenantId}</span></KeyValue>
                  <KeyValue label="Prepared by"><span className="mono">{r.preparedBy}</span></KeyValue>
                  <KeyValue label="Reviewed by"><span className="mono">{r.reviewedBy ?? '—'}</span></KeyValue>
                  <KeyValue label="Approved by"><span className="mono">{r.approvedBy ?? '—'}</span></KeyValue>
                  <KeyValue label="Updated">{r.updatedAt}</KeyValue>
                </dl>
                {state === null && <Alert tone="warning" title="Unrecognised report state">The supplied state is not an ENT-REPORT value. Nothing is inferred.</Alert>}
                {state === 'WITHDRAWN' && <Alert tone="warning" title="Withdrawn report">{r.withdrawnReason ?? 'No reason recorded.'} Retained for history; its claims are not current.</Alert>}
                {state === 'SUPERSEDED' && <Alert tone="info" title="Superseded version">Replaced by {r.supersededBy ?? 'a later version'}. Retained as a historical record.</Alert>}
                <nav aria-label="Report versions" className="flex flex-wrap items-center gap-2" data-testid="report-versions">
                  <span className="text-ink-3">Versions:</span>
                  {versions.map((v) => <a key={v} href={href(SLUG, r.id, { ...listParams, v: String(v) })} aria-current={v === r.version ? 'page' : undefined} className={v === r.version ? 'mono inline-flex min-h-6 min-w-8 items-center justify-center rounded border border-line px-2 font-semibold text-ink-1' : 'mono inline-flex min-h-6 min-w-8 items-center justify-center rounded border border-transparent px-2 text-accent hover:underline'} data-version-link={v}>v{v}</a>)}
                </nav>
                <p className="rounded border border-dashed border-line px-2 py-1 text-ink-2" data-testid="report-disclaimer">{REPORT_DISCLAIMER}</p>
                <ReportBody r={r} />
                <Card title="Sources" level={3}>
                  <ul className="flex flex-wrap gap-2">{r.sources.map((s) => <li key={`${s.kind}:${s.id}`} className="mono rounded border border-line px-1.5 py-0.5 text-[11px] text-ink-2">{s.kind} {s.id}</li>)}</ul>
                </Card>
                <Card title="History" level={3}>
                  <ol className="flex flex-col gap-1" data-testid="report-history">{r.history.map((h, i) => <li key={i} className="flex flex-wrap gap-2 border-l-2 border-line pl-2"><span className="text-ink-3">{h.at}</span><span className="font-semibold text-ink-2">{h.state}</span><span className="mono text-ink-3">{h.actor}</span><span className="text-ink-1">{h.note}</span></li>)}</ol>
                </Card>
                <Card title="Local export" level={3}>
                  <ExportControls name={`${r.id}-v${r.version}`} content={() => ({ kind: 'A04 synthetic report (prototype)', report: r })} csv={() => reportCsv(r)} printTitle={`${r.id} v${r.version}`} printBody={() => <><h2 className="text-sm font-semibold">{r.title}</h2><p className="text-ink-3">{r.id} v{r.version} · {r.state} · {r.tenantId}</p><ReportBody r={r} /></>} />
                </Card>
                <Card title="Workflow (simulated requests only)" level={3}>
                  {actions.length === 0 ? <p className="text-ink-3" data-testid="no-workflow">No workflow action applies to a report in state {state ?? 'unrecognised'}.</p> : (
                    <div className="flex flex-wrap gap-2">
                      {actions.map((a) => {
                        const p = projectAction(scope.actorId, r.capability, a.op, { principalId: scope.principalId, requesterId: r.preparedBy });
                        return <Button key={a.op} size="sm" disabledReason={p.allowed ? undefined : p.reason} onClick={() => setAction(a)} data-report-action={a.op}>{a.label} (simulated)</Button>;
                      })}
                    </div>
                  )}
                  <p className="mt-2 text-ink-3">Approval by the preparer is refused (separation of duties). Competition or hackathon dossiers (CAP-23-05) are not implemented in this prototype.</p>
                  {action && <SimulatedActionDialog open onClose={() => setAction(null)} title={`${action.label} ${r.id} v${r.version} (simulated)`} capabilityId={r.capability} operation={action.op} targetId={`${r.id}@${r.version}`} requesterId={r.preparedBy} askExpiry={false} />}
                </Card>
              </div>
            </Card>
          );
        }}
      </ViewStates>
    </div>
  );
}

export function ReportsSection({ route }: { route: Route }) {
  if (route.detail) return <ReportDetail id={route.detail} route={route} />;
  return (
    <div className="flex flex-col gap-3">
      <A04Boundary>Reports are illustrative synthetic records. Categories are prototype groupings, not approved report types. Nothing is signed, certified, court-admissible or submitted; exports are generated in this browser only.</A04Boundary>
      <ReportList route={route} />
    </div>
  );
}
