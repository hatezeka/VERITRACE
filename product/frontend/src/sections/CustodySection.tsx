/**
 * DASH-04 Chain of Custody (M11; CAP-11-01/02; SM-07). Timeline, continuity, signature outcomes,
 * missing and conflicting events over SYNTHETIC fixtures. Continuity is derived for display from
 * the supplied timeline; it is not independent custody verification. Receipt is never inferred.
 */
import { useMemo, useState } from 'react';
import { ArrowLeft, FileLock2, GitCommitVertical, Link2Off, PenLine } from 'lucide-react';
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
import { cn } from '../components/ui/cn';
import { SimulatedActionDialog } from './SimulatedActionDialog';
import { BasisChip, BoundNote, KeyValue, OutcomeBadge, TokenBadge, TonePill } from '../components/forensic/Forensic';
import { CUSTODY_STATE } from '../domain/forensics';
import { CONTINUITY_META, LINK_LABEL, assessTimeline, type EventAssessment, type LinkFinding } from '../domain/custody';
import type { CustodyQuery } from '../domain/forensicViewModels';
import { ACTORS, projectAction } from '../domain/permissions';
import { A02_SECTION_CAPS } from '../data/adapters/synthetic/syntheticForensics';

const SLUG = 'chain-of-custody';
export const CUSTODY_ACTIONS = ['ACQUIRED', 'SEALED', 'ACCESS_FOR_ANALYSIS', 'TRANSFER_RELEASE', 'TRANSFER_RECEIPT', 'HOLD_APPLIED', 'CORRECTION'] as const;
const RECIPIENTS = ['INTERNAL_CUSTODIAN', 'EXTERNAL_VERIFIER', 'LAW_ENFORCEMENT', 'PARTNER_TENANT'] as const;
const LIST_KEYS = ['q', 'action', 'actor', 'state', 'recipient', 'from', 'to'];
const human = (s: string) => s.replace(/_/g, ' ').toLowerCase();
const profileName = (id: string) => ACTORS.find((a) => a.id === id)?.name ?? id;
const LINK_TONE: Record<LinkFinding, 'neutral' | 'invalid' | 'missing' | 'uncertain'> = {
  LINKED: 'neutral', GENESIS: 'neutral', MISSING_PREDECESSOR: 'invalid', PARALLEL_CLAIM: 'missing', TIMELINE_INCONSISTENT: 'invalid', VERSION_MISMATCH: 'invalid',
};

export function custodyQueryFromParams(p: URLSearchParams): CustodyQuery {
  const allowed = (v: string | null, list: readonly string[]) => (v && list.includes(v) ? v : '');
  const date = (v: string | null) => (v && /^\d{4}-\d{2}-\d{2}$/.test(v) && !Number.isNaN(Date.parse(v)) ? v : '');
  return {
    text: (p.get('q') ?? '').slice(0, 200),
    action: allowed(p.get('action'), CUSTODY_ACTIONS),
    actor: (p.get('actor') ?? '').match(/^[A-Z0-9-]{3,40}$/)?.[0] ?? '',
    state: allowed(p.get('state'), CUSTODY_STATE.values),
    recipientType: allowed(p.get('recipient'), RECIPIENTS),
    from: date(p.get('from')),
    to: date(p.get('to')),
  };
}
const toParams = (q: CustodyQuery): Record<string, string> => ({ q: q.text, action: q.action, actor: q.actor, state: q.state, recipient: q.recipientType, from: q.from, to: q.to });

function CustodyList({ route }: { route: Route }) {
  const { adapter, scope, scenario } = useApp();
  const query = custodyQueryFromParams(route.params);
  const [result, reload] = useView(() => adapter.listCustody(scope, query), [adapter, scope.actorId, scope.tenantId, scenario, JSON.stringify(query)]);
  const update = (patch: Partial<CustodyQuery>) => navigate(href(SLUG, null, toParams({ ...query, ...patch })), { replace: true });
  const active = Object.values(toParams(query)).filter(Boolean).length;
  const [limit, setLimit] = useState(50);
  const dateError = query.from && query.to && query.from > query.to ? 'The start date is after the end date; no records can match.' : null;

  return (
    <div className="flex flex-col gap-3">
      <p className="text-xs text-ink-3">Custody timelines for exact evidence versions in tenant <span className="mono text-ink-2">{scope.tenantId}</span>. Filters match individual custody actions.</p>
      <FilterBar label="Custody filters" activeCount={active} onReset={() => navigate(href(SLUG), { replace: true })} summary={result.state === 'ready' || result.state === 'partial' ? `${result.data.length} evidence timelines contain matching actions` : undefined}>
        <SearchInput label="Search custody by evidence ID, title or action ID" placeholder="Evidence ID, title or action ID" value={query.text} onChange={(v) => update({ text: v })} className="w-full sm:w-72" />
        <div className="w-full sm:w-48">
          <FormField label="Action">
            <Select value={query.action} onChange={(e) => update({ action: e.target.value })} options={[{ value: '', label: 'All actions' }, ...CUSTODY_ACTIONS.map((a) => ({ value: a, label: human(a) }))]} />
          </FormField>
        </div>
        <div className="w-full sm:w-40">
          <FormField label="State (SM-07)">
            <Select value={query.state} onChange={(e) => update({ state: e.target.value })} options={[{ value: '', label: 'All states' }, ...CUSTODY_STATE.values.map((s) => ({ value: s, label: CUSTODY_STATE.meta[s].label }))]} />
          </FormField>
        </div>
        <div className="w-full sm:w-44">
          <FormField label="Recipient type">
            <Select value={query.recipientType} onChange={(e) => update({ recipientType: e.target.value })} options={[{ value: '', label: 'Any' }, ...RECIPIENTS.map((r) => ({ value: r, label: human(r) }))]} />
          </FormField>
        </div>
        <div className="w-full sm:w-48">
          <FormField label="Actor (principal ID)">
            <Input value={query.actor} onChange={(e) => update({ actor: e.target.value.toUpperCase().slice(0, 40) })} placeholder="PRN-SYN-CUSTODIAN-1" />
          </FormField>
        </div>
        <div className="w-full sm:w-36">
          <FormField label="From">
            <Input type="date" value={query.from} onChange={(e) => update({ from: e.target.value })} />
          </FormField>
        </div>
        <div className="w-full sm:w-36">
          <FormField label="To" error={dateError ?? undefined}>
            <Input type="date" value={query.to} onChange={(e) => update({ to: e.target.value })} />
          </FormField>
        </div>
      </FilterBar>
      <ViewStates result={result} reload={reload} deniedCapabilities={A02_SECTION_CAPS.custody} emptyTitle="No permitted custody timelines" loadingLines={8}>
        {(list) =>
          list.length === 0 ? (
            <div className="rounded-lg border border-line p-6 text-center text-sm text-ink-2" data-state="no-match">No custody actions match the current filters.</div>
          ) : (
            <div className="flex flex-col gap-2">
              <DataTable
                caption="Custody timelines (synthetic)"
                dense
                rows={list.slice(0, limit)}
                rowKey={(t) => `${t.evidenceId}@${t.evidenceVersion}`}
                columns={[
                  { key: 'e', header: 'Evidence version', rowHeader: true, sortValue: (t) => t.evidenceId, render: (t) => (
                    <a href={href(SLUG, t.evidenceId, { ...toParams(query), v: String(t.evidenceVersion) })} className="flex flex-col hover:underline" data-custody-link={`${t.evidenceId}@${t.evidenceVersion}`}>
                      <span className="max-w-[22rem] truncate text-ink-1">{t.evidenceTitle}</span>
                      <span className="mono text-[11px] text-ink-3">{t.evidenceId} · v{t.evidenceVersion}</span>
                    </a>
                  ) },
                  { key: 'n', header: 'Actions', sortValue: (t) => t.eventCount, render: (t) => <span className="tabular-nums text-ink-2">{t.eventCount}</span> },
                  { key: 'l', header: 'Last action', sortValue: (t) => t.lastAt, render: (t) => <span className="whitespace-nowrap text-ink-2">{t.lastAt}</span> },
                  { key: 's', header: 'States present', render: (t) => <span className="flex flex-wrap gap-1">{t.states.map((s) => <TokenBadge key={s} vocab={CUSTODY_STATE} value={s} context="State" />)}</span> },
                  { key: 'r', header: 'Recipients', render: (t) => <span className="text-xs text-ink-2">{t.recipientTypes.map(human).join(', ') || '—'}</span> },
                ]}
              />
              {list.length > limit && <Button size="sm" className="self-start" onClick={() => setLimit((n) => n + 50)}>Show 50 more ({list.length - limit} remaining)</Button>}
              <BoundNote>Bounded: 50 timelines rendered per step; each timeline is fetched separately on selection.</BoundNote>
            </div>
          )
        }
      </ViewStates>
    </div>
  );
}

function EventRow({ a, selected, onSelect }: { a: EventAssessment; selected: boolean; onSelect: () => void }) {
  const e = a.event;
  return (
    <li className="relative pl-6" data-event={e.id} data-link={a.link}>
      <span aria-hidden="true" className={cn('absolute left-1 top-2.5 h-3 w-3 rounded-full border-2', a.link === 'LINKED' || a.link === 'GENESIS' ? 'border-st-neutral' : 'border-st-invalid bg-st-invalid/30')} />
      <button
        type="button"
        onClick={onSelect}
        aria-pressed={selected}
        className={cn('flex w-full flex-col gap-1 rounded-md border px-3 py-2 text-left text-xs', selected ? 'border-accent bg-accent/8' : 'border-line hover:bg-surface-2')}
      >
        <span className="flex flex-wrap items-center gap-2">
          <span className="font-semibold text-ink-1">{human(String(e.action))}</span>
          <TokenBadge vocab={CUSTODY_STATE} value={e.state} context="Custody state" />
          <span className="mono text-ink-3">{e.id}</span>
          <span className="text-ink-3">{e.at}</span>
        </span>
        <span className="flex flex-wrap items-center gap-2">
          <TonePill tone={LINK_TONE[a.link]} label={LINK_LABEL[a.link]} context="Continuity" testValue={a.link} square />
          <span className="text-ink-3">Signature:</span>
          <OutcomeBadge outcome={e.signature.outcome} context="Signature" />
          <BasisChip basis={e.signature.basis} />
          <span className="text-ink-2">by <span className="mono">{e.actor.principalId}</span> ({profileName(e.actor.actorProfile)})</span>
        </span>
        {a.notes.map((n) => <span key={n} className="text-st-missing">{n}</span>)}
      </button>
    </li>
  );
}

function CustodyDetail({ id, route }: { id: string; route: Route }) {
  const { adapter, scope, scenario } = useApp();
  const v = route.params.get('v');
  const key = v && /^\d{1,4}$/.test(v) ? `${id}@${v}` : id;
  const [result, reload] = useView(() => adapter.getCustodyTimeline(scope, key), [adapter, scope.actorId, scope.tenantId, scenario, key]);
  const [sel, setSel] = useState<string | null>(route.params.get('event'));
  const [dialog, setDialog] = useState<null | 'request' | 'approve'>(null);
  const [onlyProblems, setOnlyProblems] = useState(false);
  const listParams = Object.fromEntries([...route.params.entries()].filter(([k]) => LIST_KEYS.includes(k)));
  const timeline = result.state === 'ready' || result.state === 'partial' ? result.data : null;
  const assessed = useMemo(() => (timeline ? assessTimeline(timeline.events, timeline.complete) : null), [timeline]);
  const request = projectAction(scope.actorId, 'CAP-11-01', 'request');
  const selected = assessed?.assessments.find((a) => a.event.id === sel) ?? null;
  const approve = selected ? projectAction(scope.actorId, 'CAP-11-01', 'approve', { principalId: scope.principalId, requesterId: selected.event.requestedBy ?? undefined }) : null;

  return (
    <div className="flex flex-col gap-3">
      <a href={href(SLUG, null, listParams)} className="inline-flex items-center gap-1 self-start text-xs text-accent hover:underline">
        <ArrowLeft aria-hidden="true" size={13} /> Back to custody timelines (filters preserved)
      </a>
      <ViewStates result={result} reload={reload} deniedCapabilities={A02_SECTION_CAPS.custody} loadingLines={8}>
        {(t) => {
          const as = assessed!;
          const meta = CONTINUITY_META[as.continuity];
          const shown = onlyProblems ? as.assessments.filter((a) => !['LINKED', 'GENESIS'].includes(a.link) || a.signature !== 'VALID' || a.notes.length) : as.assessments;
          return (
            <div className="flex flex-col gap-3" data-custody={`${t.evidenceId}@${t.evidenceVersion}`} data-continuity={as.continuity}>
              <Card
                title={<span className="flex flex-wrap items-center gap-2"><GitCommitVertical aria-hidden="true" size={15} />{t.evidenceTitle} <SyntheticBadge /></span>}
                subtitle={`${t.evidenceId} · version ${t.evidenceVersion} · ${t.events.length} recorded custody action(s)`}
                actions={<Button size="sm" icon={<PenLine aria-hidden="true" size={14} />} disabledReason={request.allowed ? undefined : request.reason} onClick={() => setDialog('request')}>Request custody action</Button>}
              >
                <div className="flex flex-wrap items-center gap-3 text-xs">
                  <TonePill tone={meta.tone} label={meta.label} context="Continuity" testValue={as.continuity} square />
                  <span className="text-ink-2">{meta.description}</span>
                </div>
                <dl className="mt-3 grid grid-cols-2 gap-x-6 gap-y-2 text-xs sm:grid-cols-3 lg:grid-cols-6">
                  {(Object.keys(LINK_LABEL) as LinkFinding[]).map((k) => <KeyValue key={k} label={LINK_LABEL[k]}><span className="tabular-nums">{as.counts[k]}</span></KeyValue>)}
                </dl>
                <p className="mt-2 text-xs text-ink-2">Signature outcomes other than valid: <strong className="tabular-nums">{as.signatureFailures}</strong>. Recorded continuity is not independent verification of custody; signatures shown are fixture-declared.</p>
                {!t.complete && <Alert tone="warning" title="Timeline marked incomplete by its supplier">Later actions may exist but are not loaded. Continuity cannot be concluded.</Alert>}
                <div className="mt-2 flex flex-wrap gap-3 text-xs">
                  <a className="inline-flex items-center gap-1 text-accent hover:underline" href={href('evidence-vault', t.evidenceId, { v: String(t.evidenceVersion) })}><FileLock2 aria-hidden="true" size={13} />Evidence record</a>
                </div>
              </Card>
              <div className="grid grid-cols-1 gap-3 xl:grid-cols-[minmax(0,1fr)_24rem]">
                <Card title="Timeline (chronological)" actions={
                  <label className="inline-flex items-center gap-1.5 text-xs text-ink-2"><input type="checkbox" checked={onlyProblems} onChange={(e) => setOnlyProblems(e.target.checked)} />Only actions needing attention</label>
                }>
                  {t.events.length === 0 ? <p className="text-xs text-ink-3">No custody actions are observable in this scope. This is not evidence of absence.</p> : (
                    <ol className="relative flex flex-col gap-2 before:absolute before:bottom-2 before:left-[0.69rem] before:top-2 before:w-px before:bg-line" aria-label="Custody actions">
                      {shown.map((a) => <EventRow key={a.event.id} a={a} selected={a.event.id === sel} onSelect={() => setSel(a.event.id)} />)}
                    </ol>
                  )}
                  {onlyProblems && shown.length === 0 && <p className="text-xs text-ink-3">No action needs attention under the display rules.</p>}
                </Card>
                <Card title="Selected action">
                  {selected ? (
                    <div className="flex flex-col gap-2 text-xs" data-testid="custody-event-detail">
                      <dl className="grid grid-cols-2 gap-x-4 gap-y-2">
                        <KeyValue label="Action">{human(String(selected.event.action))}</KeyValue>
                        <KeyValue label="State (SM-07)"><TokenBadge vocab={CUSTODY_STATE} value={selected.event.state} context="Custody state" /></KeyValue>
                        <KeyValue label="Actor"><span className="mono">{selected.event.actor.principalId}</span></KeyValue>
                        <KeyValue label="Recorded at">{selected.event.at}</KeyValue>
                        <KeyValue label="Predecessor">{selected.event.predecessorId ? <button type="button" className="mono text-accent hover:underline" onClick={() => setSel(selected.event.predecessorId)}>{selected.event.predecessorId}</button> : 'None recorded'}</KeyValue>
                        <KeyValue label="Continuity"><TonePill tone={LINK_TONE[selected.link]} label={LINK_LABEL[selected.link]} testValue={selected.link} square /></KeyValue>
                        <KeyValue label="Signature"><span className="flex flex-wrap items-center gap-1"><OutcomeBadge outcome={selected.event.signature.outcome} context="Signature" /><BasisChip basis={selected.event.signature.basis} /></span></KeyValue>
                        <KeyValue label="Signing key">{selected.event.signature.keyRef ?? <span className="text-st-missing">Not recorded</span>}</KeyValue>
                        <KeyValue label="Checkpoint">{selected.event.checkpointRef ?? '—'}</KeyValue>
                        <KeyValue label="Approval">{selected.event.approval ? <span><span className="mono">{selected.event.approval.approverId}</span> at {selected.event.approval.at}</span> : 'None recorded'}</KeyValue>
                        <KeyValue label="Requested by">{selected.event.requestedBy ?? '—'}</KeyValue>
                        <KeyValue label="Verification"><OutcomeBadge outcome={selected.event.verification} context="Custody verification" /></KeyValue>
                      </dl>
                      <p className="text-ink-2">Reason: {selected.event.reason}</p>
                      {selected.event.transfer && (
                        <div className="rounded-md border border-line p-2">
                          <p className="font-semibold text-ink-1">Transfer</p>
                          <p className="text-ink-2">{selected.event.transfer.from} → {selected.event.transfer.to} ({human(selected.event.transfer.recipientType)})</p>
                          <p className={selected.event.transfer.receipt === 'OBSERVED' ? 'text-ink-2' : 'text-st-missing'}>
                            Receipt: {selected.event.transfer.receipt === 'OBSERVED' ? `observed (${selected.event.transfer.receiptRef ?? 'reference not supplied'})` : selected.event.transfer.receipt === 'UNKNOWN' ? 'unknown' : 'not observed'} — receipt is never inferred from release.
                          </p>
                        </div>
                      )}
                      {selected.event.disputeRef && <Alert tone="warning" title={`Disputed (${selected.event.disputeRef})`}>Both claims are preserved; neither is treated as correct by the prototype.</Alert>}
                      {selected.event.correctsId && <p className="text-ink-2">Corrects <span className="mono">{selected.event.correctsId}</span>; the original record is preserved.</p>}
                      {selected.link === 'MISSING_PREDECESSOR' && <p className="flex items-center gap-1 text-st-invalid"><Link2Off aria-hidden="true" size={13} />The referenced predecessor is absent from this timeline.</p>}
                      {parseStateIsProposed(selected.event.state) && (
                        <Button size="sm" className="self-start" disabledReason={approve?.allowed ? undefined : approve?.reason} onClick={() => setDialog('approve')}>Approve proposed action (simulated)</Button>
                      )}
                    </div>
                  ) : <p className="text-xs text-ink-3">Select an action in the timeline to inspect it.</p>}
                </Card>
              </div>
              <SimulatedActionDialog open={dialog === 'request'} onClose={() => setDialog(null)} title="Request custody action (simulated)" capabilityId="CAP-11-01" operation="request" targetId={`${t.evidenceId}@${t.evidenceVersion}`} askExpiry={false} />
              {selected && <SimulatedActionDialog open={dialog === 'approve'} onClose={() => setDialog(null)} title="Approve custody action (simulated)" capabilityId="CAP-11-01" operation="approve" targetId={selected.event.id} requesterId={selected.event.requestedBy ?? undefined} askExpiry={false} />}
            </div>
          );
        }}
      </ViewStates>
    </div>
  );
}

const parseStateIsProposed = (s: unknown) => s === 'PROPOSED';

export function CustodySection({ route }: { route: Route }) {
  return route.detail ? <CustodyDetail id={route.detail} route={route} /> : <CustodyList route={route} />;
}
