/**
 * DASH-12 Audit (canonical section name; M11/M22; CAP-23-01, CAP-11-01) over SYNTHETIC fixtures.
 *
 * Audit records are read-only (ENT-AUDIT is append-only): there is no edit, delete or annotate control.
 * The "outcome" column records how an entry came to exist (RECORDED / ATTEMPTED / DENIED / FAILED /
 * SIMULATED); integrity is a separate, locally computed class over one synthetic segment and is never
 * described as tamper-proof. No secret, key, token or private intelligence appears in any record.
 */
import { useEffect, useState } from 'react';
import { ArrowLeft, ScrollText } from 'lucide-react';
import { useApp } from '../app/AppContext';
import { useView } from '../app/useView';
import { href, navigate, type Route } from '../app/router';
import { ViewStates } from '../components/ViewStates';
import { Card } from '../components/ui/Card';
import { DataTable } from '../components/ui/DataTable';
import { FilterBar } from '../components/ui/FilterBar';
import { Input, Select } from '../components/ui/Input';
import { FormField } from '../components/ui/FormField';
import { Alert } from '../components/ui/Alert';
import { Pagination } from '../components/ui/Pagination';
import { SyntheticBadge } from '../components/ui/StatusBadge';
import { KeyValue, TokenBadge } from '../components/forensic/Forensic';
import { ViewNav } from '../components/a03/A03';
import { A04BasisChip, A04Boundary, CheckTable, ExportControls } from '../components/a04/A04';
import { A04_CAPS, AUDIT_INTEGRITY, AUDIT_OUTCOME } from '../domain/a04';
import { AUDIT_SCOPE_NOTE, entryDigest, verifyAuditSegment, type AuditEntryRecord, type SegmentIntegrity } from '../domain/a04/auditChain';
import { REPORT_DISCLAIMER, toCsv } from '../domain/a04/exports';
import type { AuditQuery, AuditSegmentVM } from '../domain/a04ViewModels';

const SLUG = 'audit';
const PAGE_SIZE = 15;
const LIST_KEYS = ['view', 'q', 'outcome', 'segment', 'actor', 'action', 'from', 'to', 'page'];
const ROLES = ['ACT-ANALYST', 'ACT-AUDITOR', 'ACT-CUSTODIAN', 'ACT-FORENSIC', 'ACT-INCIDENT', 'ACT-ORG-ADMIN', 'ACT-PLATFORM', 'ACT-SOC-MANAGER', 'ACT-VERIFIER', 'ACT-WORKER'];
const ACTION_FAMILIES = ['audit', 'custody', 'evidence', 'health', 'incident', 'membership', 'policy', 'registry', 'report', 'service', 'verification'];

export function auditQueryFromParams(p: URLSearchParams): AuditQuery {
  const allowed = (v: string | null, list: readonly string[]) => (v && list.includes(v) ? v : '');
  const date = (v: string | null) => (v && /^\d{4}-\d{2}-\d{2}$/.test(v) && !Number.isNaN(Date.parse(v)) ? v : '');
  const page = Number(p.get('page'));
  return {
    text: (p.get('q') ?? '').slice(0, 200),
    outcome: allowed(p.get('outcome'), AUDIT_OUTCOME.values),
    segment: (p.get('segment') ?? '').match(/^AUD-SEG-[A-Z]+-\d{2}$/)?.[0] ?? '',
    actor: allowed(p.get('actor'), ROLES),
    action: allowed(p.get('action'), ACTION_FAMILIES),
    from: date(p.get('from')),
    to: date(p.get('to')),
    page: Number.isInteger(page) && page > 0 && page < 10_000 ? page : 1,
    pageSize: PAGE_SIZE,
  };
}
const toParams = (q: AuditQuery): Record<string, string> => ({ q: q.text, outcome: q.outcome, segment: q.segment, actor: q.actor, action: q.action, from: q.from, to: q.to, page: q.page > 1 ? String(q.page) : '' });

/** Cross-section link for an audit target. The destination applies its own scope (uniform denial). */
function targetLink(target: string | null): { to: string; label: string } | null {
  if (!target) return null;
  let m = /^(EV-SYN-\d{6})@(\d+)$/.exec(target);
  if (m) return { to: href('evidence-vault', m[1]!, { v: m[2]! }), label: 'Evidence Vault' };
  if (/^PKG-SYN-\d{4}$/.test(target)) return { to: href('independent-verification', target), label: 'Independent Verification' };
  m = /^(RPT-SYN-\d{4})@(\d+)$/.exec(target);
  if (m) return { to: href('reports', m[1]!, { v: m[2]! }), label: 'Reports' };
  if (/^INC-SYN-\d{4}$/.test(target)) return { to: href('incident-management', target), label: 'Incident Management' };
  if (/^SVC-SYN-[A-Z0-9-]+$/.test(target)) return { to: href('system-health', target), label: 'System Health' };
  return null;
}

const auditCsv = (rows: readonly AuditEntryRecord[], note: string) => toCsv(
  ['auditId', 'segment', 'sequence', 'time', 'actorRole', 'actorPrincipal', 'action', 'target', 'purpose', 'policy', 'outcomeKind', 'correlationId', 'detail', 'entryDigest', 'recordedHead', 'redacted'].map((k) => ({ key: k, label: k })),
  rows.map((e) => ({ ...e, entryDigest: e.integrity.entryDigest, recordedHead: e.integrity.recordedHead, redacted: e.integrity.redacted ? 'yes' : 'no' })),
  [REPORT_DISCLAIMER, note],
);

function EntryList({ route }: { route: Route }) {
  const { adapter, scope, scenario } = useApp();
  const query = auditQueryFromParams(route.params);
  const [text, setText] = useState(query.text);
  const [result, reload] = useView(() => adapter.listAuditEntries(scope, query), [adapter, scope.actorId, scope.tenantId, scenario, JSON.stringify(query)]);
  const update = (patch: Partial<AuditQuery>) => navigate(href(SLUG, null, toParams({ ...query, page: 1, ...patch })), { replace: true });
  const active = [query.text, query.outcome, query.segment, query.actor, query.action, query.from, query.to].filter(Boolean).length;
  const segOptions = result.state === 'ready' || result.state === 'partial' ? result.data.segments.map((s) => ({ value: s.segmentId, label: s.segmentId })) : [];
  return (
    <div className="flex flex-col gap-3">
      <FilterBar label="Audit filters" activeCount={active} onReset={() => { setText(''); navigate(href(SLUG), { replace: true }); }} summary={result.state === 'ready' || result.state === 'partial' ? `${result.data.total} of ${result.data.scopeTotal} entries in this projection match` : undefined}>
        <form className="w-full sm:w-60" role="search" onSubmit={(e) => { e.preventDefault(); update({ text: text.trim().slice(0, 200) }); }}>
          <FormField label="Search audit" hint="Identifier, action, target, actor or correlation; press Enter">
            <Input type="search" value={text} maxLength={200} onChange={(e) => setText(e.target.value)} data-testid="audit-search" />
          </FormField>
        </form>
        <div className="w-full sm:w-36"><FormField label="Outcome"><Select value={query.outcome} onChange={(e) => update({ outcome: e.target.value })} data-testid="audit-outcome" options={[{ value: '', label: 'Any' }, ...AUDIT_OUTCOME.values.map((o) => ({ value: o, label: AUDIT_OUTCOME.meta[o].label }))]} /></FormField></div>
        <div className="w-full sm:w-44"><FormField label="Segment"><Select value={query.segment} onChange={(e) => update({ segment: e.target.value })} options={[{ value: '', label: 'Any' }, ...segOptions]} /></FormField></div>
        <div className="w-full sm:w-40"><FormField label="Actor role"><Select value={query.actor} onChange={(e) => update({ actor: e.target.value })} options={[{ value: '', label: 'Any' }, ...ROLES.map((r) => ({ value: r, label: r }))]} /></FormField></div>
        <div className="w-full sm:w-36"><FormField label="Action family"><Select value={query.action} onChange={(e) => update({ action: e.target.value })} options={[{ value: '', label: 'Any' }, ...ACTION_FAMILIES.map((a) => ({ value: a, label: a }))]} /></FormField></div>
        <div className="w-full sm:w-36"><FormField label="From"><Input type="date" value={query.from} onChange={(e) => update({ from: e.target.value })} /></FormField></div>
        <div className="w-full sm:w-36"><FormField label="To"><Input type="date" value={query.to} onChange={(e) => update({ to: e.target.value })} /></FormField></div>
      </FilterBar>
      <ViewStates result={result} reload={reload} deniedCapabilities={[...A04_CAPS.audit]} emptyTitle="No audit entries in this projection" loadingLines={10}>
        {(page) => (
          <div className="flex flex-col gap-2">
            <p className="text-xs text-ink-2" data-testid="audit-projection" data-projection={page.projection}>{page.projectionNote}</p>
            {page.items.length === 0 ? <p className="rounded-lg border border-line p-4 text-center text-sm text-ink-2" data-state="no-match">No audit entries match the current filters.</p> : (
              <>
                <DataTable caption="Synthetic audit entries (read-only)" dense rows={page.items} rowKey={(e) => `${e.auditId}:${e.integrity.entryDigest}`} columns={[
                  { key: 'id', header: 'Entry', rowHeader: true, render: (e) => <a className="mono text-accent hover:underline" href={href(SLUG, e.auditId, toParams(query))} data-audit-link={e.auditId}>{e.auditId}</a> },
                  { key: 't', header: 'Time', render: (e) => <span className="whitespace-nowrap text-ink-2">{e.time}</span> },
                  { key: 'a', header: 'Actor', render: (e) => <span className="mono text-[11px]">{e.actorRole}{e.actorPrincipal ? ` · ${e.actorPrincipal}` : ''}</span> },
                  { key: 'ac', header: 'Action', render: (e) => <span className="mono text-[11px]">{e.action ?? '—'}</span> },
                  { key: 'tg', header: 'Target', render: (e) => <span className="mono text-[11px] text-ink-2">{e.target ?? (e.integrity.redacted ? 'outside projection' : '—')}</span> },
                  { key: 'o', header: 'Outcome', render: (e) => <TokenBadge vocab={AUDIT_OUTCOME} value={e.outcomeKind} context="Audit outcome" /> },
                  { key: 's', header: 'Segment · seq', render: (e) => <span className="mono text-[11px] text-ink-3">{e.segment} · {e.sequence}</span> },
                ]} />
                <Pagination page={query.page} pageSize={PAGE_SIZE} total={page.total} label="Audit pages" onPageChange={(p) => navigate(href(SLUG, null, toParams({ ...query, page: p })), { replace: true })} />
                <ExportControls name="audit-entries-page" content={() => ({ kind: 'A04 audit entries (current page, prototype)', projection: page.projection, query: toParams(query), entries: page.items })} csv={() => auditCsv(page.items, `projection ${page.projection} · page ${query.page}`)} printTitle="Audit entries (current page)" printBody={() => <ul className="mono flex flex-col gap-0.5 text-[11px]">{page.items.map((e) => <li key={`${e.auditId}:${e.integrity.entryDigest}`}>{e.time} {e.auditId} {e.actorRole} {e.action ?? '—'} {e.outcomeKind}</li>)}</ul>} />
              </>
            )}
          </div>
        )}
      </ViewStates>
    </div>
  );
}

function SegmentList() {
  const { adapter, scope, scenario } = useApp();
  const q = auditQueryFromParams(new URLSearchParams());
  const [result, reload] = useView(() => adapter.listAuditEntries(scope, q), [adapter, scope.actorId, scope.tenantId, scenario]);
  return (
    <ViewStates result={result} reload={reload} deniedCapabilities={[...A04_CAPS.audit]} emptyTitle="No audit segments in this projection">
      {(page) => page.projection === 'CUSTODY_ONLY' ? (
        <p className="rounded-lg border border-line p-4 text-sm text-ink-2" data-testid="segments-not-in-projection">Segment integrity is evaluated over a whole segment. A custody-only projection is a filtered view, not a segment, so no segment recomputation is offered in this scope.</p>
      ) : (
        <DataTable caption="Synthetic audit segments" captionVisible dense rows={page.segments} rowKey={(s) => s.segmentId} columns={[
          { key: 'id', header: 'Segment', rowHeader: true, render: (s) => <a className="mono text-accent hover:underline" href={href(SLUG, s.segmentId)} data-segment-link={s.segmentId}>{s.segmentId}</a> },
          { key: 'st', header: 'Stream', render: (s) => <span className="mono text-[11px] text-ink-2">{s.stream}</span> },
          { key: 'a', header: 'Availability', render: (s) => <span className="text-ink-2">{s.availability === 'AVAILABLE' ? 'Delivered' : 'Unavailable'}</span> },
          { key: 'l', header: 'Declared length', render: (s) => <span className="tabular-nums">{s.declaredLength ?? '—'}</span> },
          { key: 'i', header: 'Illustrates (fixture label)', render: (s) => <span className="text-ink-3">{s.illustrates}</span> },
        ]} />
      )}
    </ViewStates>
  );
}

function EntryDetail({ e, projection }: { e: AuditEntryRecord; projection: string }) {
  const [computed, setComputed] = useState<{ entry: AuditEntryRecord; digest: string | null } | null>(null);
  useEffect(() => {
    if (e.integrity.redacted) return;
    let live = true;
    const record = (digest: string | null) => {
      if (live) setComputed({ entry: e, digest });
    };
    void entryDigest(e).then(record, () => record(null));
    return () => {
      live = false;
    };
  }, [e]);
  const digest = e.integrity.redacted ? null : computed?.entry === e ? computed.digest : 'pending';
  const link = targetLink(e.target);
  const matches = typeof digest === 'string' && digest !== 'pending' ? digest === e.integrity.entryDigest : null;
  return (
    <div className="flex flex-col gap-3 text-xs" data-audit-entry={e.auditId}>
      <dl className="grid grid-cols-1 gap-x-6 gap-y-2 sm:grid-cols-2 lg:grid-cols-4">
        <KeyValue label="Outcome"><TokenBadge vocab={AUDIT_OUTCOME} value={e.outcomeKind} context="Audit outcome" /></KeyValue>
        <KeyValue label="Time">{e.time}</KeyValue>
        <KeyValue label="Actor role"><span className="mono">{e.actorRole}</span></KeyValue>
        <KeyValue label="Actor principal"><span className="mono">{e.actorPrincipal ?? 'outside projection'}</span></KeyValue>
        <KeyValue label="Action"><span className="mono">{e.action ?? '—'}</span></KeyValue>
        <KeyValue label="Target">{link ? <a className="mono text-accent hover:underline" href={link.to} data-target-link={e.target ?? ''}>{e.target} ({link.label})</a> : <span className="mono">{e.target ?? 'outside projection'}</span>}</KeyValue>
        <KeyValue label="Purpose">{e.purpose ?? 'outside projection'}</KeyValue>
        <KeyValue label="Policy"><span className="mono">{e.policy ?? '—'}</span></KeyValue>
        <KeyValue label="Correlation"><span className="mono">{e.correlationId ?? '—'}</span></KeyValue>
        <KeyValue label="Before / after"><span className="mono">{e.beforeRef ?? '—'} → {e.afterRef ?? '—'}</span></KeyValue>
        <KeyValue label="Tenant"><span className="mono">{e.tenant}</span></KeyValue>
        <KeyValue label="Segment"><a className="mono text-accent hover:underline" href={href(SLUG, e.segment)}>{e.segment}</a> · seq {e.sequence}</KeyValue>
      </dl>
      {e.detail && <p className="text-ink-2">{e.detail}</p>}
      <p className="text-ink-3">Projection: {projection}. Audit records are append-only and read-only here; no edit, delete or annotation is possible.</p>
      <Card title="Integrity references" level={3}>
        <dl className="flex flex-col gap-1" data-testid="entry-integrity" data-digest-match={matches === null ? 'NOT_RECOMPUTED' : matches ? 'MATCH' : 'MISMATCH'}>
          <KeyValue label="Recorded entry digest"><span className="mono break-all">{e.integrity.entryDigest}</span></KeyValue>
          <KeyValue label={<span className="flex items-center gap-1">Recomputed entry digest <A04BasisChip basis={e.integrity.redacted ? 'NOT_EVALUATED' : 'BROWSER_COMPUTED'} /></span>}>
            <span className="mono break-all">{digest === 'pending' ? 'Computing…' : digest ?? 'not recomputable: content outside this projection'}</span>
          </KeyValue>
          <KeyValue label="Previous head"><span className="mono break-all">{e.integrity.previousHead}</span></KeyValue>
          <KeyValue label="Recorded head"><span className="mono break-all">{e.integrity.recordedHead}</span></KeyValue>
        </dl>
        {matches === false && <Alert tone="warning" title="Entry digest mismatch" live="status">The recomputed digest differs from the recorded reference. See the segment view for the chain-level result.</Alert>}
        <p className="mt-1 text-ink-3">{AUDIT_SCOPE_NOTE}</p>
      </Card>
    </div>
  );
}

function SegmentDetail({ d }: { d: AuditSegmentVM }) {
  const [res, setRes] = useState<SegmentIntegrity | null>(null);
  useEffect(() => {
    let live = true;
    verifyAuditSegment(d.segment, d.entries, d.checkpoint).then((r) => live && setRes(r));
    return () => {
      live = false;
    };
  }, [d]);
  return (
    <div className="flex flex-col gap-3 text-xs" data-audit-segment={d.segment.segmentId}>
      <dl className="grid grid-cols-1 gap-x-6 gap-y-2 sm:grid-cols-2 lg:grid-cols-4">
        <KeyValue label="Stream"><span className="mono">{d.segment.stream}</span></KeyValue>
        <KeyValue label="Declared length">{d.segment.declaredLength ?? '—'}</KeyValue>
        <KeyValue label="Delivered entries">{d.entries.length}</KeyValue>
        <KeyValue label="Checkpoint">{d.checkpoint ? <span>length {d.checkpoint.length} · <span className="mono">{d.checkpoint.head.slice(0, 16)}…</span></span> : 'none configured for this segment'}</KeyValue>
      </dl>
      {d.checkpoint && <p className="text-ink-3">Checkpoint basis: {d.checkpoint.basis}</p>}
      <div role="status" className="flex flex-col gap-1 rounded-md border border-line bg-surface-2 px-3 py-2" data-testid="segment-integrity" data-integrity={res?.integrityClass ?? 'PENDING'}>
        <span className="flex flex-wrap items-center gap-2"><span className="font-semibold text-ink-1">Segment integrity</span>{res ? <TokenBadge vocab={AUDIT_INTEGRITY} value={res.integrityClass} context="Segment integrity" /> : <span className="text-ink-3">Recomputing…</span>}</span>
        {res && <span className="text-ink-2">{AUDIT_INTEGRITY.meta[res.integrityClass].description}</span>}
        <span className="text-ink-3">{AUDIT_SCOPE_NOTE}</span>
      </div>
      {res && (
        <>
          <CheckTable checks={[res.check]} caption="Chain check" />
          <ul className="grid grid-cols-1 gap-1 sm:grid-cols-2" data-testid="segment-findings">
            <li>Missing sequences: <span className="mono">{res.missingSequences.join(', ') || 'none'}</span></li>
            <li>Duplicate sequences: <span className="mono">{res.duplicateSequences.join(', ') || 'none'}</span></li>
            <li>Conflicting sequences: <span className="mono">{res.conflictingSequences.join(', ') || 'none'}</span></li>
            <li>Outside projection: <span className="mono">{res.redactedSequences.join(', ') || 'none'}</span></li>
            <li className="sm:col-span-2">Recomputed head: <span className="mono break-all">{res.computedHead ?? '—'}</span></li>
          </ul>
          {res.entries.length > 0 && (
            <DataTable caption="Per-entry recomputation" captionVisible dense rows={res.entries} rowKey={(f) => `${f.sequence}:${f.auditId}`} columns={[
              { key: 's', header: 'Seq', rowHeader: true, render: (f) => <span className="tabular-nums">{f.sequence}</span> },
              { key: 'id', header: 'Entry', render: (f) => <a className="mono text-accent hover:underline" href={href(SLUG, f.auditId)}>{f.auditId}</a> },
              { key: 'd', header: 'Digest', render: (f) => <span data-entry-digest={f.digestMatches === null ? 'NOT_RECOMPUTED' : f.digestMatches ? 'MATCH' : 'MISMATCH'}>{f.digestMatches === null ? 'not recomputed' : f.digestMatches ? 'matches' : 'MISMATCH'}</span> },
              { key: 'l', header: 'Link', render: (f) => <span>{f.linkMatches === null ? 'not evaluated (after gap)' : f.linkMatches ? 'matches' : 'MISMATCH'}</span> },
              { key: 'n', header: 'Note', render: (f) => <span className="text-ink-3">{f.note}</span> },
            ]} />
          )}
          <ExportControls name={`${d.segment.segmentId}-integrity`} content={() => ({ kind: 'A04 local audit segment recomputation (prototype)', segment: d.segment, checkpoint: d.checkpoint, projection: d.projection, result: res })} csv={() => auditCsv(d.entries, `segment ${d.segment.segmentId} · integrity ${res.integrityClass}`)} printTitle={`${d.segment.segmentId} integrity`} printBody={() => <><p>Segment {d.segment.segmentId}: {res.integrityClass}</p><p>{res.check.detail}</p><p>{AUDIT_SCOPE_NOTE}</p></>} />
        </>
      )}
    </div>
  );
}

function SegmentView({ id }: { id: string }) {
  const { adapter, scope, scenario } = useApp();
  const [seg, reload] = useView(() => adapter.getAuditSegment(scope, id), [adapter, scope.actorId, scope.tenantId, scenario, id]);
  return (
    <ViewStates result={seg} reload={reload} deniedCapabilities={[...A04_CAPS.audit]} loadingLines={8}>
      {(d) => <Card title={<span className="flex flex-wrap items-center gap-2"><ScrollText aria-hidden="true" size={15} />Audit segment {d.segment.segmentId} <SyntheticBadge /></span>}><SegmentDetail d={d} /></Card>}
    </ViewStates>
  );
}

function EntryView({ id }: { id: string }) {
  const { adapter, scope, scenario } = useApp();
  const [entry, reload] = useView(() => adapter.getAuditEntry(scope, id), [adapter, scope.actorId, scope.tenantId, scenario, id]);
  return (
    <ViewStates result={entry} reload={reload} deniedCapabilities={[...A04_CAPS.audit]} loadingLines={8}>
      {(d) => <Card title={<span className="flex flex-wrap items-center gap-2"><ScrollText aria-hidden="true" size={15} />Audit entry {d.entry.auditId} <SyntheticBadge /></span>}><EntryDetail e={d.entry} projection={d.projection} /></Card>}
    </ViewStates>
  );
}

function AuditDetail({ id, route }: { id: string; route: Route }) {
  const isSegment = id.startsWith('AUD-SEG-');
  const listParams = Object.fromEntries([...route.params.entries()].filter(([k]) => LIST_KEYS.includes(k)));
  return (
    <div className="flex flex-col gap-3">
      <a href={href(SLUG, null, isSegment ? { view: 'segments' } : listParams)} className="inline-flex items-center gap-1 self-start text-xs text-accent hover:underline"><ArrowLeft aria-hidden="true" size={13} /> Back to Audit{isSegment ? ' segments' : ' (filters preserved)'}</a>
      {isSegment ? <SegmentView id={id} /> : <EntryView id={id} />}
    </div>
  );
}

export function AuditSection({ route }: { route: Route }) {
  if (route.detail) return <AuditDetail id={route.detail} route={route} />;
  const view = route.params.get('view') === 'segments' ? 'segments' : 'entries';
  return (
    <div className="flex flex-col gap-3">
      <A04Boundary>Audit entries are synthetic, read-only and contain no secrets. Integrity is recomputed locally over one segment at a time under a prototype model; it is not a tamper-proof guarantee or a production audit encoding.</A04Boundary>
      <ViewNav label="Audit views" active={view} items={[
        { id: 'entries', label: 'Entries', to: href(SLUG) },
        { id: 'segments', label: 'Segment integrity', to: href(SLUG, null, { view: 'segments' }) },
      ]} />
      {view === 'entries' ? <EntryList route={route} /> : <SegmentList />}
    </div>
  );
}
