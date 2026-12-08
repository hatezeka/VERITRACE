import { useState, type ReactNode } from 'react';
import { ArrowLeft, History, RefreshCw, ShieldQuestion } from 'lucide-react';
import { href } from '../../app/router';
import { inventoryFor } from '../domain/inventory';
import { CLASS_LABEL, dimensionRows, intentHeadline, requalificationHeadline, type AssuranceClass } from '../domain/assurance';
import { ASSURANCE_DIMENSION, INTENT_STATE, UPSTREAM_KIND } from '../domain/vocabulary';
import { distinct, filterIntents, paginate } from '../domain/lists';
import {
  ActionResult, Badge, Button, Dl, HeadlinePill, LiveView, Mono, NoAccess, SectionHeader, UpstreamNotice, errorText, fmtTime, useLive, useStore,
} from '../ui/core';
import type { Attempt, Binding, Intent, IntentDetail, Requalification } from '../api/schemas';
import { Card } from '../../components/ui/Card';
import { DataTable } from '../../components/ui/DataTable';
import { FilterBar } from '../../components/ui/FilterBar';
import { SearchInput, Select, Textarea } from '../../components/ui/Input';
import { FormField } from '../../components/ui/FormField';
import { Pagination } from '../../components/ui/Pagination';
import { Dialog } from '../../components/ui/Dialog';
import { Tabs } from '../../components/ui/Tabs';
import { KeyValue, TonePill } from '../../components/forensic/Forensic';

const INV = inventoryFor('DASH-09');
type Result = { tone: 'success' | 'error' | 'warning' | 'info'; title: string; body: ReactNode } | null;

export function RegistryLive({ detail }: { detail: string | null }) {
  return detail ? <IntentView id={detail} /> : <RegistryHome />;
}

function RegistryHome() {
  const store = useStore();
  const [tab, setTab] = useState('intents');
  return (
    <div className="flex flex-col gap-4">
      <SectionHeader inv={INV} />
      <Tabs label="Registry views" value={tab} onChange={setTab} items={[
        { id: 'intents', label: 'Commitment intents', content: tab === 'intents' ? <IntentList /> : null },
        { id: 'batches', label: 'Merkle batches', content: tab === 'batches' ? (store.can('batch.read') ? <BatchList /> : <NoAccess operation="batch.read" />) : null },
      ]} />
    </div>
  );
}

function IntentList() {
  const store = useStore();
  const load = useLive('registry:intents', (signal) => store.endpoints.listIntents({ signal }));
  const [q, setQ] = useState('');
  const [state, setState] = useState('');
  const [subject, setSubject] = useState('');
  const [cls, setCls] = useState<AssuranceClass | ''>('');
  const [page, setPage] = useState(1);
  return (
    <LiveView load={load} what="Registry intents">
      {({ items, configured }) => {
        const filtered = filterIntents(items, { q, state, subject, cls });
        const pg = paginate(filtered, page, 25);
        return (
          <Card title="Commitment intents" subtitle={`${items.length} newest intent(s) (maximum 200). Registry ${configured ? 'is configured' : 'is NOT configured in this deployment'}.`}>
            <div className="flex flex-col gap-3">
              <UpstreamNotice kinds={new Set(items.map((i) => i.upstream_kind))} />
              <FilterBar label="Intent filters" activeCount={[q, state, subject, cls].filter(Boolean).length} onReset={() => { setQ(''); setState(''); setSubject(''); setCls(''); setPage(1); }} summary={`${filtered.length} of ${items.length} shown`}>
                <SearchInput label="Search intents" placeholder="Search id, TAR, reason, payload digest…" value={q} onChange={(v) => { setQ(v); setPage(1); }} />
                <Select className="sm:w-60" aria-label="Intent state" value={state} onChange={(e) => { setState(e.target.value); setPage(1); }} options={[{ value: '', label: 'All states' }, ...distinct(items, (i) => i.state).map((s) => ({ value: s, label: s }))]} />
                <Select className="sm:w-60" aria-label="Subject type" value={subject} onChange={(e) => { setSubject(e.target.value); setPage(1); }} options={[{ value: '', label: 'All subjects' }, ...distinct(items, (i) => i.subject_type).map((s) => ({ value: s, label: s }))]} />
                <Select className="sm:w-60" aria-label="Assurance class" value={cls} onChange={(e) => { setCls(e.target.value as AssuranceClass | ''); setPage(1); }} options={[{ value: '', label: 'All assurance classes' }, ...(Object.keys(CLASS_LABEL) as AssuranceClass[]).map((c) => ({ value: c, label: CLASS_LABEL[c] }))]} />
              </FilterBar>
              <DataTable<Intent>
                caption="Registry commitment intents"
                rows={pg.rows}
                rowKey={(i) => i.intent_id}
                initialSort={{ key: 'created', dir: 'desc' }}
                empty="No intents match the current filters."
                columns={[
                  { key: 'id', header: 'Intent', rowHeader: true, render: (i) => <a className="font-mono text-[12px] text-accent hover:underline" href={href('registry', i.intent_id)}>{i.intent_id.slice(0, 8)}…<span className="sr-only"> open intent</span></a> },
                  { key: 'created', header: 'Created', render: (i) => <span className="whitespace-nowrap text-[12px]">{fmtTime(i.created_at)}</span>, sortValue: (i) => i.created_at },
                  { key: 'subject', header: 'Subject', render: (i) => <span className="text-[12px]">{i.subject_type}</span> },
                  { key: 'upstream', header: 'Upstream', render: (i) => <Badge vocab={UPSTREAM_KIND} value={i.upstream_kind} context="Upstream" /> },
                  { key: 'tar', header: 'TAR', render: (i) => <Mono value={i.tar_id} short label="TAR id" /> },
                  { key: 'headline', header: 'Commitment assurance', render: (i) => <HeadlinePill h={intentHeadline(i)} context="Commitment assurance" /> },
                ]}
              />
              <Pagination page={pg.page} pageSize={pg.pageSize} total={pg.total} onPageChange={setPage} label="Intent pages" />
            </div>
          </Card>
        );
      }}
    </LiveView>
  );
}

function BatchList() {
  const store = useStore();
  const load = useLive('registry:batches', (signal) => store.endpoints.listBatches({ signal }));
  const [page, setPage] = useState(1);
  return (
    <LiveView load={load} what="Merkle batches">
      {(items) => {
        const pg = paginate(items, page, 25);
        return (
          <Card title="Merkle batches" subtitle="Deadline-bounded RFC 9162 batches (Engine F). Newest 100.">
            <DataTable caption="Merkle batches" rows={pg.rows} rowKey={(b) => b.batch_id} empty="No batches."
              columns={[
                { key: 'id', header: 'Batch', rowHeader: true, render: (b) => <Mono value={b.batch_id} short label="batch ID" /> },
                { key: 'state', header: 'State', render: (b) => b.state },
                { key: 'size', header: 'Leaves', render: (b) => b.size, className: 'text-right' },
                { key: 'alg', header: 'Tree algorithm', render: (b) => <span className="text-[12px]">{b.tree_alg}</span> },
                { key: 'root', header: 'Root', render: (b) => <Mono value={b.root} short label="Merkle root" /> },
                { key: 'sealed', header: 'Sealed', render: (b) => <span className="text-[12px]">{fmtTime(b.sealed_at)}</span> },
              ]} />
            <div className="mt-3"><Pagination page={pg.page} pageSize={pg.pageSize} total={pg.total} onPageChange={setPage} label="Batch pages" /></div>
          </Card>
        );
      }}
    </LiveView>
  );
}

function IntentView({ id }: { id: string }) {
  const store = useStore();
  const load = useLive(`registry:intent:${id}`, (signal) => store.endpoints.intent(id, { signal }));
  return (
    <div className="flex flex-col gap-4">
      <SectionHeader inv={INV}>
        <a href={href('registry')} className="inline-flex w-fit items-center gap-1 text-[13px] text-accent hover:underline"><ArrowLeft aria-hidden="true" size={14} /> Commitment intents</a>
      </SectionHeader>
      <LiveView load={load} what="This intent" lines={10}>{(d) => <IntentBody d={d} reload={load.reload} />}</LiveView>
    </div>
  );
}

function IntentBody({ d, reload }: { d: IntentDetail; reload: () => void }) {
  const store = useStore();
  const [result, setResult] = useState<Result>(null);
  const [requalOpen, setRequalOpen] = useState(false);
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState<string | null>(null);
  const headline = intentHeadline(d, d.disposition);
  const original = intentHeadline({ ...d, genuine_anchor: d.genuine_anchor }, null);

  const reconcile = async () => {
    setBusy('reconcile'); setResult(null);
    try {
      const { data } = await store.endpoints.reconcile(d.intent_id);
      setResult({ tone: 'info', title: `Reconciliation ${data.reconciliation} (HTTP 202)`, body: 'Read-only reconciliation was queued. It reads Registry and chain state and never re-dispatches. Reload to see new observations.' });
    } catch (e) { setResult({ tone: 'error', title: 'Reconciliation refused', body: errorText(e) }); }
    finally { setBusy(null); }
  };

  const requalify = async () => {
    setRequalOpen(false); setBusy('requalify'); setResult(null);
    try {
      const { data } = await store.endpoints.requalify(d.intent_id, reason.trim());
      const h = requalificationHeadline(data);
      setResult({ tone: h.cls === 'GENUINE_VERIFIED' ? 'success' : h.cls === 'SIMULATED_VERIFIED' ? 'info' : 'warning', title: 'Requalification recorded as a new linked record (HTTP 201)', body: <>Outcome: <HeadlinePill h={h} />. Dispatches before/after: {data.dispatches_before ?? '—'} / {data.dispatches_after ?? '—'}. The original {data.original_state} observation is unchanged.</> });
      store.cache.invalidate('registry:'); store.cache.invalidate('evidence:'); setReason(''); reload();
    } catch (e) { setResult({ tone: 'error', title: 'Requalification refused', body: errorText(e) }); }
    finally { setBusy(null); }
  };

  return (
    <div className="flex flex-col gap-4" data-intent-id={d.intent_id}>
      <UpstreamNotice kinds={new Set([d.upstream_kind])} />
      <Card title="Commitment assurance" subtitle="Headline for this intent. It never summarizes away the separate dimensions below.">
        <div className="flex flex-col gap-3">
          <div data-testid="intent-headline"><HeadlinePill h={headline} context="Commitment assurance" /></div>
          <p className="text-[13px] text-ink-2">{headline.description}</p>
          <Dl cols={3}>
            <KeyValue label="Intent ID"><Mono value={d.intent_id} label="intent ID" /></KeyValue>
            <KeyValue label="Subject">{d.subject_type} <Mono value={d.subject_id} short label="subject ID" /></KeyValue>
            <KeyValue label="Profile">{d.profile}</KeyValue>
            <KeyValue label="Upstream kind"><Badge vocab={UPSTREAM_KIND} value={d.upstream_kind} /></KeyValue>
            <KeyValue label="Evidence profile">{d.evidence_profile}</KeyValue>
            <KeyValue label="Genuine anchor (server)">{d.genuine_anchor ? 'Yes' : 'No'}</KeyValue>
            <KeyValue label="TAR"><Mono value={d.tar_id} label="TAR id" /></KeyValue>
            <KeyValue label="Registry version">{d.registry_version ?? '—'}</KeyValue>
            <KeyValue label="Writer scope">{d.writer_scope ?? '—'}</KeyValue>
            <KeyValue label="Payload SHA-256"><Mono value={d.payload_sha256} short label="payload SHA-256" /></KeyValue>
            <KeyValue label="Created">{fmtTime(d.created_at)}</KeyValue>
            <KeyValue label="Updated">{fmtTime(d.updated_at)}</KeyValue>
          </Dl>
        </div>
      </Card>

      <Card title="Original observation and requalifications" subtitle="The original verdict is the historical record. Each requalification is a separate, read-only, linked record.">
        <ol className="flex flex-col gap-3" data-testid="requalification-history">
          <li className="rounded border border-line p-3" data-testid="original-observation">
            <div className="flex flex-wrap items-center gap-2 text-[13px]">
              <History aria-hidden="true" size={14} className="text-ink-3" />
              <span className="font-semibold text-ink-1">Original observation (retained)</span>
              <Badge vocab={INTENT_STATE} value={d.state} context="Original intent state" />
              {d.reason && <span className="font-mono text-[12px] text-ink-2">{d.reason}</span>}
              <span className="text-[12px] text-ink-3">recorded {fmtTime(d.updated_at)}</span>
            </div>
            {original.cls !== headline.cls && <p className="mt-1 text-[12px] text-ink-3">The headline above reflects the latest requalification; this original observation is not replaced.</p>}
          </li>
          {d.requalifications.map((r) => <RequalCard key={r.requalification_id} r={r} />)}
          {d.requalifications.length === 0 && <li className="text-[13px] text-ink-3">No requalification has been recorded for this intent.</li>}
        </ol>
      </Card>

      <Card title="Assurance dimensions" subtitle="Each dimension is evaluated and shown separately; they are never combined into a score.">
        <DataTable caption="Per-dimension assurance" rows={dimensionRows(d.assurance)} rowKey={(r) => r.dimension}
          columns={[
            { key: 'dim', header: 'Dimension', rowHeader: true, render: (r) => <span>{ASSURANCE_DIMENSION[r.dimension] ?? r.dimension}</span> },
            { key: 'status', header: 'Status', render: (r) => <span title={r.meaning.description}><TonePill tone={r.meaning.tone} label={r.meaning.label} testValue={r.status} context={ASSURANCE_DIMENSION[r.dimension] ?? r.dimension} /></span> },
            { key: 'detail', header: 'Observation', render: (r) => <span className="text-[12px] text-ink-2">{r.detail ?? '—'}</span> },
          ]} />
      </Card>

      <Card title="Chain bindings" subtitle="Values read independently from the chain and the Registry by the gateway. A successful HTTP response alone is never a commitment.">
        <DataTable<Binding> caption="Chain bindings" rows={d.bindings} rowKey={(b) => `${b.tx_hash}-${b.observed_at}`} empty="No chain binding was observed."
          columns={[
            { key: 'status', header: 'Binding status', rowHeader: true, render: (b) => <span className="font-mono text-[12px]">{b.status}</span> },
            { key: 'upstream', header: 'Upstream', render: (b) => <Badge vocab={UPSTREAM_KIND} value={b.upstream_kind ?? 'UNDECLARED'} /> },
            { key: 'chain', header: 'Chain / block', render: (b) => <span className="text-[12px]">chain {b.chain_id ?? '—'} · block {b.block_number ?? '—'}</span> },
            { key: 'tx', header: 'Transaction', render: (b) => <Mono value={b.tx_hash} short label="transaction hash" /> },
            { key: 'receipt', header: 'Receipt', render: (b) => <span className="text-[12px]">status {b.receipt_status ?? '—'} · log {b.log_index ?? '—'}</span> },
            { key: 'contract', header: 'Contract', render: (b) => <Mono value={b.contract_address} short label="contract address" /> },
            { key: 'genesis', header: 'Genesis', render: (b) => <Mono value={b.genesis_hash} short label="genesis hash" /> },
            { key: 'conf', header: 'Confirmations', render: (b) => <span className="text-[12px]">{b.confirmations ?? '—'} · {b.confirmation_status ?? '—'}</span> },
            { key: 'obs', header: 'Observed', render: (b) => <span className="text-[12px]">{fmtTime(b.observed_at)}</span> },
          ]} />
      </Card>

      <Card title="Attempts" subtitle="Dispatch and observation attempts in order. Observations are shown as recorded text.">
        <ol className="flex flex-col gap-2" data-testid="attempts">
          {d.attempts.map((a) => <AttemptRow key={a.attempt_no} a={a} />)}
          {d.attempts.length === 0 && <li className="text-[13px] text-ink-3">No attempt recorded.</li>}
        </ol>
      </Card>

      <Card title="Actions" subtitle="Both actions are read-only toward the Registry and chain: they never dispatch or replay a write.">
        <div className="flex flex-wrap gap-2">
          {store.can('registry.reconcile') ? <Button onClick={() => void reconcile()} disabled={!!busy} icon={<RefreshCw aria-hidden="true" size={15} />}>{busy === 'reconcile' ? 'Queuing…' : 'Queue read-only reconciliation'}</Button> : <NoAccess operation="registry.reconcile" />}
          {store.can('registry.requalify') && d.state === 'INVALID' && <Button onClick={() => setRequalOpen(true)} disabled={!!busy} icon={<ShieldQuestion aria-hidden="true" size={15} />}>{busy === 'requalify' ? 'Requalifying…' : 'Requalify read-only'}</Button>}
          {store.can('registry.requalify') && d.state !== 'INVALID' && <span className="text-[12px] text-ink-3">Requalification applies only to INVALID intents.</span>}
        </div>
        <div className="mt-3" data-testid="action-result"><ActionResult result={result} /></div>
      </Card>

      <Dialog open={requalOpen} onClose={() => setRequalOpen(false)} title="Requalify this intent (read-only)?"
        description="All mandatory independent checks re-run against the Registry and chain without any write. The result is stored as a new linked record."
        footer={<><Button variant="ghost" onClick={() => setRequalOpen(false)}>Cancel</Button><Button variant="primary" disabled={reason.trim().length < 8} onClick={() => void requalify()}>Requalify</Button></>}>
        <FormField label="Reason" required hint="At least 8 characters. Recorded in the audit trail.">
          <Textarea value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} rows={3} />
        </FormField>
      </Dialog>
    </div>
  );
}

function RequalCard({ r }: { r: Requalification }) {
  const h = requalificationHeadline(r);
  return (
    <li className="rounded border border-line p-3" data-testid="requalification" data-requalification-id={r.requalification_id}>
      <div className="flex flex-wrap items-center gap-2 text-[13px]">
        <span className="font-semibold text-ink-1">Requalification</span>
        <HeadlinePill h={h} context="Requalification outcome" />
        {r.classification && <span className="font-mono text-[12px] text-ink-2">{r.classification}</span>}
      </div>
      <Dl cols={3}>
        <KeyValue label="Record"><Mono value={r.requalification_id} short label="requalification ID" /></KeyValue>
        <KeyValue label="Original state retained">{r.original_state}{r.original_reason ? ` (${r.original_reason})` : ''}</KeyValue>
        <KeyValue label="Reason">{r.reason}</KeyValue>
        <KeyValue label="Reference transaction"><Mono value={r.ref_tx_hash} short label="reference transaction" /></KeyValue>
        <KeyValue label="Dispatches before / after">{r.dispatches_before ?? '—'} / {r.dispatches_after ?? '—'}</KeyValue>
        <KeyValue label="Completed">{fmtTime(r.completed_at)}</KeyValue>
      </Dl>
    </li>
  );
}

function AttemptRow({ a }: { a: Attempt }) {
  const obs = a.observations === null || a.observations === undefined ? null : JSON.stringify(a.observations, null, 1);
  return (
    <li className="rounded border border-line p-2.5 text-[13px]">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono text-[12px] text-ink-3">#{a.attempt_no}</span>
        <span className="font-semibold">{a.kind}</span>
        <span className="font-mono text-[12px]">{a.state}</span>
        {a.http_status !== null && <span className="text-[12px] text-ink-3">HTTP {a.http_status}</span>}
        <span className="text-[12px] text-ink-3">{fmtTime(a.started_at)} → {fmtTime(a.completed_at)}</span>
        {a.error && <span className="text-[12px] text-st-invalid">{a.error}</span>}
      </div>
      {obs && (
        <details className="mt-1">
          <summary className="cursor-pointer text-[12px] text-ink-3">Recorded observations ({Math.round(obs.length / 1024 * 10) / 10} KiB, text)</summary>
          <pre className="mt-1 max-h-64 overflow-auto whitespace-pre-wrap break-all rounded bg-surface-2 p-2 font-mono text-[11px] text-ink-2">{obs.slice(0, 200_000)}</pre>
        </details>
      )}
    </li>
  );
}
