import { ArrowDown } from 'lucide-react';
import { href } from '../../app/router';
import { ProvenanceGraphPanel, ProvenanceTenantPanels } from './ProvenanceGraphLive';
import { inventoryFor } from '../domain/inventory';
import { buildLineage, MAX_INTENT_NODES, type LineageEdge, type LineageNode } from '../domain/lineage';
import { intentHeadline } from '../domain/assurance';
import { HeadlinePill, LiveView, Mono, SectionHeader, fmtTime, useLive, useStore } from '../ui/core';
import type { EvidenceDetail } from '../api/schemas';
import { Card } from '../../components/ui/Card';
import { DataTable } from '../../components/ui/DataTable';
import { Alert } from '../../components/ui/Alert';

const INV = inventoryFor('DASH-03');

export function ProvenanceLive({ detail, params }: { detail: string | null; params: URLSearchParams }) {
  const store = useStore();
  const graph = store.can('provenance.read');
  const view = params.get('view') === 'lineage' || !graph ? 'lineage' : 'graph';
  return (
    <div className="flex flex-col gap-4">
      <SectionHeader inv={INV}>
        {detail && graph && (
          <nav aria-label="Provenance views" className="flex flex-wrap gap-1 border-b border-line" data-testid="provenance-subnav">
            <a href={href('evidence-provenance', detail)} aria-current={view === 'graph' ? 'page' : undefined} className={`px-3 py-1.5 text-[13px] ${view === 'graph' ? 'border-b-2 border-accent text-ink-1' : 'text-ink-3 hover:text-ink-1'}`}>Engine G provenance graph (MEC05)</a>
            <a href={href('evidence-provenance', detail, { view: 'lineage' })} aria-current={view === 'lineage' ? 'page' : undefined} className={`px-3 py-1.5 text-[13px] ${view === 'lineage' ? 'border-b-2 border-accent text-ink-1' : 'text-ink-3 hover:text-ink-1'}`}>Integrity lineage (MEC04.02)</a>
          </nav>
        )}
      </SectionHeader>
      {detail
        ? (view === 'graph' ? <ProvenanceGraphPanel evidenceId={detail} params={params} /> : <LineageView id={detail} />)
        : <>{store.can('evidence.read') && <Chooser />}{graph && <ProvenanceTenantPanels />}</>}
    </div>
  );
}

function Chooser() {
  const store = useStore();
  const load = useLive('evidence:list', (signal) => store.endpoints.listEvidence({ signal }));
  return (
    <Card title="Choose an evidence item" subtitle="Lineage is reconstructed for one item at a time (bounded).">
      <LiveView load={load} what="evidence" empty={(x) => x.length === 0}>
        {(items) => (
          <ul className="grid grid-cols-1 gap-1 sm:grid-cols-2">
            {items.slice(0, 50).map((e) => (
              <li key={e.evidence_id}><a className="block rounded border border-line px-2 py-1.5 text-[13px] hover:bg-surface-3" href={href('evidence-provenance', e.evidence_id)}><span className="font-mono text-[12px] text-accent">{e.evidence_id.slice(0, 8)}…</span> <span className="text-ink-2">{e.source_id}</span> <span className="text-[11px] text-ink-3">{fmtTime(e.received_at)}</span></a></li>
            ))}
          </ul>
        )}
      </LiveView>
    </Card>
  );
}

const KIND_LABEL: Record<LineageEdge['kind'], string> = {
  ACQUIRED_FROM: 'acquired from (declared)', DESCRIBED_BY: 'described by', CHAINED_AT: 'chained at', LEAF_OF: 'leaf of', COMMITTED_BY: 'commitment requested by',
};

function LineageView({ id }: { id: string }) {
  const store = useStore();
  const load = useLive(`evidence:${id}`, (signal) => store.endpoints.evidence(id, { signal }));
  return <LiveView load={load} what="This evidence item" lines={8}>{(ev) => <LineageBody ev={ev} />}</LiveView>;
}

function LineageBody({ ev }: { ev: EvidenceDetail }) {
  const l = buildLineage(ev);
  const byId = new Map(l.nodes.map((n) => [n.id, n]));
  const intentFor = (n: LineageNode) => ev.registry_intents.find((i) => i.intent_id === n.ref);
  return (
    <>
      <Card title="Integrity lineage" subtitle={`Evidence ${ev.evidence_id}. ${l.nodes.length} node(s), ${l.edges.length} typed edge(s), each from a stored identifier.`}>
        <ol className="flex flex-col gap-1" aria-label="Lineage, from evidence to commitments" data-testid="lineage">
          {l.nodes.map((n, idx) => {
            const inbound = l.edges.find((e) => e.to === n.id);
            const intent = n.kind === 'REGISTRY_INTENT' ? intentFor(n) : undefined;
            return (
              <li key={n.id} data-node-kind={n.kind}>
                {idx > 0 && inbound && (
                  <p className="flex items-center gap-1 pl-3 text-[11.5px] text-ink-3"><ArrowDown aria-hidden="true" size={12} /> {byId.get(inbound.from)?.label ?? inbound.from} — <span className="font-semibold">{KIND_LABEL[inbound.kind]}</span> <span className="italic">({inbound.basis})</span></p>
                )}
                <div className="rounded border border-line bg-surface-2/40 px-3 py-2 text-[13px]">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="rounded border border-line px-1 font-mono text-[10.5px] text-ink-3">{n.kind}</span>
                    <span className="text-ink-1">{n.label}</span>
                    {intent && <HeadlinePill h={intentHeadline(intent)} />}
                    {n.at && <span className="text-[11.5px] text-ink-3">{fmtTime(n.at)}</span>}
                  </div>
                  <div className="mt-1">{n.kind === 'REGISTRY_INTENT' ? <a className="font-mono text-[12px] text-accent underline" href={href('registry', n.ref)}>{n.ref}</a> : n.kind === 'SOURCE' ? <span className="text-[12px] text-ink-2">{n.ref}</span> : <Mono value={n.ref} short label={`${n.kind} reference`} />}</div>
                </div>
              </li>
            );
          })}
        </ol>
        {l.truncated && <p className="mt-2 text-[12px] text-st-missing" role="note">Truncated: only the first {MAX_INTENT_NODES} intents are shown.</p>}
      </Card>
      {l.missing.length > 0 && <Alert tone="warning" title="Missing or not yet recorded"><ul className="list-disc pl-5">{l.missing.map((m) => <li key={m}>{m}</li>)}</ul></Alert>}
      <Card title="Edges (table view)">
        <DataTable caption="Lineage edges" rows={l.edges} rowKey={(e) => `${e.from}>${e.to}`}
          columns={[
            { key: 'from', header: 'From', rowHeader: true, render: (e) => byId.get(e.from)?.label ?? e.from },
            { key: 'kind', header: 'Relationship', render: (e) => KIND_LABEL[e.kind] },
            { key: 'to', header: 'To', render: (e) => byId.get(e.to)?.label ?? e.to },
            { key: 'basis', header: 'Recorded basis', render: (e) => <span className="text-[12px] text-ink-3">{e.basis}</span> },
          ]} />
      </Card>
    </>
  );
}
