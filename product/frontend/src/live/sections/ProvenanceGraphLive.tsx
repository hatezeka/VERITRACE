/**
 * DASH-03 Engine G provenance graph (MEC05 IF-12, CAP-10-01/02 — laboratory).
 *
 * The graph shows only the nodes and edges the server returned: no edge is inferred and two artifacts are never
 * linked because they share a digest. Edges are attributed assertions styled by `support_status`; CONFLICTED edges
 * are visible. PARTIAL reads "partial — not proof of absence" with every truncation reason. `unavailable[]`,
 * `open_decisions` and `projection_sha256` are shown verbatim. A table alternative lists every node and edge.
 * There is no list-projections route, so the console says "unavailable — no list route" rather than "empty".
 */
import { Suspense, lazy, useMemo, useState, type ReactNode } from 'react';
import { GitBranch, Scale, ShieldQuestion } from 'lucide-react';
import { href } from '../../app/router';
import {
  APPENDABLE_EDGE_TYPES, AVAILABILITY, COMPLETENESS, CONFLICT_STATUS, CONSISTENCY_STATUS, EDGE_DISPOSITION, SUPPORT_STATUS, projectionGraph,
  truncationText,
} from '../domain/mec05';
import { PROJECTION_CAPS, PROJECTION_DEFAULTS, PROJECTION_EDGE_TYPES, type ProjectionQuery } from '../api/endpoints';
import { ActionResult, Badge, Button, Dl, LiveView, Mono, fmtTime, useLive, useStore } from '../ui/core';
import { errorResult } from './ForensicsLive';
import type { Conflict, Projection, ProvenanceEdge, ProvenanceNode } from '../api/mec05';
import { indexProjection, layeredLayout } from '../../domain/provenanceGraph';
import { Card } from '../../components/ui/Card';
import { DataTable } from '../../components/ui/DataTable';
import { Input, Select } from '../../components/ui/Input';
import { FormField } from '../../components/ui/FormField';
import { Alert } from '../../components/ui/Alert';
import { Tabs } from '../../components/ui/Tabs';
import { KeyValue, TonePill } from '../../components/forensic/Forensic';
import type { GraphEdgeVM, GraphNodeVM } from '../../domain/forensicViewModels';

const GraphCanvas = lazy(() => import('../../components/forensic/GraphCanvas').then((m) => ({ default: m.GraphCanvas })));
type Result = { tone: 'success' | 'error' | 'warning' | 'info'; title: string; body: ReactNode } | null;
const EMPTY = new Set<string>();

/** Tenant-level panels on the DASH-03 landing page: conflicts, consistency, and the missing list route. */
export function ProvenanceTenantPanels() {
  return (
    <>
      <Card title="Provenance projections" subtitle="Saved projections are not listed by the API.">
        <p className="text-[13px] text-ink-2" data-testid="projection-list-unavailable"><ShieldQuestion aria-hidden="true" size={14} className="mr-1 inline" />Unavailable — no list route. MEC05 exposes projections per start node only (BR-F0301-02). Choose an evidence item to compute its projection.</p>
      </Card>
      <ConflictsPanel refFilter={null} />
      <ConsistencyPanel />
    </>
  );
}

export function ProvenanceGraphPanel({ evidenceId, params }: { evidenceId: string; params: URLSearchParams }) {
  const store = useStore();
  const node = params.get('node');
  const lookup = useLive(node ? null : `prov:lookup:EVIDENCE:${evidenceId}`, (signal) => store.endpoints.lookupNode('EVIDENCE', evidenceId, { signal }));
  if (node) return <ProjectionView start={node} evidenceId={evidenceId} />;
  return (
    <LiveView uniformDenial load={lookup} what="This evidence item’s provenance node">
      {(n) => <ProjectionView start={n.node_id} evidenceId={evidenceId} />}
    </LiveView>
  );
}

function ProjectionView({ start, evidenceId }: { start: string; evidenceId: string }) {
  const store = useStore();
  const [q, setQ] = useState<ProjectionQuery>({ direction: 'reverse', edgeTypes: [...PROJECTION_EDGE_TYPES], ...PROJECTION_DEFAULTS });
  const [draft, setDraft] = useState(q);
  const key = `prov:graph:${start}:${q.direction}:${q.edgeTypes.join(',')}:${q.maxDepth}:${q.maxNodes}:${q.maxFanout}`;
  const load = useLive(key, (signal) => store.endpoints.projection(start, q, { signal }), { cache: false });
  return (
    <>
      <Card title="Projection request" subtitle={`Budgets are clamped to the server caps (depth ${PROJECTION_CAPS.maxDepth}, nodes ${PROJECTION_CAPS.maxNodes}, fan-out ${PROJECTION_CAPS.maxFanout}).`}>
        <p className="mb-2 text-[12px] text-ink-3">Start node <Mono value={start} label="start node" /></p>
        <div className="grid grid-cols-2 gap-2 md:grid-cols-5">
          <FormField label="Direction"><Select value={draft.direction} onChange={(e) => setDraft({ ...draft, direction: e.target.value === 'forward' ? 'forward' : 'reverse' })} options={[{ value: 'reverse', label: 'Reverse (what refers to this)' }, { value: 'forward', label: 'Forward (what this refers to)' }]} /></FormField>
          <FormField label="Max depth"><Input type="number" min={1} max={PROJECTION_CAPS.maxDepth} value={draft.maxDepth} onChange={(e) => setDraft({ ...draft, maxDepth: Number(e.target.value) })} /></FormField>
          <FormField label="Max nodes"><Input type="number" min={1} max={PROJECTION_CAPS.maxNodes} value={draft.maxNodes} onChange={(e) => setDraft({ ...draft, maxNodes: Number(e.target.value) })} /></FormField>
          <FormField label="Max fan-out"><Input type="number" min={1} max={PROJECTION_CAPS.maxFanout} value={draft.maxFanout} onChange={(e) => setDraft({ ...draft, maxFanout: Number(e.target.value) })} /></FormField>
          <div className="flex items-end"><Button variant="primary" onClick={() => setQ(draft)}>Project</Button></div>
        </div>
        <fieldset className="mt-2 flex flex-wrap gap-3 text-[12.5px]"><legend className="text-[12px] text-ink-3">Edge types</legend>
          {PROJECTION_EDGE_TYPES.map((t) => (
            <label key={t} className="inline-flex items-center gap-1"><input type="checkbox" checked={draft.edgeTypes.includes(t)} onChange={(e) => setDraft({ ...draft, edgeTypes: e.target.checked ? [...draft.edgeTypes, t] : draft.edgeTypes.filter((x) => x !== t) })} />{t}</label>
          ))}
        </fieldset>
      </Card>
      <LiveView uniformDenial load={load} what="the provenance projection" lines={8}>{(p) => <ProjectionBody p={p} evidenceId={evidenceId} onChanged={load.reload} />}</LiveView>
    </>
  );
}

function ProjectionBody({ p, evidenceId, onChanged }: { p: Projection; evidenceId: string; onChanged: () => void }) {
  const store = useStore();
  const vm = useMemo(() => projectionGraph(p), [p]);
  const positions = useMemo(() => layeredLayout(indexProjection({ nodes: vm.nodes as GraphNodeVM[], edges: vm.edges as GraphEdgeVM[] })), [vm]);
  const [selected, setSelected] = useState<string | null>(null);
  const [selectedEdge, setSelectedEdge] = useState<string | null>(null);
  const [tab, setTab] = useState('graph');
  const byId = new Map(p.nodes.map((n) => [n.node_id, n]));
  const label = (id: string) => { const n = byId.get(id); return n ? `${n.type} ${n.key.slice(0, 8)}…` : `${id.slice(0, 8)}… (not in projection)`; };
  const reduceMotion = typeof matchMedia === 'function' && matchMedia('(prefers-reduced-motion: reduce)').matches;
  const edge = selectedEdge ? p.edges.find((e) => e.edge_id === selectedEdge) ?? null : null;
  const node = selected ? byId.get(selected) ?? null : null;
  return (
    <>
      <Card title="Engine G projection" subtitle={`${p.nodes.length} node(s), ${p.edges.length} edge(s); direction ${p.direction}; budget depth ${p.budget.max_depth}, nodes ${p.budget.max_nodes}, fan-out ${p.budget.max_fanout}.`}>
        <div className="flex flex-col gap-2">
          <div className="flex flex-wrap items-center gap-2" data-testid="projection-completeness"><Badge vocab={COMPLETENESS} value={p.completeness} context="Completeness" /></div>
          {p.truncated.length > 0 && (
            <div data-testid="projection-truncated"><Alert tone="warning" title="Expansion stopped — unexplored links are not absent">
              <ul className="list-disc pl-5 text-[12.5px]">{p.truncated.map((t, i) => <li key={`${i}:${t.reason}:${t.node_id ?? ''}`}><span className="font-mono">{t.reason}</span>: {truncationText(t.reason)}{t.node_id ? <> at {label(t.node_id)}</> : null}</li>)}</ul>
            </Alert></div>
          )}
          <Alert tone="info" title="Edges are attributed assertions">{p.note}</Alert>
          <Dl cols={3}>
            <KeyValue label="Projection SHA-256"><span data-testid="projection-sha"><Mono value={p.projection_sha256} short label="projection digest" /></span></KeyValue>
            <KeyValue label="Engine">{p.engine}</KeyValue>
            <KeyValue label="Open decisions"><span data-testid="open-decisions">{p.open_decisions.join(', ') || '—'}</span></KeyValue>
            <KeyValue label="Unavailable nodes"><span data-testid="unavailable-nodes">{p.unavailable.length ? p.unavailable.map((u) => label(u)).join(', ') : 'none reported'}</span></KeyValue>
            <KeyValue label="Edge types">{p.edge_types.join(', ')}</KeyValue>
            <KeyValue label="Conflicts">{p.conflicts.length}</KeyValue>
          </Dl>
        </div>
      </Card>
      <Tabs label="Projection views" value={tab} onChange={setTab} items={[
        {
          id: 'graph', label: 'Graph', content: (
            <div className="flex flex-col gap-2">
              <div className="h-[min(56vh,520px)] min-h-[300px] rounded border border-line" data-testid="engine-g-canvas">
                <Suspense fallback={<p className="text-xs text-ink-3" role="status">Loading graph renderer…</p>}>
                  <GraphCanvas nodes={vm.nodes as GraphNodeVM[]} edges={vm.edges as GraphEdgeVM[]} positions={positions} selectedId={selected} selectedEdgeId={selectedEdge}
                    highlight={null} hiddenNodeTypes={EMPTY} hiddenEdgeTypes={EMPTY} hiddenSupport={EMPTY} theme="dark" reduceMotion={reduceMotion}
                    label={`Engine G provenance projection: ${p.nodes.length} nodes, ${p.edges.length} edges, completeness ${p.completeness}. The Table tab offers the same content as text.`}
                    onSelect={(id) => { setSelected(id); setSelectedEdge(null); }} onSelectEdge={(id) => { setSelectedEdge(id); setSelected(null); }} />
                </Suspense>
              </div>
              <p className="text-[11px] text-ink-3">Drag to pan and scroll to zoom; select a node or an edge to inspect it. The Table tab lists every node and edge.</p>
              {node && <NodeInspector n={node} evidenceId={evidenceId} />}
              {edge && <EdgeInspector e={edge} label={label} conflicts={p.conflicts} onChanged={onChanged} />}
            </div>
          ),
        },
        {
          id: 'table', label: 'Table (accessible alternative)', content: (
            <div className="flex flex-col gap-3" data-testid="projection-table">
              <DataTable<ProvenanceNode> caption="Projection nodes" rows={p.nodes} rowKey={(n) => n.node_id}
                columns={[
                  { key: 'n', header: 'Node', rowHeader: true, render: (n) => <span className="font-mono text-[12px]">{n.type} {n.key.slice(0, 8)}…</span> },
                  { key: 'v', header: 'Version', render: (n) => n.version ?? '—' },
                  { key: 'd', header: 'Digest', render: (n) => <Mono value={n.digest} short label="node digest" /> },
                  { key: 'a', header: 'Availability', render: (n) => <Badge vocab={AVAILABILITY} value={p.unavailable.includes(n.node_id) ? 'UNAVAILABLE' : n.availability} /> },
                  { key: 'dp', header: 'Depth', render: (n) => n.depth ?? '—' },
                  { key: 'i', header: 'Interval (ms)', render: (n) => (n.interval_ms ? `${n.interval_ms[0]}–${n.interval_ms[1]}` : '—') },
                ]} />
              <DataTable<ProvenanceEdge> caption="Projection edges (assertions)" rows={p.edges} rowKey={(e) => e.edge_id} empty="No edge of the selected types in this projection."
                columns={[
                  { key: 's', header: 'Source', rowHeader: true, render: (e) => label(e.source) },
                  { key: 't', header: 'Type', render: (e) => <span className="font-mono text-[12px]">{e.type}</span> },
                  { key: 'g', header: 'Target', render: (e) => label(e.target) },
                  { key: 'st', header: 'Support', render: (e) => <span data-support={e.support_status}><Badge vocab={SUPPORT_STATUS} value={e.support_status} /></span> },
                  { key: 'b', header: 'Basis', render: (e) => <span className="text-[12px]">{e.confidence_basis}</span> },
                  { key: 'c', header: 'Causal', render: (e) => (e.causal ? 'yes' : 'no') },
                  { key: 'by', header: 'Asserted by', render: (e) => <Mono value={e.asserting_actor} short label="asserting actor" /> },
                  { key: 'x', header: 'Inspect', render: (e) => <Button size="sm" variant="ghost" onClick={() => { setTab('graph'); setSelectedEdge(e.edge_id); setSelected(null); }}>Inspect<span className="sr-only"> edge {e.edge_id}</span></Button> },
                ]} />
            </div>
          ),
        },
        { id: 'conflicts', label: `Conflicts (${p.conflicts.length})`, content: <ConflictRows rows={p.conflicts} onChanged={onChanged} /> },
      ]} />
      {store.can('provenance.append') && <AppendEdge nodes={p.nodes} label={label} onChanged={onChanged} />}
    </>
  );
}

function NodeInspector({ n, evidenceId }: { n: ProvenanceNode; evidenceId: string }) {
  return (
    <Card title={`Node ${n.type} ${n.key.slice(0, 8)}…`}>
      <Dl cols={3}>
        <KeyValue label="Node id"><Mono value={n.node_id} label="node id" /></KeyValue>
        <KeyValue label="Key"><Mono value={n.key} label="node key" /></KeyValue>
        <KeyValue label="Digest"><Mono value={n.digest} short label="node digest" /></KeyValue>
        <KeyValue label="Availability"><Badge vocab={AVAILABILITY} value={n.availability} /></KeyValue>
        <KeyValue label="Registered">{fmtTime(n.registered_at)}</KeyValue>
        <KeyValue label="Project from here"><a className="text-accent underline" href={href('evidence-provenance', evidenceId, { node: n.node_id })}>Start a projection at this node</a></KeyValue>
      </Dl>
    </Card>
  );
}

function EdgeInspector({ e, label, conflicts, onChanged }: { e: ProvenanceEdge; label: (id: string) => string; conflicts: readonly Conflict[]; onChanged: () => void }) {
  const store = useStore();
  const [reason, setReason] = useState('');
  const [result, setResult] = useState<Result>(null);
  const related = conflicts.filter((c) => c.refs.includes(`edge:${e.edge_id}`));
  const dispute = async () => {
    setResult(null);
    try { const { data } = await store.endpoints.disputeEdge(e.edge_id, reason.trim()); setResult({ tone: 'info', title: 'Dispute recorded', body: <>Conflict <Mono value={data.conflict_id} short label="conflict" /> created. The edge is kept; nothing is rewritten.</> }); onChanged(); }
    catch (x) { setResult(errorResult(x)); }
  };
  return (
    <Card title={`Edge ${e.type}`} subtitle={`${label(e.source)} → ${label(e.target)}`}>
      <Dl cols={3}>
        <KeyValue label="Support"><Badge vocab={SUPPORT_STATUS} value={e.support_status} /></KeyValue>
        <KeyValue label="Disposition"><Badge vocab={EDGE_DISPOSITION} value={e.disposition} /></KeyValue>
        <KeyValue label="Basis">{e.confidence_basis}</KeyValue>
        <KeyValue label="Asserted by"><Mono value={e.asserting_actor} short label="actor" /></KeyValue>
        <KeyValue label="Received">{e.receipt_time_ms !== null ? new Date(e.receipt_time_ms).toISOString() : '—'}</KeyValue>
        <KeyValue label="Event interval">{e.event_interval_ms ? `${e.event_interval_ms[0]}–${e.event_interval_ms[1]} ms` : 'not stated'}</KeyValue>
      </Dl>
      {related.length > 0 && <p className="mt-2 text-[12px] text-st-missing">Referred to by {related.length} conflict(s): {related.map((c) => `${c.category} (${c.status})`).join(', ')}.</p>}
      {store.can('provenance.append') && (
        <div className="mt-3 flex flex-wrap items-end gap-2">
          <FormField label="Dispute reason"><Input value={reason} onChange={(x) => setReason(x.target.value)} maxLength={1000} /></FormField>
          <Button icon={<Scale aria-hidden="true" size={14} />} disabled={reason.trim().length < 3} onClick={() => void dispute()}>Dispute edge</Button>
        </div>
      )}
      <div className="mt-2"><ActionResult result={result} /></div>
    </Card>
  );
}

function AppendEdge({ nodes, label, onChanged }: { nodes: readonly ProvenanceNode[]; label: (id: string) => string; onChanged: () => void }) {
  const store = useStore();
  const [type, setType] = useState<string>('derived_from');
  const [src, setSrc] = useState('');
  const [dst, setDst] = useState('');
  const [result, setResult] = useState<Result>(null);
  const opts = nodes.map((n) => ({ value: n.node_id, label: label(n.node_id) }));
  const submit = async () => {
    setResult(null);
    try {
      const { status, data } = await store.endpoints.appendEdge({ edge_type: type, source_node_id: src, target_node_id: dst });
      setResult({ tone: 'info', title: `Assertion ${data.disposition} (HTTP ${status})`, body: <><Badge vocab={EDGE_DISPOSITION} value={data.disposition} /> Reason <span className="font-mono">{data.reason}</span>. Edge <Mono value={data.edge_id} short label="edge" />.{data.conflict_ids?.length ? ` Conflict(s): ${data.conflict_ids.join(', ')}.` : ''}</> });
      onChanged();
    } catch (x) { setResult(errorResult(x)); }
  };
  return (
    <Card title="Assert a typed edge" subtitle="Engine G validates the endpoints and the DAG rules; a rejection returns its reason and, for cycles, the witness path. custody_successor is appended only by the chain-of-custody service and is not offered.">
      <div className="grid grid-cols-1 gap-2 md:grid-cols-[12rem_1fr_1fr_auto] md:items-end">
        <FormField label="Edge type"><Select value={type} onChange={(e) => setType(e.target.value)} options={APPENDABLE_EDGE_TYPES.map((t) => ({ value: t, label: t }))} /></FormField>
        <FormField label="Source node"><Select value={src} onChange={(e) => setSrc(e.target.value)} options={[{ value: '', label: 'Choose…' }, ...opts]} /></FormField>
        <FormField label="Target node"><Select value={dst} onChange={(e) => setDst(e.target.value)} options={[{ value: '', label: 'Choose…' }, ...opts]} /></FormField>
        <Button variant="primary" icon={<GitBranch aria-hidden="true" size={14} />} disabled={!src || !dst} onClick={() => void submit()}>Assert</Button>
      </div>
      <div className="mt-2" data-testid="append-result"><ActionResult result={result} /></div>
    </Card>
  );
}

function ConflictRows({ rows, onChanged }: { rows: readonly Conflict[]; onChanged: () => void }) {
  const store = useStore();
  const [result, setResult] = useState<Result>(null);
  const [reason, setReason] = useState('');
  const [decision, setDecision] = useState<'UNDER_REVIEW' | 'RESOLVED' | 'REOPENED'>('UNDER_REVIEW');
  const [target, setTarget] = useState('');
  const review = async () => {
    setResult(null);
    try { const { data } = await store.endpoints.reviewConflict(target, { decision, reason: reason.trim() }); setResult({ tone: 'info', title: `Review recorded: ${data.status}`, body: <>Review <Mono value={data.review_id} short label="review" />. The original assertions remain on record.</> }); onChanged(); }
    catch (x) { setResult(errorResult(x)); }
  };
  return (
    <div className="flex flex-col gap-3">
      <DataTable<Conflict> caption="Conflicts" rows={rows} rowKey={(c) => c.conflict_id} empty="No conflict refers to this projection."
        columns={[
          { key: 'c', header: 'Conflict', rowHeader: true, render: (c) => <Mono value={c.conflict_id} short label="conflict" /> },
          { key: 'k', header: 'Category', render: (c) => <span className="font-mono text-[12px]">{c.category}</span> },
          { key: 's', header: 'Status', render: (c) => <Badge vocab={CONFLICT_STATUS} value={c.status} /> },
          { key: 'r', header: 'Refers to', render: (c) => <span className="break-all text-[12px]">{c.refs.join(', ')}</span> },
          { key: 'd', header: 'Detail', render: (c) => <span className="text-[12px]">{c.detail ?? '—'}</span> },
          { key: 't', header: 'Raised', render: (c) => <span className="text-[12px]">{fmtTime(c.raised_at)}{c.raised_by ? <> by <Mono value={c.raised_by} short label="raiser" /></> : null}</span> },
        ]} />
      {store.can('provenance.append') && rows.length > 0 && (
        <div className="grid grid-cols-1 gap-2 md:grid-cols-[1fr_12rem_1fr_auto] md:items-end">
          <FormField label="Conflict"><Select value={target} onChange={(e) => setTarget(e.target.value)} options={[{ value: '', label: 'Choose…' }, ...rows.map((c) => ({ value: c.conflict_id, label: `${c.category} ${c.conflict_id.slice(0, 8)}…` }))]} /></FormField>
          <FormField label="Decision"><Select value={decision} onChange={(e) => setDecision(e.target.value as typeof decision)} options={['UNDER_REVIEW', 'RESOLVED', 'REOPENED'].map((d) => ({ value: d, label: d }))} /></FormField>
          <FormField label="Reason"><Input value={reason} onChange={(e) => setReason(e.target.value)} maxLength={1000} /></FormField>
          <Button disabled={!target || reason.trim().length < 3} onClick={() => void review()}>Record review</Button>
        </div>
      )}
      <p className="text-[12px] text-ink-3">The principal who raised a conflict cannot resolve it; the server refuses and the refusal is shown.</p>
      <div data-testid="review-result"><ActionResult result={result} /></div>
    </div>
  );
}

function ConflictsPanel({ refFilter }: { refFilter: string | null }) {
  const store = useStore();
  const load = useLive(`prov:conflicts:${refFilter ?? '*'}`, (signal) => store.endpoints.listConflicts({ signal, ref: refFilter ?? undefined }), { cache: false });
  return (
    <Card title="Provenance and custody conflicts" subtitle="Newest 200 in your tenant.">
      <LiveView uniformDenial load={load} what="conflicts">{(rows) => <ConflictRows rows={rows} onChanged={load.reload} />}</LiveView>
    </Card>
  );
}

function ConsistencyPanel() {
  const store = useStore();
  const load = useLive('prov:consistency', (signal) => store.endpoints.consistency({ signal }), { cache: false });
  return (
    <Card title="Engine G snapshot consistency" subtitle="Server-side check of the tenant provenance graph against the Engine G invariants.">
      <LiveView uniformDenial load={load} what="the consistency check">
        {(c) => (
          <div className="flex flex-col gap-2 text-[13px]" data-testid="consistency">
            <div className="flex flex-wrap items-center gap-2"><Badge vocab={CONSISTENCY_STATUS} value={c.status} /><span className="text-[12px] text-ink-3">{c.nodes} node(s), {c.edges ?? '—'} edge(s){c.engine ? ` · ${c.engine}` : ''}</span></div>
            {c.reason && <p className="text-[12px]">{c.reason}</p>}
            <p className="text-[12px]">Violations: {c.violations?.length ?? 0}. Incomplete provenance: {c.incomplete_provenance?.length ?? 0}.</p>
            {(c.violations ?? []).length > 0 && <ul className="list-disc pl-5 text-[12px]">{c.violations!.map((v, i) => <li key={i}><span className="font-mono">{v.kind}</span>: {v.refs.join(', ')}</li>)}</ul>}
            {(c.incomplete_provenance ?? []).length > 0 && <ul className="list-disc pl-5 text-[12px] text-st-missing">{c.incomplete_provenance!.map((v, i) => <li key={i}><span className="font-mono">{v.kind}</span>: {v.refs.join(', ')}</li>)}</ul>}
            <TonePill tone="neutral" label="Laboratory snapshot check; not a verification of any assertion" testValue="SNAPSHOT_CHECK" />
          </div>
        )}
      </LiveView>
    </Card>
  );
}
