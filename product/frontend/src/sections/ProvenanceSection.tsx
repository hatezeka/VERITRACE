/**
 * DASH-03 Evidence Provenance (M10; CAP-10-01/02; innovation IN-02). Renders Engine G-compatible
 * SYNTHETIC projections. The frontend only validates, bounds and traverses the supplied
 * projection for presentation; it is not Engine G and asserts no provenance of its own.
 */
import { lazy, Suspense, useEffect, useMemo, useRef, useState } from 'react';
import { ArrowLeft, Crosshair, Maximize2, RotateCcw, ZoomIn, ZoomOut } from 'lucide-react';
import { useApp } from '../app/AppContext';
import { useView } from '../app/useView';
import { href, navigate, type Route } from '../app/router';
import { ViewStates } from '../components/ViewStates';
import { Card } from '../components/ui/Card';
import { DataTable } from '../components/ui/DataTable';
import { Pagination } from '../components/ui/Pagination';
import { SearchInput, Select } from '../components/ui/Input';
import { Skeleton } from '../components/ui/States';
import { FormField } from '../components/ui/FormField';
import { Button } from '../components/ui/Button';
import { Alert } from '../components/ui/Alert';
import { SyntheticBadge } from '../components/ui/StatusBadge';
import { Tabs } from '../components/ui/Tabs';
import { BoundNote, KeyValue, OutcomeBadge, TokenBadge } from '../components/forensic/Forensic';
import { GraphLegend, ShapeIcon } from '../components/forensic/GraphLegend';
import { NODE_SHAPE, UNKNOWN_SHAPE } from '../components/forensic/graphStyle';
import type { GraphCanvasHandle, GraphMetrics } from '../components/forensic/GraphCanvas';
import {
  AVAILABILITY, COMPLETENESS, EDGE_TYPES, EDGE_TYPE_DEF, NODE_TYPES, NODE_TYPE_LABEL, SUPPORT_STATUS, parseToken,
} from '../domain/forensics';
import {
  DEFAULT_BUDGET, RENDER_NODE_LIMIT, boundForRender, dependencyPaths, indexProjection, isNodeType, layeredLayout, projectionCompleteness,
  structuralImpact, traverse, validateProjection, validationIssueCount, type Budget, type GraphIndex,
} from '../domain/provenanceGraph';
import type { GraphEdgeVM, GraphNodeVM, GraphProjectionVM } from '../domain/forensicViewModels';
import { A02_SECTION_CAPS } from '../data/adapters/synthetic/syntheticForensics';

const GraphCanvas = lazy(() => import('../components/forensic/GraphCanvas').then((m) => ({ default: m.GraphCanvas })));

const SLUG = 'evidence-provenance';
export const MODES = ['none', 'ancestors', 'descendants', 'paths', 'impact'] as const;
type Mode = (typeof MODES)[number];
const MODE_LABEL: Record<Mode, string> = {
  none: 'Selection only', ancestors: 'Ancestors (lineage inputs)', descendants: 'Descendants (dependents)', paths: 'Dependency paths to origins', impact: 'Structural impact',
};
const DEPTHS = [2, 4, 8, 16, 32, 64];
const MAX_NODES = [50, 100, 400, 1000, 2000];
const TABLE_PAGE = 50;

const nodeTypeLabel = (t: unknown) => (isNodeType(t) ? NODE_TYPE_LABEL[t] : 'Unrecognised type');
const edgeLabel = (t: unknown) => (typeof t === 'string' && t in EDGE_TYPE_DEF ? EDGE_TYPE_DEF[t as keyof typeof EDGE_TYPE_DEF].label : 'unrecognised relation');

/** Map an evidence-style key (ID@version) to a vault deep link. */
export function recordHref(ref: GraphNodeVM['ref']): string | null {
  if (!ref) return null;
  const [id, v] = ref.id.split('@');
  if (!id) return null;
  return href(ref.section, id, v ? { v } : undefined);
}

function ProjectionIndex() {
  const { adapter, scope, scenario } = useApp();
  const [result, reload] = useView(() => adapter.listProjections(scope), [adapter, scope.actorId, scope.tenantId, scenario]);
  return (
    <div className="flex flex-col gap-3">
      <p className="text-xs text-ink-3">
        Engine G-compatible synthetic projections for tenant <span className="mono text-ink-2">{scope.tenantId}</span>. Each is a supplied view over typed nodes and
        relationships; the frontend validates and bounds it for display and does not compute provenance itself.
      </p>
      <ViewStates result={result} reload={reload} deniedCapabilities={A02_SECTION_CAPS.provenance} emptyTitle="No permitted provenance projections" loadingLines={6}>
        {(list) => (
          <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
            {(['INCIDENT', 'CASE', 'SCALE'] as const).map((cat) => {
              const items = list.filter((p) => p.category === cat);
              if (!items.length) return null;
              return (
                <Card key={cat} title={cat === 'INCIDENT' ? 'Incident projections' : cat === 'CASE' ? 'Structural test cases' : 'Scale projections (performance)'}>
                  <ul className="flex flex-col gap-1.5">
                    {items.map((p) => (
                      <li key={p.id}>
                        <a href={href(SLUG, null, { projection: p.id })} className="flex flex-col rounded-md border border-line px-3 py-2 hover:bg-surface-2" data-projection-link={p.id}>
                          <span className="text-[13px] text-ink-1">{p.title}</span>
                          <span className="mono text-[11px] text-ink-3">{p.id} · {p.nodeCount} nodes · {p.edgeCount} relationships</span>
                        </a>
                      </li>
                    ))}
                  </ul>
                </Card>
              );
            })}
          </div>
        )}
      </ViewStates>
    </div>
  );
}

interface Highlight { nodes: Set<string>; edges: Set<string> }

function analyse(g: GraphIndex, sel: string | null, mode: Mode, budget: Budget) {
  if (!sel || mode === 'none' || !g.nodes.has(sel)) return { highlight: null as Highlight | null, summary: null as null | { completeness: string; stoppedBy: string[]; count: number; detail?: string } };
  if (mode === 'ancestors' || mode === 'descendants') {
    const t = traverse(g, sel, mode, budget);
    return { highlight: { nodes: new Set([sel, ...t.nodeIds]), edges: new Set(t.edgeIds) }, summary: { completeness: t.completeness, stoppedBy: t.stoppedBy, count: t.nodeIds.length, detail: `depth reached ${t.depthReached}` } };
  }
  if (mode === 'paths') {
    const p = dependencyPaths(g, sel, budget);
    const nodes = new Set<string>([sel]);
    const edges = new Set<string>();
    for (const path of p.paths) for (let i = 0; i < path.length; i++) {
      nodes.add(path[i]!);
      if (i > 0) for (const e of g.out.get(path[i - 1]!) ?? []) if (e.type === 'derived_from' && e.target === path[i]) edges.add(e.id);
    }
    return { highlight: { nodes, edges }, summary: { completeness: p.completeness, stoppedBy: p.stoppedBy, count: p.paths.length, detail: p.paths.map((x) => x.join(' → ')).join('\n') } };
  }
  const im = structuralImpact(g, sel, budget);
  return {
    highlight: { nodes: new Set([sel, ...im.dependents]), edges: new Set<string>() },
    summary: { completeness: im.completeness, stoppedBy: im.stoppedBy, count: im.dependents.length, detail: Object.entries(im.byType).map(([k, v]) => `${nodeTypeLabel(k)}: ${v}`).join(' · ') },
  };
}

function ToggleGroup({ legend, values, hidden, label, onChange }: { legend: string; values: readonly string[]; hidden: Set<string>; label: (v: string) => string; onChange: (s: Set<string>) => void }) {
  return (
    <fieldset className="flex flex-col gap-1">
      <legend className="mb-1 text-xs font-semibold text-ink-2">{legend}</legend>
      <div className="flex flex-wrap gap-x-3 gap-y-1">
        {values.map((v) => (
          <label key={v} className="inline-flex items-center gap-1.5 text-[12px] text-ink-2">
            <input
              type="checkbox"
              checked={!hidden.has(v)}
              onChange={(e) => {
                const n = new Set(hidden);
                if (e.target.checked) n.delete(v); else n.add(v);
                onChange(n);
              }}
            />
            {label(v)}
          </label>
        ))}
      </div>
    </fieldset>
  );
}

function NodeDetail({ g, id, all, conflicts, onSelect, onSelectEdge }: { g: GraphIndex; id: string; all: GraphProjectionVM; conflicts: GraphProjectionVM['conflicts']; onSelect: (id: string) => void; onSelectEdge: (id: string) => void }) {
  const n = g.nodes.get(id);
  if (!n) return <p className="text-xs text-ink-3">The selected node is not visible in this projection.</p>;
  const out = g.out.get(id) ?? [];
  const inn = g.in.get(id) ?? [];
  const records = all.nodes.filter((x) => x.id === id);
  const link = recordHref(n.ref);
  const rel = (e: GraphEdgeVM, dir: 'out' | 'in') => {
    const other = dir === 'out' ? e.target : e.source;
    const present = g.nodes.has(other);
    return (
      <li key={e.id} className="flex flex-wrap items-center gap-1.5 py-1 text-xs" data-rel={e.id}>
        <button type="button" className="text-ink-3 underline decoration-dotted underline-offset-2 hover:text-ink-1" onClick={() => onSelectEdge(e.id)}>{dir === 'out' ? edgeLabel(e.type) : `← ${edgeLabel(e.type)}`}<span className="sr-only"> (inspect relationship {e.id})</span></button>
        {present ? (
          <button type="button" className="mono text-accent hover:underline" onClick={() => onSelect(other)}>{other}</button>
        ) : (
          <span className="mono text-st-missing">{other} (missing endpoint)</span>
        )}
        <TokenBadge vocab={SUPPORT_STATUS} value={e.support} context="Support" />
        {e.disputed && <span className="text-st-invalid">disputed{e.conflictId ? ` · ${e.conflictId}` : ''}</span>}
        <span className="text-ink-3">asserted by <span className="mono">{e.assertedBy}</span></span>
      </li>
    );
  };
  const related = conflicts.filter((c) => c.subjects.includes(id) || out.concat(inn).some((e) => c.subjects.includes(e.id)));
  return (
    <div className="flex flex-col gap-3" data-testid="node-detail" data-node={id}>
      <div className="flex items-start gap-2">
        <ShapeIcon shape={isNodeType(n.type) ? NODE_SHAPE[n.type] : UNKNOWN_SHAPE} />
        <div className="min-w-0">
          <p className="break-words text-[13px] font-semibold text-ink-1">{n.label}</p>
          <p className="mono break-all text-[11px] text-ink-3">{n.id}</p>
        </div>
      </div>
      <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-xs">
        <KeyValue label="Type">{nodeTypeLabel(n.type)}</KeyValue>
        <KeyValue label="Version">{n.version ?? '—'}</KeyValue>
        <KeyValue label="Availability"><TokenBadge vocab={AVAILABILITY} value={n.availability} context="Availability" /></KeyValue>
        <KeyValue label="Integrity">{n.integrity === null ? <span className="text-ink-3">Not applicable / not supplied</span> : <OutcomeBadge outcome={n.integrity} context="Integrity" />}</KeyValue>
        <KeyValue label="Content digest"><span className="mono break-all text-[11px]">{n.digest ?? '—'}</span></KeyValue>
        <KeyValue label="Tenant"><span className="mono">{n.tenantId}</span></KeyValue>
      </dl>
      {n.notVisible && <Alert tone="info" title="Not visible in scope">This endpoint is outside the simulated scope or does not exist; the two cases are deliberately indistinguishable.</Alert>}
      {records.length > 1 && (
        <Alert tone="warning" title={`Identity conflict: ${records.length} records share this ID`}>
          Digests: {records.map((r) => r.digest ?? 'none').join(' · ')}. The first record is drawn; none is preferred as true.
        </Alert>
      )}
      {link && <a href={link} className="self-start text-xs text-accent hover:underline">Open record in {n.ref!.section.replace(/-/g, ' ')}</a>}
      <section aria-label="Outgoing relationships">
        <h3 className="text-xs font-semibold text-ink-2">Outgoing ({out.length})</h3>
        {out.length ? <ul className="divide-y divide-line">{out.map((e) => rel(e, 'out'))}</ul> : <p className="text-xs text-ink-3">None in projection.</p>}
      </section>
      <section aria-label="Incoming relationships">
        <h3 className="text-xs font-semibold text-ink-2">Incoming ({inn.length})</h3>
        {inn.length ? <ul className="divide-y divide-line">{inn.map((e) => rel(e, 'in'))}</ul> : <p className="text-xs text-ink-3">None in projection.</p>}
      </section>
      {related.length > 0 && (
        <section aria-label="Conflicts">
          <h3 className="text-xs font-semibold text-st-invalid">Recorded conflicts</h3>
          <ul className="list-disc pl-5 text-xs text-ink-2">{related.map((c) => <li key={c.id}><span className="mono">{c.id}</span> ({c.kind}): {c.detail}</li>)}</ul>
        </section>
      )}
    </div>
  );
}

/** Selected relationship. A drawn edge is an assertion with a support status, never verified provenance by itself. */
function EdgeDetail({ g, e, conflicts, onSelect }: { g: GraphIndex; e: GraphEdgeVM; conflicts: GraphProjectionVM['conflicts']; onSelect: (id: string) => void }) {
  const def = typeof e.type === 'string' && e.type in EDGE_TYPE_DEF ? EDGE_TYPE_DEF[e.type as keyof typeof EDGE_TYPE_DEF] : null;
  const endpoint = (id: string) => (g.nodes.has(id)
    ? <button type="button" className="mono break-all text-left text-accent hover:underline" onClick={() => onSelect(id)}>{id}</button>
    : <span className="mono break-all text-st-missing">{id} (missing endpoint)</span>);
  const related = conflicts.filter((c) => c.subjects.includes(e.id) || (e.conflictId !== null && c.id === e.conflictId));
  return (
    <div className="flex flex-col gap-3" data-testid="edge-detail" data-edge={e.id}>
      <div>
        <p className="text-[13px] font-semibold text-ink-1">Relationship: {edgeLabel(e.type)}</p>
        <p className="mono break-all text-[11px] text-ink-3">{e.id}</p>
      </div>
      <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-xs">
        <KeyValue label="From">{endpoint(e.source)}</KeyValue>
        <KeyValue label="To">{endpoint(e.target)}</KeyValue>
        <KeyValue label="Support"><TokenBadge vocab={SUPPORT_STATUS} value={e.support} context="Support" /></KeyValue>
        <KeyValue label="Asserted by"><span className="mono">{e.assertedBy}</span></KeyValue>
        <KeyValue label="Valid interval">{e.interval.from ?? 'unknown'} → {e.interval.to ?? 'open'}</KeyValue>
        <KeyValue label="Received">{e.receivedAt}</KeyValue>
        <KeyValue label="Evidence reference"><span className="mono break-all">{e.evidenceRef ?? 'None recorded'}</span></KeyValue>
        <KeyValue label="Dispute">{e.disputed ? <span className="text-st-invalid">Disputed{e.conflictId ? ` · ${e.conflictId}` : ''}</span> : 'None recorded'}</KeyValue>
      </dl>
      {def ? (
        <p className="text-[11.5px] text-ink-3">Direction: {def.direction}. Policy: {def.policy}.</p>
      ) : (
        <Alert tone="warning" title="Unrecognised relationship type">This relation type is not in the canonical Engine G vocabulary; it is shown, not interpreted.</Alert>
      )}
      <p className="text-[11.5px] text-ink-3">Appearing in this graph does not make a relationship verified. Its support status above is the only claim it carries.</p>
      {related.length > 0 && (
        <section aria-label="Conflicts">
          <h3 className="text-xs font-semibold text-st-invalid">Recorded conflicts</h3>
          <ul className="list-disc pl-5 text-xs text-ink-2">{related.map((c) => <li key={c.id}><span className="mono">{c.id}</span> ({c.kind}): {c.detail}</li>)}</ul>
        </section>
      )}
    </div>
  );
}

function ProjectionView({ id, route }: { id: string; route: Route }) {
  const { adapter, scope, scenario, theme, reduceMotion } = useApp();
  const [result, reload] = useView(() => adapter.getProjection(scope, id), [adapter, scope.actorId, scope.tenantId, scenario, id]);
  return (
    <div className="flex flex-col gap-3">
      <a href={href(SLUG)} className="inline-flex items-center gap-1 self-start text-xs text-accent hover:underline">
        <ArrowLeft aria-hidden="true" size={13} /> All projections
      </a>
      <ViewStates result={result} reload={reload} deniedCapabilities={A02_SECTION_CAPS.provenance} loadingLines={10}>
        {(p) => <PreparedProjection key={p.id} p={p} route={route} theme={theme} reduceMotion={reduceMotion} />}
      </ViewStates>
    </div>
  );
}

type ProjectionProps = { p: GraphProjectionVM; route: Route; theme: string; reduceMotion: boolean };

function prepareProjection(p: GraphProjectionVM) {
  const t0 = performance.now();
  const report = validateProjection(p);
  const bounded = boundForRender(p, RENDER_NODE_LIMIT);
  const g = indexProjection(bounded);
  const t1 = performance.now();
  const positions = layeredLayout(g);
  const t2 = performance.now();
  const completeness = projectionCompleteness(p.suppliedCompleteness, Boolean(p.truncation), bounded.cutNodes, report);
  return { report, bounded, g, positions, completeness, timing: {
    prepareMs: Math.round((t1 - t0) * 10) / 10, layoutMs: Math.round((t2 - t1) * 10) / 10,
  } };
}

function PreparedProjection(props: ProjectionProps) {
  const { p } = props;
  const [prepared, setPrepared] = useState<{ source: GraphProjectionVM; model: ReturnType<typeof prepareProjection> } | null>(null);
  useEffect(() => {
    let active = true;
    void Promise.resolve().then(() => {
      if (active) setPrepared({ source: p, model: prepareProjection(p) });
    });
    return () => { active = false; };
  }, [p]);
  if (prepared?.source !== p) return <Skeleton lines={10} label="Preparing graph projection" />;
  return <ProjectionBody {...props} model={prepared.model} />;
}

function ProjectionBody({ p, route, theme, reduceMotion, model }: ProjectionProps & { model: ReturnType<typeof prepareProjection> }) {
  const params = route.params;
  const mode: Mode = (MODES as readonly string[]).includes(params.get('mode') ?? '') ? (params.get('mode') as Mode) : 'none';
  const view = params.get('view') === 'table' ? 'table' : 'graph';
  const depth = DEPTHS.includes(Number(params.get('depth'))) ? Number(params.get('depth')) : DEFAULT_BUDGET.maxDepth;
  const maxNodes = MAX_NODES.includes(Number(params.get('max'))) ? Number(params.get('max')) : DEFAULT_BUDGET.maxNodes;
  const budget = useMemo(() => ({ maxDepth: depth, maxNodes }), [depth, maxNodes]);
  const set = (patch: Record<string, string>) => {
    const next = Object.fromEntries(params.entries());
    for (const [k, v] of Object.entries(patch)) { if (v) next[k] = v; else delete next[k]; }
    navigate(href(SLUG, null, next), { replace: true });
  };

  const { report, bounded, g, positions, completeness, timing } = model;

  const requested = params.get('node');
  const selected = requested && g.nodes.has(requested) ? requested : null;
  const requestedEdge = params.get('edge');
  const selectedEdge = !selected && requestedEdge ? g.edges.find((e) => e.id === requestedEdge) ?? null : null;
  const selectedMissing = (Boolean(requested) && !selected) || (Boolean(requestedEdge) && !selected && !selectedEdge);
  const { highlight, summary } = useMemo(() => analyse(g, selected, mode, budget), [g, selected, mode, budget]);

  const [hiddenNodeTypes, setHiddenNodeTypes] = useState<Set<string>>(() => new Set());
  const [hiddenEdgeTypes, setHiddenEdgeTypes] = useState<Set<string>>(() => new Set());
  const [hiddenSupport, setHiddenSupport] = useState<Set<string>>(() => new Set());
  const [search, setSearch] = useState('');
  const [tablePage, setTablePage] = useState(1);
  const [metrics, setMetrics] = useState<GraphMetrics | null>(null);
  const canvas = useRef<GraphCanvasHandle>(null);

  const select = (nid: string) => { set({ node: nid, edge: '' }); canvas.current?.center(nid); };
  const selectEdge = (eid: string) => set({ edge: eid, node: '' });
  const hits = useMemo(() => {
    const t = search.trim().toLowerCase().slice(0, 120);
    if (!t) return [];
    return [...g.nodes.values()].filter((n) => n.id.toLowerCase().includes(t) || String(n.label).toLowerCase().includes(t)).slice(0, 20);
  }, [search, g]);

  const visibleEdges = bounded.edges.filter((e) => !hiddenEdgeTypes.has(String(e.type)) && !hiddenSupport.has(String(e.support)));
  const visibleNodes = bounded.nodes.filter((n) => !hiddenNodeTypes.has(String(n.type)));
  const issues = validationIssueCount(report);
  const filtersActive = hiddenNodeTypes.size + hiddenEdgeTypes.size + hiddenSupport.size;
  const presentTypes = NODE_TYPES.filter((t) => bounded.nodes.some((n) => n.type === t));
  const presentEdgeTypes = EDGE_TYPES.filter((t) => bounded.edges.some((e) => e.type === t));
  const presentSupport = SUPPORT_STATUS.values.filter((s) => bounded.edges.some((e) => e.support === s));

  const resetAll = () => {
    setHiddenNodeTypes(new Set()); setHiddenEdgeTypes(new Set()); setHiddenSupport(new Set()); setSearch('');
    navigate(href(SLUG, null, { projection: p.id }), { replace: true });
    canvas.current?.reset();
  };

  const statusLine = (
    <div className="flex flex-col gap-2" data-testid="projection-status" data-completeness={completeness.completeness}>
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <TokenBadge vocab={COMPLETENESS} value={completeness.completeness} context="Projection completeness" />
        <span className="text-ink-3">Supplier label:</span> <TokenBadge vocab={COMPLETENESS} value={p.suppliedCompleteness} context="Supplier completeness" />
        <span className="mono text-ink-3">graph {p.graphVersion}</span>
        <span className="text-ink-3">{bounded.nodes.length} nodes · {bounded.edges.length} relationships drawn</span>
      </div>
      {completeness.reasons.length > 0 && (
        <ul className="list-disc pl-5 text-[11.5px] text-ink-2" aria-label="Why this projection is incomplete">
          {completeness.reasons.map((r) => <li key={r}>{r}</li>)}
          {p.truncation && <li>Supplier truncation: {p.truncation.reason} ({p.truncation.limit})</li>}
        </ul>
      )}
      <p className="text-[11px] text-ink-3">A complete projection is complete only within its supplied scope and budget. It is not a verification result and does not prove provenance.</p>
    </div>
  );

  return (
    <div className="flex flex-col gap-3" data-projection={p.id}>
      <Card title={<span className="flex flex-wrap items-center gap-2">{p.title} <SyntheticBadge /></span>} subtitle={p.description}>
        {statusLine}
        {issues > 0 && (
          <details className="mt-2 rounded-md border border-st-missing/50 px-3 py-2 text-xs" data-testid="validation-issues" open={issues <= 6}>
            <summary className="cursor-pointer font-semibold text-st-missing">{issues} structural finding(s) in the supplied projection</summary>
            <ul className="mt-1 list-disc pl-5 text-ink-2">
              {report.missingEndpoints.map((m) => <li key={`m${m.edgeId}${m.role}`}>Relationship <span className="mono">{m.edgeId}</span> references missing {m.role} <span className="mono">{m.missingNodeId}</span></li>)}
              {report.identityConflicts.map((c) => <li key={`i${c.nodeId}`}>Identity conflict on <span className="mono">{c.nodeId}</span>: {c.count} records, {c.digests.length} digests</li>)}
              {report.forbiddenCycles.map((c, i) => <li key={`c${i}`}>Forbidden cycle on <span className="mono">{c.edgeType}</span> (must be acyclic): {c.nodeIds.join(' ↔ ')}</li>)}
              {report.selfReferences.map((s) => <li key={`s${s}`}>Self-reference on <span className="mono">{s}</span></li>)}
              {report.endpointTypeViolations.map((v) => <li key={`v${v.edgeId}`}>Endpoint type outside OD-G-1 interpretation on <span className="mono">{v.edgeId}</span>: {v.detail}</li>)}
              {report.unknownTypes.map((u) => <li key={`u${u.id}`}>Unrecognised {u.kind} type on <span className="mono">{u.id}</span></li>)}
            </ul>
          </details>
        )}
        {p.conflicts.length > 0 && (
          <ul className="mt-2 flex flex-col gap-1 text-xs" aria-label="Recorded conflicts">
            {p.conflicts.map((c) => <li key={c.id} className="text-ink-2"><span className="font-semibold text-st-invalid">Conflict {c.id}</span> ({c.kind}): {c.detail}</li>)}
          </ul>
        )}
      </Card>

      <Card title="Explore" bodyClassName="flex flex-col gap-3">
        <div className="flex flex-wrap items-end gap-3">
          <div className="w-full sm:w-64">
            <SearchInput label="Find node by ID or label" placeholder="Find node (ID or label)" value={search} onChange={setSearch} />
          </div>
          <div className="w-full sm:w-56">
            <FormField label="Highlight">
              <Select value={mode} onChange={(e) => set({ mode: e.target.value === 'none' ? '' : e.target.value })} options={MODES.map((m) => ({ value: m, label: MODE_LABEL[m] }))} />
            </FormField>
          </div>
          <div className="w-28">
            <FormField label="Depth budget">
              <Select value={String(depth)} onChange={(e) => set({ depth: e.target.value === String(DEFAULT_BUDGET.maxDepth) ? '' : e.target.value })} options={DEPTHS.map((d) => ({ value: String(d), label: String(d) }))} />
            </FormField>
          </div>
          <div className="w-28">
            <FormField label="Node budget">
              <Select value={String(maxNodes)} onChange={(e) => set({ max: e.target.value === String(DEFAULT_BUDGET.maxNodes) ? '' : e.target.value })} options={MAX_NODES.map((d) => ({ value: String(d), label: String(d) }))} />
            </FormField>
          </div>
          <Button size="sm" icon={<RotateCcw aria-hidden="true" size={14} />} onClick={resetAll}>Reset view and filters</Button>
        </div>
        {hits.length > 0 && (
          <ul className="flex flex-wrap gap-1.5" aria-label="Matching nodes" data-testid="search-hits">
            {hits.map((n) => (
              <li key={n.id}><Button size="sm" variant="ghost" icon={<Crosshair aria-hidden="true" size={13} />} onClick={() => select(n.id)}><span className="mono text-[11px]">{n.id}</span></Button></li>
            ))}
          </ul>
        )}
        {search.trim() && hits.length === 0 && <p className="text-xs text-ink-3" role="status">No node in this projection matches “{search.slice(0, 60)}”.</p>}
        <details className="rounded-md border border-line px-3 py-2">
          <summary className="cursor-pointer text-xs font-semibold text-ink-2">Display filters{filtersActive ? ` (${filtersActive} hidden)` : ''}</summary>
          <div className="mt-2 flex flex-col gap-3">
            <ToggleGroup legend="Node types" values={presentTypes} hidden={hiddenNodeTypes} label={(v) => nodeTypeLabel(v)} onChange={setHiddenNodeTypes} />
            <ToggleGroup legend="Relationship types" values={presentEdgeTypes} hidden={hiddenEdgeTypes} label={(v) => edgeLabel(v)} onChange={setHiddenEdgeTypes} />
            <ToggleGroup legend="Support status" values={presentSupport} hidden={hiddenSupport} label={(v) => SUPPORT_STATUS.meta[v as keyof typeof SUPPORT_STATUS.meta].label} onChange={setHiddenSupport} />
            <p className="text-[11px] text-ink-3">Filters change what is displayed only. Highlighting and analysis use the whole drawn projection within the selected budget.</p>
          </div>
        </details>
        {summary && (
          <div className="flex flex-col gap-1 rounded-md border border-line bg-surface-2 px-3 py-2 text-xs" data-testid="analysis-summary" data-analysis-completeness={summary.completeness}>
            <span className="flex flex-wrap items-center gap-2">
              <span className="font-semibold text-ink-1">{MODE_LABEL[mode]}</span>
              <span className="text-ink-2">{summary.count} {mode === 'paths' ? 'path(s)' : 'node(s)'}</span>
              <TokenBadge vocab={COMPLETENESS} value={summary.completeness} context="Analysis completeness" />
              {summary.detail && mode !== 'paths' && <span className="text-ink-3">{summary.detail}</span>}
            </span>
            {summary.stoppedBy.length > 0 && <span className="text-ink-2">Stopped by: {summary.stoppedBy.join('; ')}</span>}
            {mode === 'paths' && summary.detail && <pre className="mono max-h-32 overflow-auto whitespace-pre-wrap text-[11px] text-ink-2">{summary.detail}</pre>}
            {mode === 'impact' && <span className="text-ink-3">Structural only: what depends on this node if its content were found invalid. Not a risk score and not evidence of compromise.</span>}
          </div>
        )}
        {selectedMissing && <Alert tone="info" title={requestedEdge && !requested ? "Requested relationship not visible" : "Requested node not visible"}>The requested item is not in this projection or not visible in the simulated scope.</Alert>}
      </Card>

      <div className="grid grid-cols-1 gap-3 xl:grid-cols-[minmax(0,1fr)_22rem]">
        <Card
          title="Projection"
          actions={
            view === 'graph' ? (
              <>
                <Button size="sm" variant="ghost" aria-label="Zoom in" icon={<ZoomIn aria-hidden="true" size={14} />} onClick={() => canvas.current?.zoomBy(1.25)} />
                <Button size="sm" variant="ghost" aria-label="Zoom out" icon={<ZoomOut aria-hidden="true" size={14} />} onClick={() => canvas.current?.zoomBy(0.8)} />
                <Button size="sm" variant="ghost" icon={<Maximize2 aria-hidden="true" size={14} />} onClick={() => canvas.current?.fit()}>Fit</Button>
              </>
            ) : undefined
          }
        >
          <Tabs
            label="Projection views"
            value={view}
            onChange={(v) => set({ view: v === 'graph' ? '' : v })}
            items={[
              {
                id: 'graph', label: 'Graph',
                content: (
                  <div className="flex flex-col gap-2">
                    <div className="h-[min(62vh,560px)] min-h-[320px]">
                      <Suspense fallback={<p className="text-xs text-ink-3" role="status">Loading graph renderer…</p>}>
                        <GraphCanvas
                          ref={canvas}
                          nodes={bounded.nodes}
                          edges={bounded.edges}
                          positions={positions}
                          selectedId={selected}
                          selectedEdgeId={selectedEdge?.id ?? null}
                          highlight={highlight}
                          hiddenNodeTypes={hiddenNodeTypes}
                          hiddenEdgeTypes={hiddenEdgeTypes}
                          hiddenSupport={hiddenSupport}
                          theme={theme}
                          reduceMotion={reduceMotion}
                          label={`Provenance graph ${p.title}: ${bounded.nodes.length} nodes, ${bounded.edges.length} relationships, ${COMPLETENESS.meta[completeness.completeness].label}. Use the Accessible table tab for a text alternative.`}
                          onSelect={(nid) => set({ node: nid, edge: '' })}
                          onSelectEdge={selectEdge}
                          onMetrics={setMetrics}
                        />
                      </Suspense>
                    </div>
                    <p className="text-[11px] text-ink-3">Drag to pan, scroll or use the buttons to zoom; select a node or a relationship line to inspect it. With the canvas focused: arrow keys pan, + and − zoom, 0 fits. The Accessible table tab offers the same content as text.</p>
                    {metrics && (
                      <p className="mono text-[10.5px] text-ink-3" data-testid="graph-metrics" data-prepare-ms={timing.prepareMs} data-layout-ms={timing.layoutMs}>
                        validate+bound {timing.prepareMs} ms · layout {timing.layoutMs} ms · render {metrics.renderMs} ms{metrics.importMs ? ` · module load ${metrics.importMs} ms` : ''}{metrics.lastSelectMs !== null ? ` · last highlight ${metrics.lastSelectMs} ms` : ''}{metrics.lastFilterMs !== null ? ` · last filter ${metrics.lastFilterMs} ms` : ''} (this browser, unaudited)
                      </p>
                    )}
                  </div>
                ),
              },
              {
                id: 'table', label: 'Accessible table',
                content: (
                  <div className="flex flex-col gap-4" data-testid="graph-table-view">
                    <DataTable
                      caption={`Relationships (${visibleEdges.length} shown of ${bounded.edges.length}), page ${tablePage}`}
                      captionVisible
                      dense
                      rows={visibleEdges.slice((tablePage - 1) * TABLE_PAGE, tablePage * TABLE_PAGE)}
                      rowKey={(e) => e.id}
                      columns={[
                        { key: 's', header: 'From', rowHeader: true, render: (e) => g.nodes.has(e.source) ? <button type="button" className="mono text-left text-accent hover:underline" onClick={() => set({ node: e.source, edge: '' })}>{e.source}</button> : <span className="mono text-st-missing">{e.source} (missing)</span> },
                        { key: 't', header: 'Relationship', render: (e) => <span className="text-ink-2">{edgeLabel(e.type)}</span> },
                        { key: 'g', header: 'To', render: (e) => g.nodes.has(e.target) ? <button type="button" className="mono text-left text-accent hover:underline" onClick={() => set({ node: e.target, edge: '' })}>{e.target}</button> : <span className="mono text-st-missing">{e.target} (missing)</span> },
                        { key: 'sup', header: 'Support', render: (e) => <TokenBadge vocab={SUPPORT_STATUS} value={e.support} context="Support" /> },
                        { key: 'by', header: 'Asserted by', render: (e) => <span className="mono text-[11px] text-ink-2">{e.assertedBy}</span> },
                        { key: 'd', header: 'Dispute', render: (e) => (e.disputed ? <span className="text-st-invalid">Disputed{e.conflictId ? ` (${e.conflictId})` : ''}</span> : <span className="text-ink-3">None</span>) },
                        { key: 'h', header: 'Highlighted', render: (e) => <span className="text-ink-3">{highlight?.edges.has(e.id) ? 'yes' : '—'}</span> },
                        { key: 'x', header: 'Inspect', render: (e) => <button type="button" aria-pressed={selectedEdge?.id === e.id} className="text-left text-accent hover:underline" onClick={() => selectEdge(e.id)}>Inspect<span className="sr-only"> relationship {e.id}</span></button> },
                      ]}
                    />
                    {visibleEdges.length > TABLE_PAGE && <Pagination page={tablePage} pageSize={TABLE_PAGE} total={visibleEdges.length} onPageChange={setTablePage} label="Relationship pages" />}
                    <DataTable
                      caption={`Nodes (${visibleNodes.length} shown)`}
                      captionVisible
                      dense
                      rows={visibleNodes.slice(0, 200)}
                      rowKey={(n) => n.id}
                      columns={[
                        { key: 'id', header: 'Node', rowHeader: true, render: (n) => <button type="button" aria-pressed={n.id === selected} className="mono text-left text-accent hover:underline" onClick={() => set({ node: n.id, edge: '' })}>{n.id}</button> },
                        { key: 'ty', header: 'Type', render: (n) => <span className="text-ink-2">{nodeTypeLabel(n.type)}</span> },
                        { key: 'lb', header: 'Label', render: (n) => <span className="text-ink-2">{n.label}</span> },
                        { key: 'av', header: 'Availability', render: (n) => <TokenBadge vocab={AVAILABILITY} value={n.availability} context="Availability" /> },
                        { key: 'in', header: 'Integrity', render: (n) => (n.integrity === null ? <span className="text-ink-3">—</span> : <OutcomeBadge outcome={n.integrity} context="Integrity" />) },
                        { key: 'h', header: 'Highlighted', render: (n) => <span className="text-ink-3">{n.id === selected ? 'selected' : highlight?.nodes.has(n.id) ? 'yes' : '—'}</span> },
                      ]}
                    />
                    {visibleNodes.length > 200 && <BoundNote>Node list bounded to the first 200 of {visibleNodes.length}; use search to reach others.</BoundNote>}
                  </div>
                ),
              },
            ]}
          />
          <BoundNote>
            Render bound {RENDER_NODE_LIMIT} nodes (nearest the start node are kept); traversal budget depth {depth}, nodes {maxNodes}; path enumeration ≤ 20; search results ≤ 20.
          </BoundNote>
        </Card>
        <Card title="Selection">
          {selected ? <NodeDetail g={g} id={selected} all={p} conflicts={p.conflicts} onSelect={select} onSelectEdge={selectEdge} /> : selectedEdge ? <EdgeDetail g={g} e={selectedEdge} conflicts={p.conflicts} onSelect={select} /> : (
            <div className="flex flex-col gap-2 text-xs text-ink-3">
              <p>Select a node or relationship in the graph or table to inspect it.</p>
              <Button size="sm" onClick={() => select(p.startNodeId)} disabledReason={g.nodes.has(p.startNodeId) ? undefined : 'Start node is not visible'}>Select start node ({p.startNodeId})</Button>
            </div>
          )}
        </Card>
      </div>

      <Card title="Legend">
        <GraphLegend />
        <p className="mt-2 text-[11px] text-ink-3">
          Shapes encode node type and line styles encode support, so meaning never relies on colour alone. Relationships with ACTIVITY nodes follow open decision OD-G-2; endpoint-type rules follow the OD-G-1 interpretation.
          {' '}{parseToken(COMPLETENESS, p.suppliedCompleteness).unrecognized && 'Supplier completeness label is unrecognised and is treated as partial.'}
        </p>
      </Card>
    </div>
  );
}

export function ProvenanceSection({ route }: { route: Route }) {
  const projection = route.params.get('projection');
  if (projection && /^[a-z]+:[A-Za-z0-9-]{1,40}$/.test(projection)) return <ProjectionView id={projection} route={route} />;
  if (projection) return <ProjectionView id="invalid" route={route} />;
  return <ProjectionIndex />;
}
