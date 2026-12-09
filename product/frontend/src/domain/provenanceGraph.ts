/**
 * Presentation-side computations over a SUPPLIED provenance projection (DASH-03).
 *
 * This module does not replace Package C Engine G or any production graph service. It only
 * derives display facts from the projection it is given: validation findings, bounded lineage
 * traversals, dependency paths, structural impact and a deterministic layout. Every result keeps
 * explicit completeness: a bounded or obstructed traversal is PARTIAL, never "complete".
 * Relationship semantics follow EVIDENCE_PROVENANCE_GRAPH_MODEL.md and the published Engine G
 * vocabulary; the endpoint-type sets are the open prototype interpretation OD-G-1.
 */
import { AVAILABILITY, EDGE_TYPE_DEF, EDGE_TYPES, NODE_TYPES, parseToken, type Completeness, type EdgeType, type NodeType } from './forensics';
import type { GraphEdgeVM, GraphNodeVM, GraphProjectionVM } from './forensicViewModels';

export interface Budget {
  maxDepth: number;
  maxNodes: number;
}
export const DEFAULT_BUDGET: Budget = { maxDepth: 8, maxNodes: 400 };
/** Upper bound on nodes handed to the renderer; larger projections are cut and labelled PARTIAL. */
export const RENDER_NODE_LIMIT = 1200;

const EVIDENCE_LIKE: readonly string[] = ['EVIDENCE', 'DERIVED'];
/** OD-G-1 endpoint-type interpretation (Engine G prototype, open decision). null = any type. */
export const ENDPOINT_RULES: Record<EdgeType, { source: readonly string[] | null; target: readonly string[] | null }> = {
  derived_from: { source: ['DERIVED'], target: EVIDENCE_LIKE },
  custody_successor: { source: ['CUSTODY_ACTION'], target: ['CUSTODY_ACTION'] },
  generated_by: { source: EVIDENCE_LIKE, target: ['ACTIVITY'] },
  performed_by: { source: ['ACTIVITY'], target: ['AGENT'] },
  verified_by: { source: EVIDENCE_LIKE, target: ['VERIFICATION_RESULT'] },
  anchored_to: { source: EVIDENCE_LIKE, target: ['EXTERNAL_COMMITMENT'] },
  reports: { source: ['EVENT', 'INCIDENT', 'EVIDENCE', 'DERIVED'], target: null },
  correlates_with: { source: null, target: null },
};

export function isEdgeType(t: unknown): t is EdgeType {
  return typeof t === 'string' && (EDGE_TYPES as readonly string[]).includes(t);
}
export function isNodeType(t: unknown): t is NodeType {
  return typeof t === 'string' && (NODE_TYPES as readonly string[]).includes(t);
}

export interface ValidationReport {
  /** Edges whose endpoint is absent from the projection (missing parent / unobserved data). */
  missingEndpoints: { edgeId: string; missingNodeId: string; role: 'source' | 'target' }[];
  /** Same node id supplied more than once with different content digests. */
  identityConflicts: { nodeId: string; digests: (string | null)[]; count: number }[];
  /** Strongly connected components (size > 1) over DAG-constrained edge types. */
  forbiddenCycles: { edgeType: EdgeType; nodeIds: string[] }[];
  selfReferences: string[];
  endpointTypeViolations: { edgeId: string; detail: string }[];
  unknownTypes: { id: string; kind: 'node' | 'edge'; value: string }[];
  notVisibleNodes: string[];
}

/** Tarjan SCC, iterative (deep chains must not overflow the call stack). */
function stronglyConnected(nodeIds: readonly string[], adj: Map<string, string[]>): string[][] {
  let index = 0;
  const idx = new Map<string, number>();
  const low = new Map<string, number>();
  const onStack = new Set<string>();
  const stack: string[] = [];
  const out: string[][] = [];
  for (const root of nodeIds) {
    if (idx.has(root)) continue;
    const work: { v: string; i: number }[] = [{ v: root, i: 0 }];
    idx.set(root, index); low.set(root, index); index++; stack.push(root); onStack.add(root);
    while (work.length) {
      const frame = work[work.length - 1]!;
      const next = adj.get(frame.v) ?? [];
      if (frame.i < next.length) {
        const w = next[frame.i++]!;
        if (!idx.has(w)) {
          idx.set(w, index); low.set(w, index); index++; stack.push(w); onStack.add(w);
          work.push({ v: w, i: 0 });
        } else if (onStack.has(w)) {
          low.set(frame.v, Math.min(low.get(frame.v)!, idx.get(w)!));
        }
      } else {
        work.pop();
        if (work.length) {
          const parent = work[work.length - 1]!.v;
          low.set(parent, Math.min(low.get(parent)!, low.get(frame.v)!));
        }
        if (low.get(frame.v) === idx.get(frame.v)) {
          const comp: string[] = [];
          let w: string;
          do {
            w = stack.pop()!;
            onStack.delete(w);
            comp.push(w);
          } while (w !== frame.v);
          if (comp.length > 1) out.push(comp.sort());
        }
      }
    }
  }
  return out;
}

export function validateProjection(p: Pick<GraphProjectionVM, 'nodes' | 'edges'>): ValidationReport {
  const byId = new Map<string, GraphNodeVM[]>();
  for (const n of p.nodes) byId.set(n.id, [...(byId.get(n.id) ?? []), n]);
  const report: ValidationReport = { missingEndpoints: [], identityConflicts: [], forbiddenCycles: [], selfReferences: [], endpointTypeViolations: [], unknownTypes: [], notVisibleNodes: [] };
  for (const [id, list] of byId) {
    const digests = [...new Set(list.map((n) => n.digest))];
    if (list.length > 1 && digests.length > 1) report.identityConflicts.push({ nodeId: id, digests, count: list.length });
    if (list.some((n) => n.notVisible)) report.notVisibleNodes.push(id);
  }
  for (const n of p.nodes) if (!isNodeType(n.type)) report.unknownTypes.push({ id: n.id, kind: 'node', value: String(n.type).slice(0, 40) });
  for (const e of p.edges) {
    if (!isEdgeType(e.type)) {
      report.unknownTypes.push({ id: e.id, kind: 'edge', value: String(e.type).slice(0, 40) });
      continue;
    }
    if (e.source === e.target) report.selfReferences.push(e.id);
    const s = byId.get(e.source)?.[0];
    const t = byId.get(e.target)?.[0];
    if (!s) report.missingEndpoints.push({ edgeId: e.id, missingNodeId: e.source, role: 'source' });
    if (!t) report.missingEndpoints.push({ edgeId: e.id, missingNodeId: e.target, role: 'target' });
    const rule = ENDPOINT_RULES[e.type];
    if (s && !s.notVisible && rule.source && !rule.source.includes(String(s.type))) report.endpointTypeViolations.push({ edgeId: e.id, detail: `${e.type} source ${s.type} not in ${rule.source.join('/')}` });
    if (t && !t.notVisible && rule.target && !rule.target.includes(String(t.type))) report.endpointTypeViolations.push({ edgeId: e.id, detail: `${e.type} target ${t.type} not in ${rule.target.join('/')}` });
  }
  for (const type of EDGE_TYPES) {
    if (!EDGE_TYPE_DEF[type].acyclic) continue;
    const adj = new Map<string, string[]>();
    const ids = new Set<string>();
    for (const e of p.edges) {
      if (e.type !== type || e.source === e.target) continue;
      adj.set(e.source, [...(adj.get(e.source) ?? []), e.target]);
      ids.add(e.source); ids.add(e.target);
    }
    for (const comp of stronglyConnected([...ids].sort(), adj)) report.forbiddenCycles.push({ edgeType: type, nodeIds: comp });
  }
  return report;
}

export function validationIssueCount(r: ValidationReport): number {
  return r.missingEndpoints.length + r.identityConflicts.length + r.forbiddenCycles.length + r.selfReferences.length + r.endpointTypeViolations.length + r.unknownTypes.length;
}

/** Indexed, de-duplicated view of a projection used by traversals and the renderer. */
export interface GraphIndex {
  nodes: Map<string, GraphNodeVM>;
  edges: GraphEdgeVM[];
  out: Map<string, GraphEdgeVM[]>;
  in: Map<string, GraphEdgeVM[]>;
}

export function indexProjection(p: Pick<GraphProjectionVM, 'nodes' | 'edges'>): GraphIndex {
  const nodes = new Map<string, GraphNodeVM>();
  for (const n of p.nodes) if (!nodes.has(n.id)) nodes.set(n.id, n); // first record kept; conflicts reported separately
  const out = new Map<string, GraphEdgeVM[]>();
  const inn = new Map<string, GraphEdgeVM[]>();
  const edges = p.edges.filter((e) => isEdgeType(e.type));
  for (const e of edges) {
    out.set(e.source, [...(out.get(e.source) ?? []), e]);
    inn.set(e.target, [...(inn.get(e.target) ?? []), e]);
  }
  return { nodes, edges, out, in: inn };
}

export type Direction = 'ancestors' | 'descendants';

export interface TraversalResult {
  start: string;
  direction: Direction;
  nodeIds: string[];
  edgeIds: string[];
  completeness: Completeness;
  /** Human-readable reasons expansion stopped; empty only when COMPLETE. */
  stoppedBy: string[];
  depthReached: number;
}

function blocked(n: GraphNodeVM | undefined): string | null {
  if (!n) return 'missing endpoint';
  if (n.notVisible) return 'node not visible in scope';
  const a = parseToken(AVAILABILITY, n.availability).value;
  if (a === null) return 'unrecognised availability';
  if (a !== 'AVAILABLE') return `node ${a.toLowerCase()}`;
  return null;
}

/**
 * Bounded lineage traversal. Ancestors follow lineage edges in their stated direction (a derived
 * revision → its inputs → activities → actors); descendants follow them in reverse. Visited IDs
 * prevent loops on cyclic types. Any budget hit or obstructed node makes the result PARTIAL.
 */
export function traverse(g: GraphIndex, start: string, direction: Direction, budget: Budget, edgeTypes: readonly string[] = EDGE_TYPES.filter((t) => EDGE_TYPE_DEF[t].lineage)): TraversalResult {
  const startNode = g.nodes.get(start);
  if (!startNode || startNode.notVisible) return { start, direction, nodeIds: [], edgeIds: [], completeness: 'NOT_VISIBLE', stoppedBy: ['start node not visible'], depthReached: 0 };
  const allowed = new Set(edgeTypes);
  const seen = new Set<string>([start]);
  const edgeIds = new Set<string>();
  const stopped = new Set<string>();
  let frontier = [start];
  let depth = 0;
  while (frontier.length) {
    if (depth >= budget.maxDepth) {
      const more = frontier.some((id) => ((direction === 'ancestors' ? g.out : g.in).get(id) ?? []).some((e) => allowed.has(e.type) && !seen.has(direction === 'ancestors' ? e.target : e.source)));
      if (more) stopped.add(`depth limit ${budget.maxDepth}`);
      break;
    }
    const next: string[] = [];
    for (const id of frontier) {
      const node = g.nodes.get(id);
      if (id !== start) {
        const b = blocked(node);
        if (b) { stopped.add(b); continue; }
      }
      for (const e of (direction === 'ancestors' ? g.out : g.in).get(id) ?? []) {
        if (!allowed.has(e.type)) continue;
        const other = direction === 'ancestors' ? e.target : e.source;
        edgeIds.add(e.id);
        if (!g.nodes.has(other)) { stopped.add('missing endpoint'); continue; }
        if (seen.has(other)) continue;
        if (seen.size >= budget.maxNodes) { stopped.add(`node limit ${budget.maxNodes}`); continue; }
        seen.add(other);
        next.push(other);
      }
    }
    if (next.length) depth++;
    frontier = next;
  }
  // Nodes reached at the frontier may themselves be obstructed; report that too.
  for (const id of seen) if (id !== start) { const b = blocked(g.nodes.get(id)); if (b) stopped.add(b); }
  return { start, direction, nodeIds: [...seen].filter((x) => x !== start), edgeIds: [...edgeIds], completeness: stopped.size ? 'PARTIAL' : 'COMPLETE', stoppedBy: [...stopped].sort(), depthReached: depth };
}

export interface PathReport {
  paths: string[][];
  completeness: Completeness;
  stoppedBy: string[];
}

/** Dependency paths from start to origins along derived_from (bounded enumeration, simple paths). */
export function dependencyPaths(g: GraphIndex, start: string, budget: Budget, maxPaths = 20): PathReport {
  if (!g.nodes.has(start)) return { paths: [], completeness: 'NOT_VISIBLE', stoppedBy: ['start node not visible'] };
  const paths: string[][] = [];
  const stopped = new Set<string>();
  const stack: string[][] = [[start]];
  while (stack.length) {
    const path = stack.pop()!;
    const tail = path[path.length - 1]!;
    const nexts = (g.out.get(tail) ?? []).filter((e) => e.type === 'derived_from');
    const b = tail === start ? null : blocked(g.nodes.get(tail));
    if (b) stopped.add(b);
    if (nexts.length === 0 || b) {
      if (path.length > 1) {
        if (paths.length >= maxPaths) { stopped.add(`path limit ${maxPaths}`); break; }
        paths.push(path);
      }
      continue;
    }
    if (path.length - 1 >= budget.maxDepth) {
      stopped.add(`depth limit ${budget.maxDepth}`);
      if (paths.length < maxPaths) paths.push(path);
      else stopped.add(`path limit ${maxPaths}`);
      continue;
    }
    for (const e of [...nexts].reverse()) {
      if (path.includes(e.target)) { stopped.add('cycle on derived_from (forbidden)'); continue; }
      if (!g.nodes.has(e.target)) { stopped.add('missing endpoint'); paths.push([...path, e.target]); continue; }
      stack.push([...path, e.target]);
    }
  }
  return { paths, completeness: stopped.size ? 'PARTIAL' : 'COMPLETE', stoppedBy: [...stopped].sort() };
}

export interface ImpactReport {
  dependents: string[];
  byType: Record<string, number>;
  incidents: string[];
  completeness: Completeness;
  stoppedBy: string[];
}

/**
 * Structural impact: what would be affected if this node's content were found invalid — every
 * lineage descendant, plus nodes that report on or correlate with any of them. Structural only:
 * it is not a risk score and asserts nothing about actual compromise.
 */
export function structuralImpact(g: GraphIndex, start: string, budget: Budget): ImpactReport {
  const d = traverse(g, start, 'descendants', budget);
  if (d.completeness === 'NOT_VISIBLE') return { dependents: [], byType: {}, incidents: [], completeness: 'NOT_VISIBLE', stoppedBy: d.stoppedBy };
  const affected = new Set([start, ...d.nodeIds]);
  const extra = new Set<string>();
  for (const id of affected) for (const e of g.in.get(id) ?? []) if ((e.type === 'reports' || e.type === 'correlates_with') && !affected.has(e.source)) extra.add(e.source);
  const dependents = [...d.nodeIds, ...extra];
  const byType: Record<string, number> = {};
  for (const id of dependents) {
    const t = String(g.nodes.get(id)?.type ?? 'MISSING');
    byType[t] = (byType[t] ?? 0) + 1;
  }
  return { dependents, byType, incidents: dependents.filter((id) => g.nodes.get(id)?.type === 'INCIDENT'), completeness: d.completeness, stoppedBy: d.stoppedBy };
}

export interface LayoutPoint { x: number; y: number }

/**
 * Deterministic layered layout in O(V + E): inputs on the left, derivatives to the right. Rank is
 * the longest lineage distance to an origin (Kahn order); nodes on forbidden cycles or off the
 * lineage get a rank from their neighbours. Tall layers wrap into sub-columns.
 */
export function layeredLayout(g: GraphIndex, opts: { colGap?: number; rowGap?: number; wrap?: number } = {}): Map<string, LayoutPoint> {
  const colGap = opts.colGap ?? 210;
  const rowGap = opts.rowGap ?? 64;
  const wrap = opts.wrap ?? 36;
  const ids = [...g.nodes.keys()];
  const lineage = g.edges.filter((e) => EDGE_TYPE_DEF[e.type as EdgeType]?.lineage && g.nodes.has(e.source) && g.nodes.has(e.target) && e.source !== e.target);
  const remaining = new Map<string, number>(ids.map((id) => [id, 0]));
  const dependents = new Map<string, string[]>();
  for (const e of lineage) {
    remaining.set(e.source, (remaining.get(e.source) ?? 0) + 1);
    dependents.set(e.target, [...(dependents.get(e.target) ?? []), e.source]);
  }
  const rank = new Map<string, number>();
  const queue = ids.filter((id) => (remaining.get(id) ?? 0) === 0 && lineage.some((e) => e.target === id || e.source === id));
  for (const id of queue) rank.set(id, 0);
  for (let qi = 0; qi < queue.length; qi++) {
    const v = queue[qi]!;
    for (const u of dependents.get(v) ?? []) {
      rank.set(u, Math.max(rank.get(u) ?? 0, rank.get(v)! + 1));
      const r = (remaining.get(u) ?? 1) - 1;
      remaining.set(u, r);
      if (r === 0) queue.push(u);
    }
  }
  // Unranked nodes (on forbidden cycles or with only non-lineage edges): place by neighbours.
  for (let pass = 0; pass < 3; pass++) {
    for (const id of ids) {
      if (rank.has(id) && pass === 0) continue;
      const nb = [...(g.out.get(id) ?? []).map((e) => e.target), ...(g.in.get(id) ?? []).map((e) => e.source)].filter((x) => rank.has(x) && x !== id);
      if (nb.length && !rank.has(id)) {
        const isReporter = (g.out.get(id) ?? []).some((e) => e.type === 'reports' || e.type === 'verified_by' || e.type === 'anchored_to');
        rank.set(id, Math.max(...nb.map((x) => rank.get(x)!)) + (isReporter ? 1 : 0));
      }
    }
  }
  const maxRank = Math.max(0, ...rank.values());
  for (const id of ids) if (!rank.has(id)) rank.set(id, maxRank + 1); // disconnected components to the right
  const layers = new Map<number, string[]>();
  for (const id of ids) layers.set(rank.get(id)!, [...(layers.get(rank.get(id)!) ?? []), id]);
  const pos = new Map<string, LayoutPoint>();
  let x = 0;
  for (const r of [...layers.keys()].sort((a, b) => a - b)) {
    const layer = layers.get(r)!;
    // One barycentre sweep against the previous layers keeps related nodes adjacent.
    const bary = (id: string) => {
      const ys = [...(g.out.get(id) ?? []).map((e) => e.target), ...(g.in.get(id) ?? []).map((e) => e.source)].map((n) => pos.get(n)?.y).filter((v): v is number => v !== undefined);
      return ys.length ? ys.reduce((a, b) => a + b, 0) / ys.length : Number.POSITIVE_INFINITY;
    };
    layer.sort((a, b) => bary(a) - bary(b) || String(g.nodes.get(a)?.type).localeCompare(String(g.nodes.get(b)?.type)) || a.localeCompare(b));
    const cols = Math.ceil(layer.length / wrap);
    layer.forEach((id, i) => {
      const col = Math.floor(i / wrap);
      const row = i % wrap;
      const inCol = Math.min(wrap, layer.length - col * wrap);
      pos.set(id, { x: x + col * (colGap * 0.55), y: (row - (inCol - 1) / 2) * rowGap });
    });
    x += colGap + (cols - 1) * colGap * 0.55;
  }
  return pos;
}

/**
 * Bound a projection for rendering. Keeps nodes nearest the start (BFS over all edge types) up
 * to `limit` and reports what was cut, so the UI can label the projection PARTIAL.
 */
export function boundForRender(p: Pick<GraphProjectionVM, 'nodes' | 'edges' | 'startNodeId'>, limit = RENDER_NODE_LIMIT): { nodes: GraphNodeVM[]; edges: GraphEdgeVM[]; cutNodes: number } {
  const uniq = new Map<string, GraphNodeVM>();
  for (const n of p.nodes) if (!uniq.has(n.id)) uniq.set(n.id, n);
  // Edges to endpoints absent from the projection are KEPT (they are the missing-parent evidence);
  // only edges to nodes cut by the render bound are dropped.
  const keepEdge = (kept: Set<string>) => (e: GraphEdgeVM) => (kept.has(e.source) || !uniq.has(e.source)) && (kept.has(e.target) || !uniq.has(e.target)) && (kept.has(e.source) || kept.has(e.target));
  if (uniq.size <= limit) return { nodes: [...uniq.values()], edges: p.edges.filter(keepEdge(new Set(uniq.keys()))), cutNodes: 0 };
  const adj = new Map<string, string[]>();
  for (const e of p.edges) {
    adj.set(e.source, [...(adj.get(e.source) ?? []), e.target]);
    adj.set(e.target, [...(adj.get(e.target) ?? []), e.source]);
  }
  const keep = new Set<string>();
  const queue = uniq.has(p.startNodeId) ? [p.startNodeId] : [];
  for (let i = 0; i < queue.length && keep.size < limit; i++) {
    const v = queue[i]!;
    if (keep.has(v) || !uniq.has(v)) continue;
    keep.add(v);
    for (const w of adj.get(v) ?? []) if (!keep.has(w)) queue.push(w);
  }
  for (const id of uniq.keys()) { if (keep.size >= limit) break; keep.add(id); }
  return { nodes: [...uniq.values()].filter((n) => keep.has(n.id)), edges: p.edges.filter(keepEdge(keep)), cutNodes: uniq.size - keep.size };
}

/**
 * Overall completeness shown for the projection: the weakest of the supplier's label, its declared
 * truncation, the render bound and any structural finding. A PARTIAL projection never implies
 * complete provenance or verification.
 */
export function projectionCompleteness(supplied: unknown, truncated: boolean, cutNodes: number, report: ValidationReport): { completeness: Completeness; reasons: string[] } {
  const reasons: string[] = [];
  const s = supplied === 'COMPLETE' || supplied === 'PARTIAL' || supplied === 'NOT_VISIBLE' ? supplied : null;
  if (s === 'NOT_VISIBLE') return { completeness: 'NOT_VISIBLE', reasons: ['Projection not visible in the simulated scope'] };
  if (s === null) reasons.push('Supplier completeness label unrecognised');
  if (s === 'PARTIAL') reasons.push('Supplier labelled the projection PARTIAL');
  if (truncated) reasons.push('Supplier truncated the projection');
  if (cutNodes > 0) reasons.push(`Render bound: ${cutNodes} node(s) not drawn`);
  if (report.missingEndpoints.length) reasons.push(`${report.missingEndpoints.length} edge(s) reference a missing endpoint`);
  if (report.notVisibleNodes.length) reasons.push(`${report.notVisibleNodes.length} node(s) not visible in scope`);
  if (report.identityConflicts.length) reasons.push(`${report.identityConflicts.length} identity conflict(s)`);
  if (report.forbiddenCycles.length) reasons.push(`${report.forbiddenCycles.length} forbidden cycle(s) on DAG edge types`);
  return { completeness: reasons.length ? 'PARTIAL' : 'COMPLETE', reasons };
}
