import { describe, expect, it } from 'vitest';
import {
  DEFAULT_BUDGET, RENDER_NODE_LIMIT, boundForRender, dependencyPaths, indexProjection, layeredLayout, projectionCompleteness, structuralImpact, traverse,
  validateProjection, validationIssueCount,
} from './provenanceGraph';
import { CASE_PROJECTIONS, INCIDENT_PROJECTIONS, scaleProjection } from '../data/adapters/synthetic/forensicFixtures';
import type { GraphProjectionVM } from './forensicViewModels';

const cp = (id: string): GraphProjectionVM => CASE_PROJECTIONS.find((p) => p.id === `case:${id}`)!;
const full = (p: GraphProjectionVM) => {
  const r = validateProjection(p);
  const b = boundForRender(p);
  return { r, g: indexProjection(b), c: projectionCompleteness(p.suppliedCompleteness, Boolean(p.truncation), b.cutNodes, r) };
};

describe('provenance test cases (§10)', () => {
  it('valid derivation: no structural findings, complete, full ancestry', () => {
    const { r, g, c } = full(cp('valid-derivation'));
    expect(validationIssueCount(r)).toBe(0);
    expect(c.completeness).toBe('COMPLETE');
    const a = traverse(g, 'D-2', 'ancestors', DEFAULT_BUDGET);
    expect(a.completeness).toBe('COMPLETE');
    expect(new Set(a.nodeIds)).toEqual(new Set(['D-1', 'E-1', 'A-1', 'A-2', 'W-1']));
  });
  it('missing parent: dangling reference reported; ancestry PARTIAL', () => {
    const { r, g, c } = full(cp('missing-parent'));
    expect(r.missingEndpoints).toEqual([expect.objectContaining({ missingNodeId: 'EV-SYN-000899@1', role: 'target' })]);
    expect(c.completeness).toBe('PARTIAL');
    const a = traverse(g, 'EV-SYN-000903@1', 'ancestors', DEFAULT_BUDGET);
    expect(a.completeness).toBe('PARTIAL');
    expect(a.stoppedBy).toContain('missing endpoint');
  });
  it('identity conflict: same id with different digests is reported, not merged silently', () => {
    const { r, c } = full(cp('identity-conflict'));
    expect(r.identityConflicts).toEqual([expect.objectContaining({ nodeId: 'EV-SYN-000420@1', count: 2 })]);
    expect(c.completeness).toBe('PARTIAL');
  });
  it('invalid integrity upstream: structural impact reaches derivatives and the reporting incident', () => {
    const { g } = full(cp('invalid-integrity'));
    const im = structuralImpact(g, 'E-BAD', DEFAULT_BUDGET);
    expect(new Set(im.dependents)).toEqual(new Set(['D-A', 'D-B', 'INC-X']));
    expect(im.incidents).toEqual(['INC-X']);
  });
  it('unavailable node stops lineage expansion and marks the traversal PARTIAL', () => {
    const { g } = full(cp('unavailable-source'));
    const a = traverse(g, 'D-3', 'ancestors', DEFAULT_BUDGET);
    expect(a.completeness).toBe('PARTIAL');
    expect(a.nodeIds).toEqual(['D-2']);
    expect(a.stoppedBy).toContain('node unavailable');
  });
  it('multiple paths: both derivation paths to the shared original are enumerated', () => {
    const { g } = full(cp('multiple-paths'));
    const p = dependencyPaths(g, 'D-OUT', DEFAULT_BUDGET);
    expect(p.completeness).toBe('COMPLETE');
    expect(p.paths.map((x) => x.join('>')).sort()).toEqual(['D-OUT>D-HDR>EV-SYN-000901@1', 'D-OUT>EV-SYN-000902@1>EV-SYN-000901@1']);
  });
  it('disconnected components are not joined by traversal', () => {
    const { g } = full(cp('disconnected'));
    const a = traverse(g, 'LA-2', 'ancestors', DEFAULT_BUDGET);
    expect(a.nodeIds.every((id) => id.startsWith('LA-'))).toBe(true);
    expect(traverse(g, 'LB-0', 'descendants', DEFAULT_BUDGET).nodeIds.every((id) => id.startsWith('LB-'))).toBe(true);
  });
  it('deep chain: the default depth budget yields PARTIAL; a larger budget completes it', () => {
    const { g } = full(cp('deep-chain'));
    const short = traverse(g, 'DC-39', 'ancestors', DEFAULT_BUDGET);
    expect(short.completeness).toBe('PARTIAL');
    expect(short.stoppedBy).toContain('depth limit 8');
    expect(short.nodeIds).toHaveLength(8);
    const long = traverse(g, 'DC-39', 'ancestors', { maxDepth: 64, maxNodes: 400 });
    expect(long.completeness).toBe('COMPLETE');
    expect(long.nodeIds).toHaveLength(39);
    expect(traverse(g, 'DC-39', 'ancestors', { maxDepth: 64, maxNodes: 10 }).stoppedBy).toContain('node limit 10');
  });
  it('forbidden cycle: cycles on derived_from and custody_successor are flagged; correlates_with cycles are allowed', () => {
    const { r, g } = full(cp('forbidden-cycle'));
    expect(r.forbiddenCycles).toEqual([
      { edgeType: 'derived_from', nodeIds: ['C-1', 'C-2'] },
      { edgeType: 'custody_successor', nodeIds: ['K-1', 'K-2'] },
    ]);
    // Traversal terminates on cycles (visited set) and path enumeration reports the forbidden cycle.
    expect(traverse(g, 'C-1', 'ancestors', DEFAULT_BUDGET).nodeIds.length).toBeGreaterThan(0);
    expect(dependencyPaths(g, 'C-1', DEFAULT_BUDGET).stoppedBy).toContain('cycle on derived_from (forbidden)');
  });
  it('cross-scope: a not-visible endpoint is reported as NOT_VISIBLE and stops expansion', () => {
    const { r, g, c } = full(cp('cross-scope'));
    expect(r.notVisibleNodes).toEqual(['HIDDEN-1']);
    expect(c.completeness).toBe('PARTIAL');
    expect(traverse(g, 'D-LOCAL', 'ancestors', DEFAULT_BUDGET).stoppedBy).toContain('node not visible in scope');
    expect(traverse(g, 'HIDDEN-1', 'ancestors', DEFAULT_BUDGET).completeness).toBe('NOT_VISIBLE');
    expect(traverse(g, 'DOES-NOT-EXIST', 'ancestors', DEFAULT_BUDGET).completeness).toBe('NOT_VISIBLE');
  });
  it('truncated: the supplier PARTIAL label and truncation are carried through', () => {
    const p = cp('truncated');
    const { c } = full(p);
    expect(c.completeness).toBe('PARTIAL');
    expect(c.reasons).toEqual(expect.arrayContaining(['Supplier labelled the projection PARTIAL', 'Supplier truncated the projection']));
  });
  it('unrecognised supplier completeness is treated as partial, never complete', () => {
    const p = { ...cp('valid-derivation'), suppliedCompleteness: 'complete' };
    expect(full(p).c).toEqual({ completeness: 'PARTIAL', reasons: ['Supplier completeness label unrecognised'] });
  });
});

describe('incident projection INC-SYN-0007', () => {
  const p = INCIDENT_PROJECTIONS[0]!;
  it('preserves both conflicting derivation claims for EV-SYN-000420 v1', () => {
    const claims = p.edges.filter((e) => e.source === 'EV-SYN-000420@1' && e.type === 'derived_from');
    expect(claims.map((e) => [e.target, e.support, e.disputed])).toEqual([
      ['EV-SYN-000310@3', 'EVIDENCE_SUPPORTED', false],
      ['EV-SYN-000310@2', 'CONFLICTED', true],
    ]);
  });
  it('keeps declared, evidence-supported and pending-external relationships distinct', () => {
    const support = new Set(p.edges.map((e) => e.support));
    expect(support).toEqual(new Set(['EVIDENCE_SUPPORTED', 'CONFLICTED', 'DECLARED', 'EXTERNAL_PENDING']));
    expect(p.edges.some((e) => e.support === 'INDEPENDENTLY_VERIFIED')).toBe(false);
  });
  it('validates with no structural findings', () => {
    expect(validationIssueCount(validateProjection(p))).toBe(0);
  });
});

describe('scale, bounds and layout', () => {
  it('generates the requested node counts deterministically', () => {
    for (const n of [25, 100, 500, 1000]) {
      const a = scaleProjection(n);
      expect(a.nodes).toHaveLength(n);
      expect(scaleProjection(n)).toEqual(a);
      expect(validateProjection(a).forbiddenCycles).toEqual([]);
      expect(validateProjection(a).missingEndpoints).toEqual([]);
    }
  });
  it('bounds a 1,600-node projection to the render limit and labels it PARTIAL', () => {
    const p = scaleProjection(1600);
    const b = boundForRender(p);
    expect(b.nodes).toHaveLength(RENDER_NODE_LIMIT);
    expect(b.cutNodes).toBe(400);
    expect(b.nodes.some((n) => n.id === p.startNodeId)).toBe(true);
    expect(b.edges.every((e) => b.nodes.some((n) => n.id === e.source) && b.nodes.some((n) => n.id === e.target))).toBe(true); // no dangling edges in a fully-resolved projection
    expect(projectionCompleteness('COMPLETE', false, b.cutNodes, validateProjection(b)).reasons).toContain('Render bound: 400 node(s) not drawn');
  });
  it('layout is deterministic, finite and places every node; inputs sit left of derivatives', () => {
    const g = indexProjection(scaleProjection(500));
    const pos = layeredLayout(g);
    expect(pos.size).toBe(500);
    for (const v of pos.values()) { expect(Number.isFinite(v.x)).toBe(true); expect(Number.isFinite(v.y)).toBe(true); }
    expect([...layeredLayout(g).entries()]).toEqual([...pos.entries()]);
    const gd = indexProjection(cp('valid-derivation'));
    const pd = layeredLayout(gd);
    expect(pd.get('E-1')!.x).toBeLessThan(pd.get('D-1')!.x);
    expect(pd.get('D-1')!.x).toBeLessThan(pd.get('D-2')!.x);
  });
  it('traversal on a 40,000-step chain does not overflow the stack and validation terminates', () => {
    const nodes = Array.from({ length: 40_000 }, (_, i) => ({ id: `N${i}`, type: 'DERIVED', label: '', tenantId: 'T', version: 1, availability: 'AVAILABLE', integrity: null, digest: null, ref: null }));
    const edges = nodes.slice(1).map((n, i) => ({ id: `E${i}`, type: 'derived_from', source: n.id, target: `N${i}`, support: 'DECLARED', assertedBy: 'x', interval: { from: null, to: null }, receivedAt: '', evidenceRef: null, disputed: false, conflictId: null }));
    const r = validateProjection({ nodes, edges });
    expect(r.forbiddenCycles).toEqual([]);
    const t = traverse(indexProjection({ nodes, edges }), 'N39999', 'ancestors', { maxDepth: 100_000, maxNodes: 100_000 });
    expect(t.nodeIds).toHaveLength(39_999);
  });
});
