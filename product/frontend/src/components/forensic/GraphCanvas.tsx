/**
 * Provenance graph canvas (Cytoscape.js 3.35.0, MIT, lazy-loaded). Presentation only: it draws a
 * supplied, already-bounded projection at precomputed positions; it computes no provenance and
 * does not duplicate Engine G. Interaction: click/tap to select a node or a relationship, drag to pan, wheel or buttons to
 * zoom, fit and reset; arrow keys pan and +/- zoom when the canvas has focus. The accessible
 * alternative (relationship table and node list) is rendered by the section, not here.
 */
import { forwardRef, useEffect, useImperativeHandle, useRef, useState } from 'react';
import type { Core, ElementDefinition, StylesheetJson } from 'cytoscape';
import type { GraphEdgeVM, GraphNodeVM } from '../../domain/forensicViewModels';
import type { LayoutPoint } from '../../domain/provenanceGraph';
import { isNodeType } from '../../domain/provenanceGraph';
import { AVAILABILITY, parseToken } from '../../domain/forensics';
import { NODE_SHAPE, UNKNOWN_SHAPE, integrityBorder, supportStyle, themeColors } from './graphStyle';

export interface GraphMetrics {
  nodes: number;
  edges: number;
  /** ms: module import (first mount only, else 0). */
  importMs: number;
  /** ms: Cytoscape construction with preset positions, through first completed frame. */
  renderMs: number;
  lastSelectMs: number | null;
  lastFilterMs: number | null;
}

export interface GraphCanvasHandle {
  fit: () => void;
  zoomBy: (factor: number) => void;
  reset: () => void;
  center: (id: string) => void;
}

export interface GraphCanvasProps {
  nodes: readonly GraphNodeVM[];
  edges: readonly GraphEdgeVM[];
  positions: ReadonlyMap<string, LayoutPoint>;
  selectedId: string | null;
  /** Selected relationship id (mutually exclusive with selectedId in the section). */
  selectedEdgeId?: string | null;
  highlight: { nodes: ReadonlySet<string>; edges: ReadonlySet<string> } | null;
  hiddenNodeTypes: ReadonlySet<string>;
  hiddenEdgeTypes: ReadonlySet<string>;
  hiddenSupport: ReadonlySet<string>;
  theme: string;
  reduceMotion: boolean;
  label: string;
  onSelect: (id: string) => void;
  onSelectEdge?: (id: string) => void;
  onMetrics?: (m: GraphMetrics) => void;
}

type CytoscapeFactory = typeof import('cytoscape');
let cyModule: Promise<CytoscapeFactory> | null = null;
const loadCytoscape = () => (cyModule ??= import('cytoscape').then((m) => ((m as unknown as { default?: CytoscapeFactory }).default ?? (m as unknown as CytoscapeFactory))));

const nextFrame = () => new Promise<void>((r) => requestAnimationFrame(() => r()));

const MISSING_PREFIX = '∅missing:';

function elementsFor(nodes: readonly GraphNodeVM[], edges: readonly GraphEdgeVM[], positions: ReadonlyMap<string, LayoutPoint>): ElementDefinition[] {
  const ids = new Set(nodes.map((n) => n.id));
  const out: ElementDefinition[] = [];
  for (const n of nodes) {
    const avail = parseToken(AVAILABILITY, n.availability).value;
    const b = integrityBorder(n.integrity);
    out.push({
      group: 'nodes',
      data: { id: n.id, label: String(n.label).slice(0, 60), shape: isNodeType(n.type) ? NODE_SHAPE[n.type] : UNKNOWN_SHAPE, bstyle: b.style, bwidth: b.width, btone: b.tone, ntype: String(n.type) },
      position: positions.get(n.id) ?? { x: 0, y: 0 },
      classes: [n.notVisible ? 'notvisible' : '', avail && avail !== 'AVAILABLE' ? 'obstructed' : '', !avail ? 'obstructed' : ''].filter(Boolean).join(' '),
    });
  }
  // Missing endpoints are drawn as explicit placeholders so the dangling reference stays visible.
  const missing = new Set<string>();
  for (const e of edges) for (const end of [e.source, e.target]) if (!ids.has(end)) missing.add(end);
  let k = 0;
  for (const m of missing) {
    out.push({ group: 'nodes', data: { id: MISSING_PREFIX + m, label: `missing: ${m}`.slice(0, 60), shape: 'round-rectangle', bstyle: 'dashed', bwidth: 2, btone: 'missing', ntype: 'MISSING' }, position: positions.get(m) ?? { x: -200, y: 80 * k++ }, classes: 'missing' });
  }
  for (const e of edges) {
    const s = supportStyle(e.support);
    out.push({
      group: 'edges',
      data: {
        id: e.id, source: ids.has(e.source) ? e.source : MISSING_PREFIX + e.source, target: ids.has(e.target) ? e.target : MISSING_PREFIX + e.target,
        etype: String(e.type), support: String(e.support), lstyle: s.line, lwidth: s.width, ltone: s.tone,
      },
      classes: e.disputed ? 'disputed' : '',
    });
  }
  return out;
}

function stylesheet(showLabels: boolean): StylesheetJson {
  const c = themeColors();
  return [
    {
      selector: 'node',
      style: {
        shape: 'data(shape)' as never, width: 34, height: 26, 'background-color': c.surface2, 'border-color': ((el: { data: (k: string) => string }) => c[el.data('btone') as keyof typeof c] ?? c.neutral) as never,
        'border-width': 'data(bwidth)' as never, 'border-style': 'data(bstyle)' as never,
        label: showLabels ? 'data(label)' : '', color: c.ink1, 'font-size': 9, 'text-valign': 'bottom', 'text-margin-y': 4, 'text-wrap': 'ellipsis', 'text-max-width': '120px',
        'min-zoomed-font-size': 7, 'text-background-color': c.surface, 'text-background-opacity': 0.75, 'text-background-padding': '1px',
      },
    },
    { selector: 'node.notvisible', style: { 'background-opacity': 0.2, 'border-style': 'dashed', 'border-color': c.unavailable, opacity: 0.75 } },
    { selector: 'node.obstructed', style: { 'background-opacity': 0.35 } },
    { selector: 'node.missing', style: { 'background-opacity': 0, 'border-style': 'dashed', 'border-color': c.missing, color: c.missing } },
    {
      selector: 'edge',
      style: {
        width: 'data(lwidth)' as never, 'line-style': 'data(lstyle)' as never, 'line-color': ((el: { data: (k: string) => string }) => c[el.data('ltone') as keyof typeof c] ?? c.neutral) as never,
        'target-arrow-shape': 'triangle', 'target-arrow-color': ((el: { data: (k: string) => string }) => c[el.data('ltone') as keyof typeof c] ?? c.neutral) as never,
        'curve-style': 'bezier', 'arrow-scale': 0.8, opacity: 0.9,
      },
    },
    { selector: 'edge.disputed', style: { 'line-dash-pattern': [6, 3, 1, 3] as never } },
    { selector: '.dim', style: { opacity: 0.18 } },
    { selector: 'node.hl', style: { 'overlay-color': c.accent, 'overlay-opacity': 0.14, 'overlay-padding': 4, opacity: 1 } },
    { selector: 'edge.hl', style: { 'line-color': c.accent, 'target-arrow-color': c.accent, opacity: 1, 'z-index': 9 } },
    { selector: 'edge.sel', style: { 'line-color': c.accent, 'target-arrow-color': c.accent, width: 4, opacity: 1, 'z-index': 11, 'overlay-color': c.accent, 'overlay-opacity': 0.18, 'overlay-padding': 3 } },
    { selector: 'node.sel', style: { 'overlay-color': c.accent, 'overlay-opacity': 0.32, 'overlay-padding': 7, opacity: 1, 'z-index': 10 } },
    { selector: '.hidden', style: { display: 'none' } },
  ];
}

interface Probe { positions: () => Record<string, { x: number; y: number }>; edgeMidpoints: () => Record<string, { x: number; y: number }>; metrics: () => GraphMetrics | null; select: (id: string) => void; zoom: () => number; animated: () => boolean; panZoomFrames: (frames: number) => Promise<number[]> }
declare global {
  interface Window { __vtGraphProbe?: Probe }
}

export const GraphCanvas = forwardRef<GraphCanvasHandle, GraphCanvasProps>(function GraphCanvas(props, ref) {
  const { nodes, edges, positions, selectedId, selectedEdgeId = null, highlight, hiddenNodeTypes, hiddenEdgeTypes, hiddenSupport, theme, reduceMotion, label, onSelect, onSelectEdge, onMetrics } = props;
  const host = useRef<HTMLDivElement>(null);
  const cy = useRef<Core | null>(null);
  const metrics = useRef<GraphMetrics | null>(null);
  const onSelectRef = useRef(onSelect);
  onSelectRef.current = onSelect;
  const onSelectEdgeRef = useRef(onSelectEdge);
  onSelectEdgeRef.current = onSelectEdge;
  const [status, setStatus] = useState<'loading' | 'ready' | 'failed'>('loading');
  const showLabels = nodes.length <= 120;

  // Build (or rebuild) the graph when the projection changes.
  useEffect(() => {
    let live = true;
    const t0 = performance.now();
    const firstLoad = cyModule === null;
    setStatus('loading');
    loadCytoscape().then(
      async (cytoscape) => {
        if (!live || !host.current) return;
        const t1 = performance.now();
        const instance = cytoscape({
          container: host.current,
          elements: elementsFor(nodes, edges, positions),
          style: stylesheet(showLabels),
          layout: { name: 'preset' },
          minZoom: 0.05, maxZoom: 4, wheelSensitivity: 0.25,
          boxSelectionEnabled: false, autoungrabify: true, autounselectify: true,
          textureOnViewport: nodes.length > 400, hideEdgesOnViewport: nodes.length > 800, pixelRatio: 'auto',
        });
        cy.current = instance;
        instance.on('tap', 'node', (e: { target: { id: () => string } }) => {
          const id = e.target.id() as string;
          if (!id.startsWith(MISSING_PREFIX)) onSelectRef.current(id);
        });
        instance.on('tap', 'edge', (e: { target: { id: () => string } }) => {
          onSelectEdgeRef.current?.(e.target.id());
        });
        instance.fit(undefined, 30);
        await nextFrame();
        await nextFrame();
        if (!live) return;
        metrics.current = { nodes: nodes.length, edges: edges.length, importMs: firstLoad ? Math.round(t1 - t0) : 0, renderMs: Math.round(performance.now() - t1), lastSelectMs: null, lastFilterMs: null };
        onMetrics?.({ ...metrics.current });
        setStatus('ready');
      },
      () => live && setStatus('failed'),
    );
    return () => {
      live = false;
      cy.current?.destroy();
      cy.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [nodes, edges, positions]);

  // Theme change: re-resolve colours after the root class has switched.
  useEffect(() => {
    const id = requestAnimationFrame(() => cy.current?.style(stylesheet(showLabels)));
    return () => cancelAnimationFrame(id);
  }, [theme, showLabels, status]);

  // Selection and highlighting.
  useEffect(() => {
    const c = cy.current;
    if (!c || status !== 'ready') return;
    const t = performance.now();
    c.batch(() => {
      c.elements().removeClass('sel hl dim');
      if (highlight) {
        c.elements().addClass('dim');
        for (const id of highlight.nodes) c.getElementById(id).removeClass('dim').addClass('hl');
        for (const id of highlight.edges) c.getElementById(id).removeClass('dim').addClass('hl');
      }
      if (selectedId) c.getElementById(selectedId).removeClass('dim').addClass('sel');
      if (selectedEdgeId) {
        const e = c.getElementById(selectedEdgeId);
        e.removeClass('dim').addClass('sel');
        e.connectedNodes().removeClass('dim');
      }
    });
    void nextFrame().then(() => {
      if (metrics.current) {
        metrics.current.lastSelectMs = Math.round((performance.now() - t) * 10) / 10;
        onMetrics?.({ ...metrics.current });
      }
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedId, selectedEdgeId, highlight, status]);

  // Display filters (display only; analysis always uses the full bounded projection).
  useEffect(() => {
    const c = cy.current;
    if (!c || status !== 'ready') return;
    const t = performance.now();
    c.batch(() => {
      c.nodes().forEach((n) => {
        const hide = hiddenNodeTypes.has(n.data('ntype'));
        if (hide) n.addClass('hidden'); else n.removeClass('hidden');
      });
      c.edges().forEach((e) => {
        const hide = hiddenEdgeTypes.has(e.data('etype')) || hiddenSupport.has(e.data('support'));
        if (hide) e.addClass('hidden'); else e.removeClass('hidden');
      });
    });
    void nextFrame().then(() => {
      if (metrics.current) {
        metrics.current.lastFilterMs = Math.round((performance.now() - t) * 10) / 10;
        onMetrics?.({ ...metrics.current });
      }
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hiddenNodeTypes, hiddenEdgeTypes, hiddenSupport, status]);

  // Honour both the in-app setting and the operating-system preference; with either, viewport changes are instant.
  const osReduce = typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches === true;
  const animate = !reduceMotion && !osReduce;
  useImperativeHandle(ref, () => ({
    fit: () => { const c = cy.current; if (!c) return; if (animate) c.animate({ fit: { eles: c.elements(':visible'), padding: 30 } }, { duration: 200 }); else c.fit(c.elements(':visible'), 30); },
    zoomBy: (f) => { const c = cy.current; if (!c) return; const z = Math.min(4, Math.max(0.05, c.zoom() * f)); c.zoom({ level: z, renderedPosition: { x: c.width() / 2, y: c.height() / 2 } }); },
    reset: () => { const c = cy.current; if (!c) return; c.fit(undefined, 30); },
    center: (id) => { const c = cy.current; if (!c) return; const el = c.getElementById(id); if (el.nonempty()) { if (animate) c.animate({ center: { eles: el }, zoom: Math.max(c.zoom(), 1) }, { duration: 200 }); else { c.zoom(Math.max(c.zoom(), 1)); c.center(el); } } },
  }), [animate]);

  // Read-only e2e probe (opt-in via localStorage); exposes positions and timings, never data mutation.
  useEffect(() => {
    let enabled = false;
    try { enabled = localStorage.getItem('vt.e2eProbe') === '1'; } catch { /* storage unavailable */ }
    if (!enabled || status !== 'ready') return;
    window.__vtGraphProbe = {
      positions: () => Object.fromEntries((cy.current?.nodes() ?? []).map((n) => [n.id(), n.renderedPosition()])),
      edgeMidpoints: () => Object.fromEntries((cy.current?.edges() ?? []).map((e) => [e.id(), e.renderedMidpoint()])),
      metrics: () => (metrics.current ? { ...metrics.current } : null),
      select: (id) => onSelectRef.current(id),
      zoom: () => cy.current?.zoom() ?? 0,
      animated: () => cy.current?.animated() ?? false,
      panZoomFrames: async (frames) => {
        const c = cy.current;
        const times: number[] = [];
        if (!c) return times;
        for (let i = 0; i < frames; i++) {
          const t = performance.now();
          c.panBy({ x: i % 2 ? 7 : -5, y: 3 });
          c.zoom({ level: c.zoom() * (i % 2 ? 1.04 : 0.97), renderedPosition: { x: c.width() / 2, y: c.height() / 2 } });
          await nextFrame();
          times.push(performance.now() - t);
        }
        return times;
      },
    };
    return () => { delete window.__vtGraphProbe; };
  }, [status]);

  return (
    <div className="relative h-full w-full">
      <div
        ref={host}
        role="img"
        aria-label={label}
        tabIndex={0}
        data-testid="graph-canvas"
        data-graph-status={status}
        className="h-full w-full rounded-md bg-surface-0 outline-none focus-visible:ring-2 focus-visible:ring-[var(--focus)]"
        onKeyDown={(e) => {
          const c = cy.current;
          if (!c) return;
          const step = 60;
          const map: Record<string, () => void> = {
            ArrowLeft: () => c.panBy({ x: step, y: 0 }), ArrowRight: () => c.panBy({ x: -step, y: 0 }), ArrowUp: () => c.panBy({ x: 0, y: step }), ArrowDown: () => c.panBy({ x: 0, y: -step }),
            '+': () => c.zoom({ level: Math.min(4, c.zoom() * 1.2), renderedPosition: { x: c.width() / 2, y: c.height() / 2 } }),
            '=': () => c.zoom({ level: Math.min(4, c.zoom() * 1.2), renderedPosition: { x: c.width() / 2, y: c.height() / 2 } }),
            '-': () => c.zoom({ level: Math.max(0.05, c.zoom() / 1.2), renderedPosition: { x: c.width() / 2, y: c.height() / 2 } }),
            '0': () => c.fit(undefined, 30),
          };
          const fn = map[e.key];
          if (fn) { e.preventDefault(); fn(); }
        }}
      />
      {status === 'loading' && <p className="absolute inset-0 flex items-center justify-center text-xs text-ink-3" role="status">Loading graph renderer…</p>}
      {status === 'failed' && <p className="absolute inset-0 flex items-center justify-center text-xs text-st-unavailable" role="status">The graph renderer could not be loaded. Use the accessible table view.</p>}
    </div>
  );
});
