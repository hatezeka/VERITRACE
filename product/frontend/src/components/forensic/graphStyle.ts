/**
 * Visual encoding for the provenance graph, shared by the canvas and the legend so they can never
 * disagree. Colour is never the only signal: node TYPE is encoded by shape, integrity by border
 * style + colour, and edge SUPPORT by line style + width + colour.
 */
import type { Tone } from '../../domain/status';
import { CHECK_OUTCOME, SUPPORT_STATUS, parseToken, type NodeType, type SupportStatus } from '../../domain/forensics';

export type CyShape = 'round-rectangle' | 'cut-rectangle' | 'barrel' | 'hexagon' | 'ellipse' | 'diamond' | 'triangle' | 'octagon' | 'tag' | 'star' | 'rhomboid' | 'pentagon';

export const NODE_SHAPE: Record<NodeType, CyShape> = {
  EVIDENCE: 'round-rectangle',
  DERIVED: 'cut-rectangle',
  SOURCE: 'barrel',
  ASSET: 'hexagon',
  AGENT: 'ellipse',
  ACTIVITY: 'diamond',
  EVENT: 'triangle',
  INCIDENT: 'octagon',
  CUSTODY_ACTION: 'tag',
  VERIFICATION_RESULT: 'star',
  EXTERNAL_COMMITMENT: 'rhomboid',
};
export const UNKNOWN_SHAPE: CyShape = 'pentagon';

export type LineStyle = 'solid' | 'dashed' | 'dotted';
export const SUPPORT_STYLE: Record<SupportStatus, { line: LineStyle; width: number; tone: Tone }> = {
  INDEPENDENTLY_VERIFIED: { line: 'solid', width: 3.5, tone: 'verified' },
  EVIDENCE_SUPPORTED: { line: 'solid', width: 1.6, tone: 'neutral' },
  DECLARED: { line: 'dashed', width: 1.6, tone: 'pending' },
  MISSING_SUPPORT: { line: 'dotted', width: 2.2, tone: 'missing' },
  EXTERNAL_PENDING: { line: 'dotted', width: 1.6, tone: 'unavailable' },
  UNRESOLVED: { line: 'dotted', width: 1.6, tone: 'uncertain' },
  CONFLICTED: { line: 'dashed', width: 3, tone: 'invalid' },
};
export const UNKNOWN_SUPPORT_STYLE = { line: 'dotted' as LineStyle, width: 1.6, tone: 'uncertain' as Tone };

export function supportStyle(support: unknown) {
  const s = parseToken(SUPPORT_STATUS, support).value;
  return s ? SUPPORT_STYLE[s] : UNKNOWN_SUPPORT_STYLE;
}

/** Integrity border: double+thick for failures, dotted for unavailable/unknown, solid otherwise. */
export function integrityBorder(integrity: unknown): { style: 'solid' | 'double' | 'dotted' | 'dashed'; width: number; tone: Tone } {
  if (integrity === null || integrity === undefined) return { style: 'solid', width: 1.5, tone: 'neutral' };
  const o = parseToken(CHECK_OUTCOME, integrity).value;
  if (!o) return { style: 'dotted', width: 2.5, tone: 'uncertain' };
  if (o === 'INVALID' || o === 'UNTRUSTED') return { style: 'double', width: 5, tone: 'invalid' };
  if (o === 'VALID') return { style: 'solid', width: 2.5, tone: 'verified' };
  if (o === 'MISSING') return { style: 'dashed', width: 2.5, tone: 'missing' };
  if (o === 'UNAVAILABLE') return { style: 'dotted', width: 2.5, tone: 'unavailable' };
  return { style: 'dotted', width: 2.5, tone: 'uncertain' };
}

/** Resolve status colours from the active theme's CSS custom properties (Cytoscape cannot read var()). */
export function themeColors(): Record<Tone | 'ink1' | 'ink3' | 'surface' | 'surface2' | 'line' | 'accent', string> {
  const cs = getComputedStyle(document.documentElement);
  const v = (n: string, fallback: string) => cs.getPropertyValue(n).trim() || fallback;
  return {
    verified: v('--st-verified', '#45c08a'), invalid: v('--st-invalid', '#ff6b6f'), missing: v('--st-missing', '#f0a43c'), unavailable: v('--st-unavailable', '#a3afc2'),
    uncertain: v('--st-uncertain', '#c09bff'), pending: v('--st-pending', '#6eb1f7'), neutral: v('--st-neutral', '#9aa6b8'), info: v('--st-info', '#2cc5d8'),
    ink1: v('--ink-1', '#e8edf5'), ink3: v('--ink-3', '#8d99ad'), surface: v('--surface-1', '#111722'), surface2: v('--surface-2', '#18202d'), line: v('--line', '#2a3446'), accent: v('--accent', '#2cc5d8'),
  };
}
