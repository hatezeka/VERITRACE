import { NODE_TYPES, NODE_TYPE_LABEL, SUPPORT_STATUS } from '../../domain/forensics';
import { NODE_SHAPE, SUPPORT_STYLE, UNKNOWN_SHAPE, type CyShape } from './graphStyle';
import { TONE_CLASS } from '../ui/StatusBadge';

const POLY: Partial<Record<CyShape, string>> = {
  diamond: '9,1 17,9 9,17 1,9', triangle: '9,1 17,17 1,17', hexagon: '5,1 13,1 17,9 13,17 5,17 1,9', octagon: '6,1 12,1 17,6 17,12 12,17 6,17 1,12 1,6',
  'cut-rectangle': '4,2 14,2 17,5 17,13 14,16 4,16 1,13 1,5', tag: '1,3 12,3 17,9 12,15 1,15', star: '9,1 11,7 17,7 12,11 14,17 9,13 4,17 6,11 1,7 7,7',
  rhomboid: '5,3 17,3 13,15 1,15', pentagon: '9,1 17,7 14,17 4,17 1,7',
};

export function ShapeIcon({ shape }: { shape: CyShape }) {
  return (
    <svg width="18" height="18" viewBox="0 0 18 18" aria-hidden="true" className="shrink-0 text-ink-2">
      {shape === 'ellipse' ? <ellipse cx="9" cy="9" rx="8" ry="6.5" fill="none" stroke="currentColor" strokeWidth="1.5" />
        : shape === 'round-rectangle' ? <rect x="1" y="3" width="16" height="12" rx="3" fill="none" stroke="currentColor" strokeWidth="1.5" />
        : shape === 'barrel' ? <path d="M3 3 Q1 9 3 15 L15 15 Q17 9 15 3 Z" fill="none" stroke="currentColor" strokeWidth="1.5" />
        : <polygon points={POLY[shape] ?? POLY.pentagon} fill="none" stroke="currentColor" strokeWidth="1.5" />}
    </svg>
  );
}

const DASH = { solid: undefined, dashed: '5 3', dotted: '1.5 2.5' } as const;

export function GraphLegend() {
  return (
    <div className="grid grid-cols-1 gap-4 text-[11.5px] md:grid-cols-3" data-testid="graph-legend">
      <section aria-label="Node types (shape)">
        <h3 className="mb-1 font-semibold text-ink-1">Node type — shape</h3>
        <ul className="grid grid-cols-1 gap-1 sm:grid-cols-2">
          {NODE_TYPES.map((t) => (
            <li key={t} className="flex items-center gap-1.5 text-ink-2"><ShapeIcon shape={NODE_SHAPE[t]} />{NODE_TYPE_LABEL[t]}</li>
          ))}
          <li className="flex items-center gap-1.5 text-ink-2"><ShapeIcon shape={UNKNOWN_SHAPE} />Unrecognised type</li>
          <li className="flex items-center gap-1.5 text-st-missing"><svg width="18" height="18" aria-hidden="true"><rect x="1" y="3" width="16" height="12" rx="3" fill="none" stroke="currentColor" strokeDasharray="3 2" strokeWidth="1.5" /></svg>Missing endpoint placeholder</li>
        </ul>
      </section>
      <section aria-label="Node integrity (border)">
        <h3 className="mb-1 font-semibold text-ink-1">Evidence integrity — border</h3>
        <ul className="flex flex-col gap-1 text-ink-2">
          <li className="flex items-center gap-1.5"><span className={`inline-block h-3.5 w-5 rounded-sm border-2 ${TONE_CLASS.verified}`} />Solid: valid (fixture-declared)</li>
          <li className="flex items-center gap-1.5"><span className={`inline-block h-3.5 w-5 rounded-sm border-4 border-double ${TONE_CLASS.invalid}`} />Double, thick: invalid or untrusted</li>
          <li className="flex items-center gap-1.5"><span className={`inline-block h-3.5 w-5 rounded-sm border-2 border-dashed ${TONE_CLASS.missing}`} />Dashed: missing</li>
          <li className="flex items-center gap-1.5"><span className={`inline-block h-3.5 w-5 rounded-sm border-2 border-dotted ${TONE_CLASS.unavailable}`} />Dotted: unavailable, indeterminate or unrecognised</li>
          <li className="flex items-center gap-1.5"><span className="inline-block h-3.5 w-5 rounded-sm border border-line opacity-50" />Faded: not visible in scope, withheld or unavailable node</li>
        </ul>
      </section>
      <section aria-label="Edge support (line)">
        <h3 className="mb-1 font-semibold text-ink-1">Relationship support — line</h3>
        <ul className="flex flex-col gap-1 text-ink-2">
          {SUPPORT_STATUS.values.map((s) => {
            const st = SUPPORT_STYLE[s];
            return (
              <li key={s} className="flex items-center gap-1.5">
                <svg width="30" height="10" aria-hidden="true" className={TONE_CLASS[st.tone].split(' ')[0]}>
                  <line x1="1" y1="5" x2="29" y2="5" stroke="currentColor" strokeWidth={st.width} strokeDasharray={DASH[st.line]} />
                </svg>
                {SUPPORT_STATUS.meta[s].label}
              </li>
            );
          })}
          <li className="text-ink-3">Declared, evidence-supported and independently verified relationships are distinct; an edge is never treated as truth.</li>
        </ul>
      </section>
    </div>
  );
}
