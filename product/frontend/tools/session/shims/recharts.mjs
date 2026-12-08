// F03 SESSION SUBSTITUTE for recharts (used only by components/viz/TrendChart.tsx).
// Draws the same series as plain SVG polylines so the session build renders a chart; it is NOT
// recharts and has no tooltip/legend. The canonical build uses recharts 3.11.3 from package.json.
import { Children, createElement as h, isValidElement } from 'react';

export const ResponsiveContainer = ({ children }) =>
  h('div', { style: { width: '100%', height: '100%' }, 'data-session-substitute': 'recharts' }, children);

function Chart({ data = [], children, area }) {
  const series = Children.toArray(children).filter((c) => isValidElement(c) && c.props && c.props.dataKey && c.type !== XAxis && c.type !== YAxis);
  const W = 600, H = 160, P = 6;
  let max = 0;
  for (const p of data) for (const s of series) { const v = p[s.props.dataKey]; if (typeof v === 'number' && v > max) max = v; }
  const x = (i) => P + (data.length <= 1 ? 0 : (i * (W - 2 * P)) / (data.length - 1));
  const y = (v) => H - P - (max ? (v / max) * (H - 2 * P) : 0);
  const paths = series.map((s, k) => {
    const segs = []; let cur = [];
    data.forEach((p, i) => { const v = p[s.props.dataKey]; if (typeof v === 'number') cur.push(`${x(i).toFixed(1)},${y(v).toFixed(1)}`); else if (cur.length) { segs.push(cur); cur = []; } });
    if (cur.length) segs.push(cur);
    return segs.map((pts, j) => h('polyline', { key: `${k}-${j}`, points: pts.join(' '), fill: 'none', stroke: s.props.stroke, strokeWidth: 2 }));
  });
  return h('svg', { viewBox: `0 0 ${W} ${H}`, width: '100%', height: '100%', preserveAspectRatio: 'none', role: 'presentation', 'data-kind': area ? 'area' : 'line' },
    h('line', { x1: P, x2: W - P, y1: H - P, y2: H - P, stroke: 'var(--grid)' }), ...paths);
}
export const LineChart = (p) => Chart({ ...p, area: false });
export const AreaChart = (p) => Chart({ ...p, area: true });
export const Line = () => null;
export const Area = () => null;
export const XAxis = () => null;
export const YAxis = () => null;
export const CartesianGrid = () => null;
export const Tooltip = () => null;
export const Legend = () => null;
