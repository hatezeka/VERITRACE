import { useId, useState } from 'react';
import { Area, AreaChart, CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { Table2, LineChart as LineIcon } from 'lucide-react';
import { Button } from '../ui/Button';
import type { SeriesPoint } from '../../domain/viewModels';

export interface SeriesDef {
  key: string;
  label: string;
  /** Categorical slot 1–3 (validated palette, fixed order: blue, orange, aqua). */
  slot: 1 | 2 | 3;
}

export interface TrendChartProps {
  title: string;
  data: readonly SeriesPoint[];
  series: readonly SeriesDef[];
  kind?: 'line' | 'area';
  height?: number;
  unit?: string;
}

const tooltipStyle = {
  background: 'var(--surface-3)',
  border: '1px solid var(--line-strong)',
  borderRadius: 6,
  color: 'var(--ink-1)',
  fontSize: 12,
};

/**
 * Time-series chart with legend (>=2 series), hover tooltip and an accessible table view.
 * Null points are gaps (unknown), never plotted as zero.
 */
export function TrendChart({ title, data, series, kind = 'line', height = 200, unit }: TrendChartProps) {
  const [asTable, setAsTable] = useState(false);
  const tableId = useId();
  const reduce = typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
  const color = (s: SeriesDef) => `var(--series-${s.slot})`;
  return (
    <figure className="flex flex-col gap-2" aria-label={title} id={tableId}>
      <div className="flex items-center justify-end">
        <Button
          size="sm"
          variant="ghost"
          aria-pressed={asTable}
          aria-controls={tableId}
          onClick={() => setAsTable((v) => !v)}
          icon={asTable ? <LineIcon aria-hidden="true" size={13} /> : <Table2 aria-hidden="true" size={13} />}
        >
          {asTable ? 'Show chart' : 'Show table'}
        </Button>
      </div>
      {asTable ? (
        <div className="relative max-h-64 overflow-auto rounded border border-line" tabIndex={0} role="region" aria-label={`${title} data table`}>
          <table className="w-full text-xs">
            <caption className="sr-only">{title}</caption>
            <thead className="sticky top-0 bg-surface-2 text-ink-3">
              <tr>
                <th scope="col" className="px-2 py-1 text-left">Time</th>
                {series.map((s) => (
                  <th key={s.key} scope="col" className="px-2 py-1 text-right">
                    {s.label}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {data.map((p) => (
                <tr key={p.t} className="border-t border-line">
                  <th scope="row" className="px-2 py-1 text-left font-normal text-ink-2">{p.t}</th>
                  {series.map((s) => (
                    <td key={s.key} className="px-2 py-1 text-right tabular-nums text-ink-1">
                      {p[s.key] === null || p[s.key] === undefined ? 'unavailable' : String(p[s.key])}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div style={{ height }} aria-hidden="true" data-testid="chart-canvas">
          <ResponsiveContainer width="100%" height="100%">
            {kind === 'area' ? (
              <AreaChart accessibilityLayer={false} data={data as SeriesPoint[]} margin={{ top: 6, right: 8, bottom: 0, left: -18 }}>
                <CartesianGrid vertical={false} strokeDasharray="0" />
                <XAxis dataKey="t" tickLine={false} axisLine={false} minTickGap={24} />
                <YAxis tickLine={false} axisLine={false} allowDecimals={false} unit={unit} />
                <Tooltip contentStyle={tooltipStyle} cursor={{ stroke: 'var(--line-strong)' }} />
                {series.length > 1 && <Legend iconType="plainline" wrapperStyle={{ fontSize: 12 }} />}
                {series.map((s) => (
                  <Area key={s.key} dataKey={s.key} name={s.label} type="monotone" stroke={color(s)} fill={color(s)} fillOpacity={0.14} strokeWidth={2} connectNulls={false} isAnimationActive={!reduce} />
                ))}
              </AreaChart>
            ) : (
              <LineChart accessibilityLayer={false} data={data as SeriesPoint[]} margin={{ top: 6, right: 8, bottom: 0, left: -18 }}>
                <CartesianGrid vertical={false} />
                <XAxis dataKey="t" tickLine={false} axisLine={false} minTickGap={24} />
                <YAxis tickLine={false} axisLine={false} allowDecimals={false} unit={unit} />
                <Tooltip contentStyle={tooltipStyle} cursor={{ stroke: 'var(--line-strong)' }} />
                {series.length > 1 && <Legend iconType="plainline" wrapperStyle={{ fontSize: 12 }} />}
                {series.map((s) => (
                  <Line key={s.key} dataKey={s.key} name={s.label} type="monotone" stroke={color(s)} strokeWidth={2} dot={false} activeDot={{ r: 4 }} connectNulls={false} isAnimationActive={!reduce} />
                ))}
              </LineChart>
            )}
          </ResponsiveContainer>
        </div>
      )}
      <figcaption className="sr-only">{title}. Use the Show table button for the underlying values.</figcaption>
    </figure>
  );
}
