import { useMemo, useState, type ReactNode } from 'react';
import { ArrowDown, ArrowUp, ArrowUpDown } from 'lucide-react';
import { cn } from './cn';

export interface Column<T> {
  key: string;
  header: string;
  render: (row: T) => ReactNode;
  /** Providing a sort value makes the column sortable. */
  sortValue?: (row: T) => string | number;
  className?: string;
  /** Mark the identifying column; its cells render as row headers (<th scope="row">). */
  rowHeader?: boolean;
}

export interface DataTableProps<T> {
  /** Required caption: announced by screen readers as the table's name. */
  caption: string;
  captionVisible?: boolean;
  columns: readonly Column<T>[];
  rows: readonly T[];
  rowKey: (row: T) => string;
  /** Highlights a selected row (aria-selected is not used on plain tables; we expose text). */
  selectedKey?: string | null;
  empty?: ReactNode;
  initialSort?: { key: string; dir: 'asc' | 'desc' };
  dense?: boolean;
}

/** Semantic, screen-reader-compatible table with keyboard-operable sorting. */
export function DataTable<T>({ caption, captionVisible, columns, rows, rowKey, selectedKey, empty, initialSort, dense }: DataTableProps<T>) {
  const [sort, setSort] = useState(initialSort ?? null);
  const sorted = useMemo(() => {
    if (!sort) return rows;
    const col = columns.find((c) => c.key === sort.key);
    if (!col?.sortValue) return rows;
    const get = col.sortValue;
    const out = [...rows].sort((a, b) => {
      const av = get(a);
      const bv = get(b);
      return av < bv ? -1 : av > bv ? 1 : 0;
    });
    return sort.dir === 'desc' ? out.reverse() : out;
  }, [rows, columns, sort]);

  return (
    <div className="relative max-w-full overflow-x-auto rounded-lg border border-line" role="region" aria-label={`${caption} (scrollable)`} tabIndex={0}>
      <table className="w-full border-collapse text-left text-[13px]">
        <caption className={cn(captionVisible ? 'px-3 py-2 text-left text-xs text-ink-3' : 'sr-only')}>{caption}</caption>
        <thead className="bg-surface-2 text-xs uppercase tracking-wide text-ink-3">
          <tr>
            {columns.map((c) => {
              const active = sort?.key === c.key;
              const ariaSort = active ? (sort!.dir === 'asc' ? 'ascending' : 'descending') : c.sortValue ? 'none' : undefined;
              return (
                <th key={c.key} scope="col" aria-sort={ariaSort} className={cn('px-3 py-2 font-semibold whitespace-nowrap', c.className)}>
                  {c.sortValue ? (
                    <button
                      type="button"
                      className="inline-flex items-center gap-1 uppercase hover:text-ink-1"
                      onClick={() =>
                        setSort((s) => (s?.key === c.key ? { key: c.key, dir: s.dir === 'asc' ? 'desc' : 'asc' } : { key: c.key, dir: 'asc' }))
                      }
                    >
                      {c.header}
                      {active ? (
                        sort!.dir === 'asc' ? <ArrowUp aria-hidden="true" size={12} /> : <ArrowDown aria-hidden="true" size={12} />
                      ) : (
                        <ArrowUpDown aria-hidden="true" size={12} className="opacity-50" />
                      )}
                    </button>
                  ) : (
                    c.header
                  )}
                </th>
              );
            })}
          </tr>
        </thead>
        <tbody>
          {sorted.length === 0 ? (
            <tr>
              <td colSpan={columns.length} className="px-3 py-6">
                {empty ?? 'No rows'}
              </td>
            </tr>
          ) : (
            sorted.map((row) => {
              const key = rowKey(row);
              const selected = selectedKey === key;
              return (
                <tr
                  key={key}
                  data-selected={selected || undefined}
                  className={cn('border-t border-line hover:bg-surface-2', selected && 'bg-accent/10 shadow-[inset_3px_0_0_var(--accent)]')}
                >
                  {columns.map((c) => {
                    const Cell = c.rowHeader ? 'th' : 'td';
                    return (
                      <Cell key={c.key} scope={c.rowHeader ? 'row' : undefined} className={cn('px-3 align-middle font-normal', dense ? 'py-1.5' : 'py-2.5', c.className)}>
                        {c.render(row)}
                      </Cell>
                    );
                  })}
                </tr>
              );
            })
          )}
        </tbody>
      </table>
    </div>
  );
}
