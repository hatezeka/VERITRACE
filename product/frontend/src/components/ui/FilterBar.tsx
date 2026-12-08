import type { ReactNode } from 'react';
import { RotateCcw } from 'lucide-react';
import { Button } from './Button';

export interface FilterBarProps {
  /** Accessible name for the filter group. */
  label: string;
  children: ReactNode;
  activeCount: number;
  onReset: () => void;
  /** Live result summary, e.g. "42 of 240 synthetic assets". Announced politely. */
  summary?: string;
}

export function FilterBar({ label, children, activeCount, onReset, summary }: FilterBarProps) {
  return (
    <div role="group" aria-label={label} className="flex flex-col gap-2 rounded-lg border border-line bg-surface-1 p-3">
      <div className="flex flex-wrap items-end gap-3">{children}</div>
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-ink-3">
        <p aria-live="polite">{summary}</p>
        <Button size="sm" variant="ghost" icon={<RotateCcw aria-hidden="true" size={13} />} onClick={onReset} disabled={activeCount === 0}>
          Reset filters{activeCount > 0 ? ` (${activeCount})` : ''}
        </Button>
      </div>
    </div>
  );
}
